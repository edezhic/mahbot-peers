//! The message document: its identifier text, content, attachment metadata and the product's raw
//! extra fields. The library builds it on send, carries it unchanged on the wire and in the queue,
//! and rewrites only attachment paths inside its content and attachment metadata, plus a delivered
//! name that collided, on delivery. Extra fields are spliced as the product wrote them and never
//! interpreted; they are parsed only to validate the object and its reserved keys, and the document
//! must be in the one layout this build writes so the extra members are kept byte for byte.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::{self, Write};

use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;

use super::{
    EnvelopeId, MAX_ATTACHMENT_METADATA_BYTES, MAX_ATTACHMENTS_BY_METADATA, MAX_BODY_BYTES,
    MAX_DOCUMENT_BYTES,
};
use crate::peer::folder::FolderPath;

/// One attached file as the document names it: the sender's absolute path, its file name and its
/// size at the moment the product composed the message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Attachment {
    pub path: String,
    pub name: String,
    pub size: u64,
}

/// A parsed message document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Document {
    pub id_text: String,
    pub id: EnvelopeId,
    pub content: String,
    pub attachments: Vec<Attachment>,
    /// The product's extra fields' raw JSON members, without the outer braces.
    pub extra: String,
}

/// Why bytes are not a message document this build can read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DocumentError(pub String);

impl fmt::Display for DocumentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The top-level members of a document, collected once so duplicate known keys are refused.
#[derive(Default)]
struct Parts {
    id: Option<String>,
    content: Option<String>,
    attachments: Option<Box<RawValue>>,
}

struct PartsVisitor;

impl<'de> Visitor<'de> for PartsVisitor {
    type Value = Parts;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a message document object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Parts, A::Error> {
        let mut parts = Parts::default();
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "id" => {
                    if parts.id.is_some() {
                        return Err(de::Error::custom("the document repeats the id"));
                    }
                    parts.id = Some(map.next_value()?);
                }
                "content" => {
                    if parts.content.is_some() {
                        return Err(de::Error::custom("the document repeats the content"));
                    }
                    parts.content = Some(map.next_value()?);
                }
                "attachments" => {
                    if parts.attachments.is_some() {
                        return Err(de::Error::custom("the document repeats the attachments"));
                    }
                    parts.attachments = Some(map.next_value()?);
                }
                _ => {
                    let _: de::IgnoredAny = map.next_value()?;
                }
            }
        }
        Ok(parts)
    }
}

/// Parse the document's top-level members.
fn parse_parts(text: &str) -> Result<Parts, serde_json::Error> {
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let parts = deserializer.deserialize_map(PartsVisitor)?;
    deserializer.end()?;
    Ok(parts)
}

impl Document {
    /// Parse and validate one message document.
    pub(crate) fn parse(text: &str) -> Result<Self, DocumentError> {
        if text.len() > MAX_DOCUMENT_BYTES {
            return Err(DocumentError(format!(
                "the document is {} bytes, more than {MAX_DOCUMENT_BYTES}",
                text.len()
            )));
        }
        let parts = parse_parts(text)
            .map_err(|error| DocumentError(format!("the document is not JSON: {error}")))?;
        let id_text = parts
            .id
            .ok_or_else(|| DocumentError("the document has no string id".to_owned()))?;
        let id = parse_uuid(&id_text).ok_or_else(|| {
            DocumentError("the id is not a UUID in hyphenated text form".to_owned())
        })?;
        let content = parts
            .content
            .ok_or_else(|| DocumentError("the document has no string content".to_owned()))?;
        let attachments = match parts.attachments {
            None => Vec::new(),
            Some(raw) => {
                if raw.get().len() > MAX_ATTACHMENT_METADATA_BYTES {
                    return Err(DocumentError(format!(
                        "attachment metadata is more than {MAX_ATTACHMENT_METADATA_BYTES} bytes"
                    )));
                }
                parse_attachments(raw.get())?
            }
        };
        let end =
            canonical_prefix_end(text, &id_text, &content, &attachments).ok_or_else(|| {
                DocumentError("the document is not in the layout this build writes".to_owned())
            })?;
        let extra = exact_extra(text, end).ok_or_else(|| {
            DocumentError("the document is not in the layout this build writes".to_owned())
        })?;
        body_ceiling(content.len(), extra.len())?;
        Ok(Self {
            id_text,
            id,
            content,
            attachments,
            extra: extra.to_owned(),
        })
    }

    /// Build the document with its fields in one fixed order and the extra members spliced as the
    /// product wrote them.
    pub(crate) fn encode(&self) -> String {
        let mut out = prefix(&self.id_text, &self.content, &self.attachments);
        if !self.extra.is_empty() {
            out.push(',');
            out.push_str(&self.extra);
        }
        out.push('}');
        out
    }

    /// The same document with new content and attachment metadata, extra fields untouched.
    pub(crate) fn rewritten(mut self, content: String, attachments: Vec<Attachment>) -> Self {
        self.content = content;
        self.attachments = attachments;
        self
    }
}

/// The product's content and extra fields together must fit the handed-over body ceiling.
fn body_ceiling(content_len: usize, extra_len: usize) -> Result<(), DocumentError> {
    let total = content_len.saturating_add(extra_len);
    if total > MAX_BODY_BYTES {
        return Err(DocumentError(format!(
            "content and extra fields together are {total} bytes, more than {MAX_BODY_BYTES}"
        )));
    }
    Ok(())
}

/// The fixed prefix every document this library builds starts with; the remainder after it is the
/// product's extra members, preserved byte for byte.
fn prefix(id_text: &str, content: &str, attachments: &[Attachment]) -> String {
    let mut out = Vec::new();
    write_prefix(&mut out, id_text, content, attachments)
        .expect("serializing a string to JSON cannot fail");
    json_text(out)
}

fn write_prefix<W: Write>(
    out: &mut W,
    id_text: &str,
    content: &str,
    attachments: &[Attachment],
) -> io::Result<()> {
    out.write_all(b"{\"id\":")?;
    write_string(out, id_text)?;
    out.write_all(b",\"content\":")?;
    write_string(out, content)?;
    if !attachments.is_empty() {
        out.write_all(b",\"attachments\":")?;
        write_attachments(out, attachments)?;
    }
    Ok(())
}

fn write_string<W: Write>(out: &mut W, text: &str) -> io::Result<()> {
    serde_json::to_writer(out, text).map_err(io::Error::other)
}

fn write_attachments<W: Write>(out: &mut W, attachments: &[Attachment]) -> io::Result<()> {
    out.write_all(b"[")?;
    for (index, attachment) in attachments.iter().enumerate() {
        if index > 0 {
            out.write_all(b",")?;
        }
        out.write_all(b"{\"path\":")?;
        write_string(out, &attachment.path)?;
        out.write_all(b",\"name\":")?;
        write_string(out, &attachment.name)?;
        out.write_all(b",\"size\":")?;
        out.write_all(attachment.size.to_string().as_bytes())?;
        out.write_all(b"}")?;
    }
    out.write_all(b"]")
}

/// The encoded length of `attachments` as the document's metadata array, without building it.
pub(crate) fn attachments_len(attachments: &[Attachment]) -> usize {
    let mut counter = Count(0);
    write_attachments(&mut counter, attachments).expect("counting writes cannot fail");
    counter.0
}

struct Count(usize);

impl Write for Count {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn json_text(out: Vec<u8>) -> String {
    String::from_utf8(out).expect("JSON text is UTF-8")
}

fn parse_attachments(text: &str) -> Result<Vec<Attachment>, DocumentError> {
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let attachments: Vec<Attachment> = deserializer
        .deserialize_seq(AttachmentsVisitor)
        .map_err(|error| DocumentError(format!("attachments is not JSON: {error}")))?;
    deserializer
        .end()
        .map_err(|error| DocumentError(format!("attachments is not JSON: {error}")))?;
    if attachments.is_empty() {
        return Err(DocumentError("attachments is present but empty".to_owned()));
    }
    Ok(attachments)
}

struct AttachmentsVisitor;

impl<'de> Visitor<'de> for AttachmentsVisitor {
    type Value = Vec<Attachment>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an array of attachments")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<Attachment>, A::Error> {
        let mut attachments = Vec::with_capacity(seq.size_hint().unwrap_or(0));
        while let Some(attachment) = seq.next_element::<Attachment>()? {
            attachments.push(attachment);
        }
        Ok(attachments)
    }
}

impl<'de> Deserialize<'de> for Attachment {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(AttachmentVisitor)
    }
}

struct AttachmentVisitor;

impl<'de> Visitor<'de> for AttachmentVisitor {
    type Value = Attachment;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an attachment object holding path, name and size")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Attachment, A::Error> {
        let mut path: Option<String> = None;
        let mut name: Option<String> = None;
        let mut size: Option<u64> = None;
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "path" => {
                    if path.is_some() {
                        return Err(de::Error::custom("an attachment repeats the path"));
                    }
                    let value: String = map.next_value()?;
                    if !absolute_path_text(&value) {
                        return Err(de::Error::custom(
                            "an attachment path is not an absolute path",
                        ));
                    }
                    path = Some(value);
                }
                "name" => {
                    if name.is_some() {
                        return Err(de::Error::custom("an attachment repeats the name"));
                    }
                    let value: String = map.next_value()?;
                    if !bare_name(&value) {
                        return Err(de::Error::custom(format!(
                            "an attachment name `{value}` is not an ordinary file name"
                        )));
                    }
                    name = Some(value);
                }
                "size" => {
                    if size.is_some() {
                        return Err(de::Error::custom("an attachment repeats the size"));
                    }
                    size = Some(map.next_value()?);
                }
                _ => {
                    return Err(de::Error::custom(
                        "an attachment must hold exactly path, name and size",
                    ));
                }
            }
        }
        let path = path.ok_or_else(|| de::Error::custom("an attachment has no path"))?;
        let name = name.ok_or_else(|| de::Error::custom("an attachment has no name"))?;
        let size = size.ok_or_else(|| de::Error::custom("an attachment has no size"))?;
        Ok(Attachment { path, name, size })
    }
}

/// A file name the attachments folder can hold: one ordinary component, no separator.
pub(crate) fn bare_name(name: &str) -> bool {
    !name.contains('/') && FolderPath::new(name).is_ok()
}

/// Whether a path text is absolute on one of the platforms this crate runs on: a leading `/`, a
/// Windows drive designator or a UNC prefix. The sender's platform may differ from the receiver's.
fn absolute_path_text(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.first() == Some(&b'/')
        || bytes.starts_with(b"\\\\")
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/'))
}

/// Compare the fixed canonical prefix against the front of `text` without allocating it; answers
/// where it ends when it matches.
fn canonical_prefix_end(
    text: &str,
    id_text: &str,
    content: &str,
    attachments: &[Attachment],
) -> Option<usize> {
    let mut check = PrefixMatch {
        text: text.as_bytes(),
        at: 0,
    };
    write_prefix(&mut check, id_text, content, attachments).ok()?;
    Some(check.at)
}

struct PrefixMatch<'a> {
    text: &'a [u8],
    at: usize,
}

impl Write for PrefixMatch<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.text[self.at..].starts_with(buf) {
            self.at += buf.len();
            Ok(buf.len())
        } else {
            Err(io::Error::other("the prefix differs"))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The exact extra members of one of this build's documents, whose fixed prefix ends at `end`.
fn exact_extra(text: &str, end: usize) -> Option<&str> {
    let rest = text.get(end..)?;
    if rest == "}" {
        return Some("");
    }
    rest.strip_prefix(',')?.strip_suffix('}')
}

/// Parse a UUID in its standard hyphenated text form, accepting either hex case and keeping no
/// second spelling of the bytes.
pub(crate) fn parse_uuid(text: &str) -> Option<EnvelopeId> {
    let bytes = text.as_bytes();
    if bytes.len() != 36 {
        return None;
    }
    let mut out = [0u8; 16];
    let mut nibbles = 0usize;
    for (index, &byte) in bytes.iter().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if byte != b'-' {
                return None;
            }
            continue;
        }
        let digit = hex_digit(byte)?;
        if nibbles.is_multiple_of(2) {
            out[nibbles / 2] = digit << 4;
        } else {
            out[nibbles / 2] |= digit;
        }
        nibbles += 1;
    }
    (nibbles == 32).then(|| EnvelopeId::from_bytes(out))
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Replace every occurrence of each sender path in `content` with the receiving machine's path;
/// longer paths match first so one path that is a prefix of another cannot split it. `None` when
/// the JSON-escaped result would exceed `max_bytes`, so a long replacement cannot allocate without
/// bound before the document ceiling refuses it.
pub(crate) fn rewrite_paths(
    content: &str,
    replacements: &[(&str, &str)],
    max_bytes: usize,
) -> Option<String> {
    let mut patterns: Vec<(&str, &str, usize)> = Vec::with_capacity(replacements.len());
    let mut seen = HashSet::new();
    for &(from, to) in replacements {
        if from.is_empty() || !seen.insert(from) {
            continue;
        }
        patterns.push((from, to, escaped_len(to)));
    }
    if patterns.is_empty() {
        return (escaped_len(content) <= max_bytes).then(|| content.to_owned());
    }
    if content.is_empty() {
        return Some(String::new());
    }
    let best = longest_matches(content.as_bytes(), &patterns);
    let mut out = String::with_capacity(content.len());
    let mut escaped = 0usize;
    let mut at = 0usize;
    while at < content.len() {
        let marker = best[at];
        if marker != 0 {
            let (from, to, to_bytes) = patterns[usize::from(marker - 1)];
            escaped = escaped.checked_add(to_bytes)?;
            if escaped > max_bytes {
                return None;
            }
            out.push_str(to);
            at += from.len();
        } else {
            let character = content[at..].chars().next()?;
            escaped = escaped.checked_add(escaped_char(character))?;
            if escaped > max_bytes {
                return None;
            }
            out.push(character);
            at += character.len_utf8();
        }
    }
    Some(out)
}

/// The trie nodes and their sorted edges, binary-searched by byte.
struct Trie {
    nodes: Vec<TrieNode>,
    edges: Vec<Edge>,
}

#[derive(Clone, Copy)]
struct Edge {
    byte: u8,
    child: u32,
}

struct TrieNode {
    /// The first of this node's `count` sorted edges.
    first: u32,
    fail: u32,
    count: u16,
    /// The pattern index plus one, or zero when no pattern ends here.
    out: u16,
}

/// For each byte position of `content`, the index plus one of the longest pattern that starts
/// there, found by one Aho-Corasick pass over the reversed patterns and reversed content.
fn longest_matches(content: &[u8], patterns: &[(&str, &str, usize)]) -> Vec<u16> {
    let trie = build_trie(patterns);
    let mut best = vec![0u16; content.len()];
    let mut state = 0u32;
    for (reversed_at, &byte) in content.iter().rev().enumerate() {
        loop {
            if let Some(next) = trie.child(state, byte) {
                state = next;
                break;
            }
            if state == 0 {
                break;
            }
            state = trie.nodes[state as usize].fail;
        }
        let out = trie.nodes[state as usize].out;
        if out != 0 {
            let start = content.len() - 1 - reversed_at;
            best[start] = out;
        }
    }
    best
}

/// Build the reversed-pattern trie with each node's children sorted by byte. The metadata ceiling
/// bounds the attachment count and total path bytes, so every marker, node and child index fits
/// its field.
fn build_trie(patterns: &[(&str, &str, usize)]) -> Trie {
    const _: () = assert!(
        MAX_ATTACHMENTS_BY_METADATA <= u16::MAX as usize,
        "the attachment count must fit the trie's u16 marker"
    );
    let mut outs: Vec<u16> = vec![0];
    let mut children: HashMap<(u32, u8), u32> = HashMap::new();
    for (index, (from, _, _)) in patterns.iter().enumerate() {
        let mut node = 0u32;
        for &byte in from.as_bytes().iter().rev() {
            node = if let Some(&child) = children.get(&(node, byte)) {
                child
            } else {
                let child = u32::try_from(outs.len()).expect("the trie fits a u32");
                outs.push(0);
                children.insert((node, byte), child);
                child
            };
        }
        outs[node as usize] = u16::try_from(index + 1).expect("the attachment count fits a u16");
    }
    let mut sorted: Vec<(u32, u8, u32)> = children
        .into_iter()
        .map(|((node, byte), child)| (node, byte, child))
        .collect();
    sorted.sort_unstable();
    let mut nodes: Vec<TrieNode> = outs
        .into_iter()
        .map(|out| TrieNode {
            first: 0,
            fail: 0,
            count: 0,
            out,
        })
        .collect();
    let mut edges: Vec<Edge> = Vec::with_capacity(sorted.len());
    for (node, byte, child) in sorted {
        let node = &mut nodes[node as usize];
        if node.count == 0 {
            node.first = u32::try_from(edges.len()).expect("the trie fits a u32");
        }
        node.count += 1;
        edges.push(Edge { byte, child });
    }
    link_failures(&mut nodes, &edges);
    Trie { nodes, edges }
}

fn link_failures(nodes: &mut [TrieNode], edges: &[Edge]) {
    let mut queue = VecDeque::new();
    let root = &nodes[0];
    let start = root.first as usize;
    for edge in &edges[start..start + usize::from(root.count)] {
        queue.push_back(edge.child);
    }
    while let Some(node) = queue.pop_front() {
        let index = node as usize;
        let fail = nodes[index].fail;
        if nodes[index].out == 0 {
            nodes[index].out = nodes[fail as usize].out;
        }
        let first = nodes[index].first as usize;
        let count = usize::from(nodes[index].count);
        for edge in &edges[first..first + count] {
            let mut target = fail;
            let failure = loop {
                if let Some(next) = trie_child(nodes, edges, target, edge.byte) {
                    break next;
                }
                if target == 0 {
                    break 0;
                }
                target = nodes[target as usize].fail;
            };
            nodes[edge.child as usize].fail = failure;
            queue.push_back(edge.child);
        }
    }
}

fn trie_child(nodes: &[TrieNode], edges: &[Edge], node: u32, byte: u8) -> Option<u32> {
    let node = &nodes[node as usize];
    let start = node.first as usize;
    let slice = &edges[start..start + usize::from(node.count)];
    let index = slice.binary_search_by_key(&byte, |edge| edge.byte).ok()?;
    Some(slice[index].child)
}

impl Trie {
    fn child(&self, node: u32, byte: u8) -> Option<u32> {
        trie_child(&self.nodes, &self.edges, node, byte)
    }
}

/// The bytes `serde_json` spends on one character inside a JSON string.
fn escaped_char(character: char) -> usize {
    match character {
        '"' | '\\' | '\u{8}' | '\t' | '\n' | '\u{c}' | '\r' => 2,
        character if (character as u32) < 0x20 => 6,
        character => character.len_utf8(),
    }
}

/// The bytes `serde_json` spends on `text` inside a JSON string.
fn escaped_len(text: &str) -> usize {
    text.chars().map(escaped_char).sum()
}
