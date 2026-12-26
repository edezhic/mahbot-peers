//! The second level of the peer record: the connection, the pair and the rights. A right belongs to
//! one pair — a machine together with the label naming it — so a machine moved to another label
//! never inherits the previous pair's rights. A right's name is the product's: a bounded printable
//! label the product declares when it opens the machine, and no list of names is fixed here.

use std::fmt;

use crate::identity::Fingerprint;
use crate::peer::record::{MAX_DURATION, Timestamp};
use crate::peer::tlv;
use crate::retry::Retry;

/// Bounded so a peer cannot grow a record with one field, and so a label shown to a person stays a
/// label.
pub const MAX_LABEL_BYTES: usize = 128;

const FACT_MAGIC: &[u8] = b"mahbot-peer-binding";

/// Version one: the placeholder byte the binding fact carries, written and never read.
pub const FACT_VERSION: u8 = 1;

mod fact_tag {
    pub const LABEL: u8 = 0x01;
    pub const DECIDED_AT: u8 = 0x02;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LabelError {
    Empty,
    TooLong { bytes: usize },
    Control,
}

/// Whether `character` would break or reorder the line a label is shown on, the Arabic letter mark
/// included.
pub(crate) fn breaks_a_line(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{061c}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        )
}

impl fmt::Display for LabelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("a label cannot be empty or only whitespace"),
            Self::TooLong { bytes } => {
                write!(
                    f,
                    "a label of {bytes} bytes is longer than {MAX_LABEL_BYTES}"
                )
            }
            Self::Control => {
                f.write_str("a label cannot hold a character that breaks or reorders the line")
            }
        }
    }
}

impl std::error::Error for LabelError {}

/// Constructed only through `Label::new`, so a label that reaches a record or a wire fact is one a
/// person can be shown.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Label(String);

impl Label {
    pub fn new(text: &str) -> Result<Self, LabelError> {
        if text.trim().is_empty() {
            return Err(LabelError::Empty);
        }
        if text.len() > MAX_LABEL_BYTES {
            return Err(LabelError::TooLong { bytes: text.len() });
        }
        if text.chars().any(breaks_a_line) {
            return Err(LabelError::Control);
        }
        Ok(Self(text.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn encode_into(&self, bytes: &mut Vec<u8>) {
        let length = u16::try_from(self.0.len()).expect("a label is at most 128 bytes");
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(self.0.as_bytes());
    }

    pub(crate) fn decode_from(bytes: &[u8]) -> Result<(Self, &[u8]), String> {
        let (length, rest) = bytes
            .split_first_chunk::<2>()
            .ok_or_else(|| "has no label length".to_owned())?;
        let length = usize::from(u16::from_be_bytes(*length));
        let (text, rest) = rest
            .split_at_checked(length)
            .ok_or_else(|| "a label runs past the end".to_owned())?;
        let text = std::str::from_utf8(text).map_err(|_| "a label is not UTF-8".to_owned())?;
        let label = Self::new(text).map_err(|error| error.to_string())?;
        Ok((label, rest))
    }

    /// Bytes after the value are refused rather than read as the value's prefix: a field's shape is
    /// fixed once.
    pub(crate) fn decode_whole(bytes: &[u8]) -> Result<Self, String> {
        let (label, rest) = Self::decode_from(bytes)?;
        if rest.is_empty() {
            Ok(label)
        } else {
            Err("has bytes after its label".to_owned())
        }
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A person's name, distinct from a label so one cannot be passed where the other is meant.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PersonName(Label);

impl PersonName {
    pub fn new(text: &str) -> Result<Self, LabelError> {
        Label::new(text).map(Self)
    }

    #[must_use]
    pub fn label(&self) -> &Label {
        &self.0
    }

    pub(crate) const fn from_label(label: Label) -> Self {
        Self(label)
    }

    pub(crate) fn into_label(self) -> Label {
        self.0
    }
}

impl fmt::Display for PersonName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pair {
    peer: Fingerprint,
    label: Label,
}

impl Pair {
    #[must_use]
    pub fn new(peer: Fingerprint, label: &Label) -> Self {
        Self {
            peer,
            label: label.clone(),
        }
    }

    #[must_use]
    pub fn of_binding(peer: Fingerprint, binding: &Binding) -> Self {
        Self::new(peer, binding.fact().label())
    }

    #[must_use]
    pub fn of_claim(claim: &Claim) -> Self {
        Self {
            peer: claim.peer,
            label: claim.fact.label.clone(),
        }
    }

    pub(crate) const fn from_parts(peer: Fingerprint, label: Label) -> Self {
        Self { peer, label }
    }

    #[must_use]
    pub const fn peer(&self) -> &Fingerprint {
        &self.peer
    }

    #[must_use]
    pub const fn label(&self) -> &Label {
        &self.label
    }
}

/// The most bytes one right's name may occupy; it fits the held-rights projection and a byte
/// stream's request.
pub const MAX_RIGHT_NAME_BYTES: usize = 64;

/// The backstop ceiling on the rights a product may declare; it fits what the wire carries.
pub const MAX_RIGHTS: usize = 64;

const _: () = assert!(
    MAX_RIGHTS <= u8::MAX as usize,
    "the projection's entry count is one byte"
);

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RightNameError {
    Empty,
    TooLong { bytes: usize },
    Character { character: char },
}

impl RightNameError {
    /// The host chose the name, so a retry cannot help.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        Retry::Never
    }

    /// The host chose the name; no person's act on a pair can mend it.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        false
    }
}

impl fmt::Display for RightNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("a right name cannot be empty"),
            Self::TooLong { bytes } => write!(
                f,
                "a right name of {bytes} bytes is longer than {MAX_RIGHT_NAME_BYTES}"
            ),
            Self::Character { character } => {
                write!(f, "a right name cannot hold {character:?}")
            }
        }
    }
}

impl std::error::Error for RightNameError {}

/// One name a product gives a right: a short printable ASCII label, bounded so a record, a
/// projection and a stream request all carry it whole.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RightName(String);

impl RightName {
    /// Refuse an empty or all-space name, one over [`MAX_RIGHT_NAME_BYTES`], and anything that is
    /// not printable ASCII.
    pub fn new(text: &str) -> Result<Self, RightNameError> {
        if text.trim().is_empty() {
            return Err(RightNameError::Empty);
        }
        if text.len() > MAX_RIGHT_NAME_BYTES {
            return Err(RightNameError::TooLong { bytes: text.len() });
        }
        if let Some(character) = text
            .chars()
            .find(|character| !character.is_ascii_graphic() && *character != ' ')
        {
            return Err(RightNameError::Character { character });
        }
        Ok(Self(text.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn encode_into(&self, bytes: &mut Vec<u8>) {
        let length = u16::try_from(self.0.len()).expect("a right name is at most 64 bytes");
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(self.0.as_bytes());
    }

    pub(crate) fn decode_from(bytes: &[u8]) -> Result<(Self, &[u8]), String> {
        let (length, rest) = bytes
            .split_first_chunk::<2>()
            .ok_or_else(|| "has no right name length".to_owned())?;
        let length = usize::from(u16::from_be_bytes(*length));
        let (text, rest) = rest
            .split_at_checked(length)
            .ok_or_else(|| "a right name runs past the end".to_owned())?;
        let text = std::str::from_utf8(text).map_err(|_| "a right name is not UTF-8".to_owned())?;
        let name = Self::new(text).map_err(|error| error.to_string())?;
        Ok((name, rest))
    }
}

impl fmt::Display for RightName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Standing {
    Live,
    Withdrawn(Timestamp),
    /// The moment is the term's end, never when this machine noticed it, so one ending reads the
    /// same however often it is asked.
    Ended(Timestamp),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Term {
    end: Timestamp,
    ended_at: Option<Timestamp>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Right {
    label: Label,
    name: RightName,
    term: Option<Term>,
    issuer: PersonName,
    withdrawn_at: Option<Timestamp>,
}

impl Right {
    pub(crate) fn new(
        label: Label,
        name: RightName,
        expires_at: Option<Timestamp>,
        issuer: PersonName,
    ) -> Self {
        Self {
            label,
            name,
            term: expires_at.map(|end| Term {
                end,
                ended_at: None,
            }),
            issuer,
            withdrawn_at: None,
        }
    }

    #[must_use]
    pub const fn label(&self) -> &Label {
        &self.label
    }

    #[must_use]
    pub const fn name(&self) -> &RightName {
        &self.name
    }

    #[must_use]
    pub const fn expires_at(&self) -> Option<Timestamp> {
        match self.term {
            Some(term) => Some(term.end),
            None => None,
        }
    }

    #[must_use]
    pub const fn issuer(&self) -> &PersonName {
        &self.issuer
    }

    #[must_use]
    pub const fn withdrawn_at(&self) -> Option<Timestamp> {
        self.withdrawn_at
    }

    #[must_use]
    pub const fn ended_at(&self) -> Option<Timestamp> {
        match self.term {
            Some(term) => term.ended_at,
            None => None,
        }
    }

    /// A withdrawal is reported before a term that passed while it was already withdrawn: both stop
    /// it, and the person's act is the one that explains why.
    #[must_use]
    pub(crate) fn standing(&self, now: Timestamp) -> Standing {
        if let Some(at) = self.withdrawn_at {
            return Standing::Withdrawn(at);
        }
        match self.term {
            Some(term) if term.ended_at.is_some() || now >= term.end => Standing::Ended(term.end),
            _ => Standing::Live,
        }
    }

    /// A stored term whose end lies farther away than the crate can wait reads as no term: the
    /// right never ends, and no wait is ever derived from the stored expiry.
    #[must_use]
    pub(crate) fn bounded(mut self, now: Timestamp) -> Self {
        if let Some(term) = self.term
            && term.ended_at.is_none()
            && term.end.unix_seconds().saturating_sub(now.unix_seconds()) > MAX_DURATION.as_secs()
        {
            self.term = None;
        }
        self
    }

    pub(crate) fn withdrawn(mut self, at: Timestamp) -> Self {
        self.withdrawn_at = Some(at);
        self
    }

    pub(crate) fn ended(mut self, at: Timestamp) -> Self {
        self.term = self.term.map(|term| Term {
            ended_at: Some(at),
            ..term
        });
        self
    }

    pub(crate) fn regranted(mut self, expires_at: Option<Timestamp>, issuer: PersonName) -> Self {
        self.term = expires_at.map(|end| Term {
            end,
            ended_at: None,
        });
        self.issuer = issuer;
        self.withdrawn_at = None;
        self
    }

    pub(crate) fn encode_body(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(32);
        self.name.encode_into(&mut body);
        self.label.encode_into(&mut body);
        put_moment(&mut body, self.expires_at());
        self.issuer.label().encode_into(&mut body);
        put_moment(&mut body, self.withdrawn_at);
        put_moment(&mut body, self.ended_at());
        body
    }

    /// The record reads exactly the shape it writes: a right name, the pair's label, the term,
    /// the person who granted it, and its withdrawal and ending moments.
    pub(crate) fn decode_body(body: &[u8]) -> Result<Self, String> {
        let (name, rest) = RightName::decode_from(body)?;
        let (label, rest) = Label::decode_from(rest)?;
        let (expires_at, rest) = take_moment(rest)?;
        let (issuer, rest) = Label::decode_from(rest)?;
        let (withdrawn_at, rest) = take_moment(rest)?;
        let (ended_at, rest) = take_moment(rest)?;
        if !rest.is_empty() {
            return Err("has bytes after the right".to_owned());
        }
        let term = match expires_at {
            Some(end) => Some(Term { end, ended_at }),
            None if ended_at.is_none() => None,
            None => return Err("names an ending with no term".to_owned()),
        };
        Ok(Self {
            label,
            name,
            term,
            issuer: PersonName::from_label(issuer),
            withdrawn_at,
        })
    }
}

fn put_moment(bytes: &mut Vec<u8>, moment: Option<Timestamp>) {
    match moment {
        Some(moment) => {
            bytes.push(1);
            bytes.extend_from_slice(&moment.unix_seconds().to_be_bytes());
        }
        None => bytes.push(0),
    }
}

fn take_moment(bytes: &[u8]) -> Result<(Option<Timestamp>, &[u8]), String> {
    let (&present, rest) = bytes
        .split_first()
        .ok_or_else(|| "has no moment".to_owned())?;
    match present {
        0 => Ok((None, rest)),
        1 => {
            let (seconds, rest) = rest
                .split_first_chunk::<8>()
                .ok_or_else(|| "has a moment shorter than eight bytes".to_owned())?;
            Ok((
                Some(Timestamp::from_unix_seconds(u64::from_be_bytes(*seconds))),
                rest,
            ))
        }
        other => Err(format!("has moment presence {other}")),
    }
}

/// The binding is this machine's own decision, and it is exactly the `Fact` that travels: one field
/// set, one encoder, one decoder, and the record's body is the fact's bytes. What the other side
/// receives is a `Claim` — never authority, and never the other machine's binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    fact: Fact,
}

impl Binding {
    /// The decision moment is not the caller's: the machine stamps it from the clock it was given.
    #[must_use]
    pub const fn new(label: Label) -> Self {
        Self {
            fact: Fact {
                label,
                decided_at: Timestamp::from_unix_seconds(0),
            },
        }
    }

    #[must_use]
    pub(crate) const fn stamped(mut self, at: Timestamp) -> Self {
        self.fact.decided_at = at;
        self
    }

    #[must_use]
    pub const fn fact(&self) -> &Fact {
        &self.fact
    }

    pub(crate) fn encode_body(&self) -> Result<Vec<u8>, String> {
        self.fact.encode().map_err(|error| error.to_string())
    }

    pub(crate) fn decode_body(body: &[u8]) -> Result<Self, String> {
        Fact::decode_stored(body).map(|fact| Self { fact })
    }
}

/// A claim names the pair for this machine's person and grants nothing: nothing is allowed because
/// another machine said so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    peer: Fingerprint,
    fact: Fact,
}

impl Claim {
    #[must_use]
    pub const fn fact(&self) -> &Fact {
        &self.fact
    }

    #[must_use]
    pub const fn decided_at(&self) -> Timestamp {
        self.fact.decided_at
    }
}

/// The binding as it travels and as a record keeps it: `mahbot-peer-binding`, the version
/// placeholder byte, then `[tag][len u16 big-endian][body]` fields: `0x01` the label naming the
/// pair, `0x02` the decision moment (8, seconds). A label is `[len u16][bytes]`. An unknown field
/// tag is refused, as there is no additivity and no forward compatibility.
#[derive(Clone, PartialEq, Eq)]
pub struct Fact {
    label: Label,
    decided_at: Timestamp,
}

impl fmt::Debug for Fact {
    /// The decision moment is printed only once the machine stamped it. Unix second zero is the
    /// sentinel, so a machine whose clock reads the epoch itself renders as unstamped.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut held = f.debug_struct("Fact");
        held.field("label", &self.label);
        if self.decided_at != Timestamp::from_unix_seconds(0) {
            held.field("decided_at", &self.decided_at);
        }
        held.finish()
    }
}

impl Fact {
    pub fn encode(&self) -> Result<Vec<u8>, FactError> {
        let mut bytes = Vec::with_capacity(32);
        bytes.extend_from_slice(FACT_MAGIC);
        bytes.push(FACT_VERSION);
        put_label_field(&mut bytes, fact_tag::LABEL, &self.label)?;
        put_fact_field(
            &mut bytes,
            fact_tag::DECIDED_AT,
            &self.decided_at.unix_seconds().to_be_bytes(),
        )?;
        Ok(bytes)
    }

    /// A missing field, a bad label, a field with bytes after its value, or an unknown tag is a
    /// refusal. A repeated field keeps its last value; `decode_stored` requires canonical bytes
    /// instead.
    pub fn decode(bytes: &[u8]) -> Result<Self, FactError> {
        let rest = bytes.strip_prefix(FACT_MAGIC).ok_or(FactError::Magic)?;
        let (_, rest) = rest.split_first().ok_or(FactError::Magic)?;
        let mut label = None;
        let mut decided_at = None;
        for field in tlv::Fields::new(rest) {
            let (tag, body) = field.map_err(field_fault)?;
            match tag {
                fact_tag::LABEL => label = Some(read_label(tag, body)?),
                fact_tag::DECIDED_AT => {
                    let seconds = tlv::u64_of(tag, body).map_err(field_fault)?;
                    decided_at = Some(Timestamp::from_unix_seconds(seconds));
                }
                _ => {
                    return Err(FactError::Field {
                        tag,
                        detail: "is not a field this build reads".to_owned(),
                    });
                }
            }
        }
        Ok(Self {
            label: label.ok_or(FactError::Missing { field: "label" })?,
            decided_at: decided_at.ok_or(FactError::Missing {
                field: "decision moment",
            })?,
        })
    }

    /// A fact in a record is a field this build wrote, so it is `encode`'s bytes: each field once,
    /// in that order. The check re-encodes what it read, which buys one encoder and one parser
    /// rather than a second parser that could drift from the writer. The placeholder byte is
    /// written and never read, so a stored fact that differs only there is still this build's.
    pub(crate) fn decode_stored(bytes: &[u8]) -> Result<Self, String> {
        let fact = Self::decode(bytes).map_err(|error| error.to_string())?;
        let canonical = fact.encode().map_err(|error| error.to_string())?;
        let body = FACT_MAGIC.len() + 1;
        if canonical.len() == bytes.len() && canonical[body..] == bytes[body..] {
            Ok(fact)
        } else {
            Err("is not a fact this build writes".to_owned())
        }
    }

    #[must_use]
    pub const fn label(&self) -> &Label {
        &self.label
    }

    /// A binding this machine has not stamped yet has no decision moment a host reads.
    #[must_use]
    pub(crate) const fn decided_at(&self) -> Timestamp {
        self.decided_at
    }

    pub(crate) fn claim(self, peer: Fingerprint) -> Claim {
        Claim { peer, fact: self }
    }
}

/// Append one `[tag][len u16][body]` fact field.
fn put_fact_field(bytes: &mut Vec<u8>, tag: u8, body: &[u8]) -> Result<(), FactError> {
    tlv::put(bytes, tag, body).map_err(|error| FactError::Field {
        tag,
        detail: format!("is {} bytes long", error.len),
    })
}

/// Append one fact field holding a label's encoded bytes.
fn put_label_field(bytes: &mut Vec<u8>, tag: u8, label: &Label) -> Result<(), FactError> {
    let mut body = Vec::new();
    label.encode_into(&mut body);
    put_fact_field(bytes, tag, &body)
}

fn field_fault(error: tlv::FieldError) -> FactError {
    FactError::Field {
        tag: error.tag,
        detail: error.detail.to_owned(),
    }
}

/// A value with bytes after it is not this build's shape of the field, so it is refused.
fn read_label(tag: u8, body: &[u8]) -> Result<Label, FactError> {
    Label::decode_whole(body).map_err(|detail| FactError::Field { tag, detail })
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FactError {
    Magic,
    Field { tag: u8, detail: String },
    Missing { field: &'static str },
}

impl fmt::Display for FactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Magic => f.write_str("the bytes are not a connection fact"),
            Self::Field { tag, detail } => write!(f, "fact field {tag:#04x} {detail}"),
            Self::Missing { field } => write!(f, "the fact names no {field}"),
        }
    }
}

impl std::error::Error for FactError {}

impl FactError {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        Retry::Never
    }

    /// Every fault is bytes this build does not read at all.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        false
    }
}

impl LabelError {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        Retry::Never
    }

    /// A label is a name the host passed, so no person's act gives this machine a different one:
    /// the host corrects it.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        false
    }
}
