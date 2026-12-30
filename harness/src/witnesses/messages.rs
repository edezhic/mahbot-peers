//! Message-layer cases: the queue, its format, the offer, the receiver's answers and the rights
//! around them.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::internals::peer::messages;
use mahbot_peers::internals::peer::refusal_step;
use mahbot_peers::internals::peer::{
    Answer, AttachmentError, Decision, Envelope, EnvelopeId, ExtraFieldsError, Floor, Gap,
    MAX_ATTACHMENT_METADATA_BYTES, MAX_BODY_BYTES, MAX_DOCUMENT_BYTES, MAX_EXCHANGE_BYTES,
    MAX_IN_FLIGHT_BYTES, MAX_OFFERS_PER_WINDOW, MAX_QUEUE, MESSAGE_WINDOW, Message, MessageError,
    MessageIdError, MessageMalformed, NoFloor, Operation, Pair, Question, QueueState,
    RECOVERY_DIALS, Refusal, RightName, Speaker, Timestamp, codec, keys,
};
use mahbot_peers::peer::{
    FileStorage, Folder, FolderName, MAX_FILE_BYTES, MAX_RECORD_VALUE_BYTES, MAX_TAKEN,
    MIN_THROTTLE_WAIT, MessageDraft, Retry, TAKEN_RETENTION,
};
use quinn::Connection;

use crate::beacon::TestBeacon;
use crate::clock::block_on;
use crate::connect::TrustSet;
use crate::folders::MemoryFolder;
use crate::machine::Machine;
use crate::messages::{
    Messaging, NOW, attachments_dir, document_content, draft, uuid_text, wait_for, wait_throttled,
};
use crate::pairing;
use crate::runner::Supplies;
use crate::sim::{Sim, within};

use super::connection::Managed;
use super::rights::{label, paired_machines, person};
use super::support::{
    Captured, Ready, StrErr, exchange_frame, holds_bytes, io_error, main_binding, messaging_pair,
    named, offer_frame, pair, pair_both, ready, ready_with_attachments, single_ending,
    spawn_keeper, wait_live, world,
};

async fn dial_pair(
    sim: &Sim,
    main: &Machine,
    laptop: &Machine,
    main_managed: &Managed,
    laptop_managed: &Managed,
) -> Result<Connection, String> {
    let connection = crate::connect::dial(
        sim.clock(),
        &laptop_managed.connections,
        &laptop_managed.endpoint,
        &main.fingerprint(),
    )
    .await
    .str_err()?;
    wait_live(sim, &main_managed.connections, &laptop.fingerprint()).await?;
    wait_live(sim, &laptop_managed.connections, &main.fingerprint()).await?;
    Ok(connection)
}

async fn offer_raw(connection: &Connection, message: &Message) -> Result<Answer, String> {
    let bytes = message.encode().str_err()?;
    offer_bytes(connection, &bytes).await
}

async fn offer_bytes(connection: &Connection, bytes: &[u8]) -> Result<Answer, String> {
    messages::decode_answer(&offer_frame(connection, bytes, ANSWER_BYTES).await?).str_err()
}

/// Comfortably more than the longest answer this build writes, so a longer answer does not turn
/// the rig's read into a failure of its own.
const ANSWER_BYTES: usize = 256;

/// A round is `MESSAGE_POLL` and the service's own sweep is `SWEEP_EVERY`, so a few seconds
/// cannot be the sweep.
const PROMPT: Duration = Duration::from_secs(5);

const LONG: Duration = Duration::from_secs(120);

const MESSAGE_MAGIC: &[u8] = b"mahbot-peer-message";

fn id_bytes(n: u64) -> [u8; 16] {
    *EnvelopeId::parse_uuid(&uuid_text(n))
        .expect("the rig's UUID text is valid")
        .as_bytes()
}

fn uuid_of(id: &[u8; 16]) -> String {
    let mut out = String::with_capacity(36);
    for (index, byte) in id.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn document_with_id(id: &[u8; 16], content: &str) -> String {
    format!(
        "{{\"id\":{},\"content\":{}}}",
        serde_json::to_string(&uuid_of(id)).expect("a UUID text is JSON"),
        serde_json::to_string(content).expect("content is JSON")
    )
}

fn document_text(n: u64, content: &str) -> String {
    document_with_id(&id_bytes(n), content)
}

fn queued_document(id: &[u8; 16], content: &str) -> Vec<u8> {
    document_with_id(id, content).into_bytes()
}

fn numbered_id(index: u64) -> [u8; 16] {
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&index.to_be_bytes());
    id
}

fn queue_key(peer: &Fingerprint, count: u64, at: Timestamp, id: &[u8; 16]) -> String {
    keys::message_queue(peer, count, at.unix_seconds(), at.unix_seconds(), id)
}

fn queue_keys_of(machine: &Machine, peer: &Fingerprint) -> Result<Vec<String>, String> {
    let mut listed = machine
        .storage()
        .list_keys(&keys::message_queue_prefix(peer))
        .map_err(io_error)?;
    listed.sort();
    Ok(listed)
}

fn queue_snapshot(machine: &Machine, peer: &Fingerprint) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut snapshot = Vec::new();
    for key in queue_keys_of(machine, peer)? {
        let value = machine
            .storage()
            .read_key(&key)
            .map_err(io_error)?
            .ok_or_else(|| format!("the queue record `{key}` disappeared"))?;
        snapshot.push((key, value));
    }
    Ok(snapshot)
}

fn queue_values(machine: &Machine, peer: &Fingerprint) -> Result<Vec<Vec<u8>>, String> {
    Ok(queue_snapshot(machine, peer)?
        .into_iter()
        .map(|(_, value)| value)
        .collect())
}

fn last_queue_value(machine: &Machine, peer: &Fingerprint) -> Result<Vec<u8>, String> {
    queue_values(machine, peer)?
        .pop()
        .ok_or_else(|| "the queue holds no records".to_owned())
}

fn plant_queue_record(
    machine: &Machine,
    peer: &Fingerprint,
    id: &[u8; 16],
    count: u64,
    at: Timestamp,
    value: &[u8],
) -> Result<(), String> {
    let key = queue_key(peer, count, at, id);
    machine.storage().write_key(&key, value).map_err(io_error)
}

fn plant_queue_document(
    machine: &Machine,
    peer: &Fingerprint,
    id: &[u8; 16],
    count: u64,
    at: Timestamp,
    content: &str,
) -> Result<(), String> {
    plant_queue_record(machine, peer, id, count, at, &queued_document(id, content))
}

fn restore_snapshot(machine: &Machine, snapshot: &[(String, Vec<u8>)]) -> Result<(), String> {
    for (key, value) in snapshot {
        machine.storage().write_key(key, value).map_err(io_error)?;
    }
    Ok(())
}

fn id_in_bucket(bucket: u8, n: u64) -> [u8; 16] {
    let mut id = [0u8; 16];
    id[0] = bucket & 0x3f;
    id[8..16].copy_from_slice(&n.to_be_bytes());
    id
}

fn plant_taken_entries(
    machine: &Machine,
    peer: &Fingerprint,
    entries: &[([u8; 16], u64)],
) -> Result<(), String> {
    let mut buckets: BTreeMap<u8, Vec<([u8; 16], u64)>> = BTreeMap::new();
    for &(id, at) in entries {
        buckets.entry(keys::bucket(&id)).or_default().push((id, at));
    }
    for (bucket, mut list) in buckets {
        list.sort_by_key(|&(id, at)| (at, id));
        machine
            .storage()
            .write_key(
                &keys::message_taken(peer, bucket),
                &codec::message_taken(&list),
            )
            .map_err(io_error)?;
    }
    Ok(())
}

const PLAN_MAGIC: &[u8] = b"mahbot-peer-attachment-plan";
const RESUME_MAGIC: &[u8] = b"mahbot-peer-attachment-resume";
const ANSWER_MAGIC: &[u8] = b"mahbot-peer-answer";

fn attachment_document(n: u64, content: &str, path: &str, name: &str, size: u64) -> String {
    format!(
        "{{\"id\":{},\"content\":{},\"attachments\":[{{\"path\":{},\"name\":{},\"size\":{size}}}]}}",
        serde_json::to_string(&uuid_text(n)).expect("UUID text is JSON"),
        serde_json::to_string(content).expect("content is JSON"),
        serde_json::to_string(path).expect("path is JSON"),
        serde_json::to_string(name).expect("name is JSON")
    )
}

fn short_frame(magic: &[u8], entries: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for entry in entries {
        body.push(0x01);
        body.extend_from_slice(
            &u16::try_from(entry.len())
                .expect("a short control field fits a u16")
                .to_be_bytes(),
        );
        body.extend_from_slice(entry);
    }
    let mut frame = magic.to_vec();
    frame.push(1);
    frame.extend_from_slice(
        &u32::try_from(body.len())
            .expect("a control frame fits a u32")
            .to_be_bytes(),
    );
    frame.extend_from_slice(&body);
    frame
}

fn plan_frame(digest: &[u8; 32], size: u64) -> Vec<u8> {
    plan_frame_entries(&[(digest, size)])
}

fn plan_frame_entries(entries: &[(&[u8; 32], u64)]) -> Vec<u8> {
    let encoded: Vec<[u8; 40]> = entries
        .iter()
        .map(|(digest, size)| {
            let mut entry = [0u8; 40];
            entry[..32].copy_from_slice(*digest);
            entry[32..].copy_from_slice(&size.to_be_bytes());
            entry
        })
        .collect();
    let refs: Vec<&[u8]> = encoded.iter().map(|entry| entry.as_slice()).collect();
    short_frame(PLAN_MAGIC, &refs)
}

fn parse_resume(body: &[u8]) -> Result<Vec<u64>, String> {
    let mut offsets = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        if rest.len() < 3 {
            return Err("a resume field is shorter than its tag and length".to_owned());
        }
        let tag = rest[0];
        let length = usize::from(u16::from_be_bytes([rest[1], rest[2]]));
        let after = &rest[3..];
        if tag != 0x01 || length != 8 || after.len() < 8 {
            return Err("a resume field is not an eight-byte offset".to_owned());
        }
        offsets.push(u64::from_be_bytes(
            after[..8].try_into().expect("an offset is eight bytes"),
        ));
        rest = &after[8..];
    }
    Ok(offsets)
}

fn digest_of(bytes: &[u8]) -> [u8; 32] {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn delivered_attachment_name(document: &str) -> Result<Option<String>, String> {
    let value: serde_json::Value = serde_json::from_str(document)
        .map_err(|error| format!("the delivered document is not JSON: {error}"))?;
    Ok(value
        .get("attachments")
        .and_then(serde_json::Value::as_array)
        .and_then(|attachments| attachments.first())
        .and_then(|attachment| attachment.get("name"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned))
}

async fn read_wire_frame(
    recv: &mut quinn::RecvStream,
    magic: &[u8],
    cap: usize,
) -> Result<Vec<u8>, String> {
    let mut head = vec![0u8; magic.len() + 5];
    recv.read_exact(&mut head).await.str_err()?;
    if !head.starts_with(magic) || head[magic.len()] != 1 {
        return Err("the frame does not open with the expected magic and form".to_owned());
    }
    let length = usize::try_from(u32::from_be_bytes(
        head[magic.len() + 1..magic.len() + 5]
            .try_into()
            .expect("a frame length is four bytes"),
    ))
    .map_err(|_| "the frame length does not fit this host".to_owned())?;
    if length > cap {
        return Err(format!(
            "the frame declares {length} bytes, more than {cap}"
        ));
    }
    let mut body = vec![0u8; length];
    recv.read_exact(&mut body).await.str_err()?;
    head.extend_from_slice(&body);
    Ok(head)
}

async fn attachment_start(
    connection: &Connection,
    message: &Message,
    plan: &[u8],
) -> Result<(Vec<u64>, quinn::SendStream, quinn::RecvStream), String> {
    let (mut send, mut recv) = connection.open_bi().await.str_err()?;
    send.write_all(&message.encode().str_err()?)
        .await
        .str_err()?;
    let answer_frame = read_wire_frame(&mut recv, ANSWER_MAGIC, ANSWER_BYTES).await?;
    let answer = messages::decode_answer(&answer_frame).str_err()?;
    if answer != Answer::Ready {
        return Err(format!(
            "an attachment offer was answered `{answer:?}`, not ready"
        ));
    }
    send.write_all(plan).await.str_err()?;
    let resume_frame = read_wire_frame(&mut recv, RESUME_MAGIC, 2 * 1024 * 1024).await?;
    let offsets = parse_resume(&resume_frame[RESUME_MAGIC.len() + 5..])?;
    Ok((offsets, send, recv))
}

fn partial_length(dir: &std::path::Path) -> Result<Option<u64>, String> {
    for entry in std::fs::read_dir(dir).map_err(io_error)? {
        let entry = entry.map_err(io_error)?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(".mahbot-attachment-") && name.ends_with(".partial") {
            return Ok(Some(entry.metadata().map_err(io_error)?.len()));
        }
    }
    Ok(None)
}

/// Write one sender file and build the attachment message for it without queueing it, so a case
/// can drive its offer by hand.
fn manual_attachment(
    connected: &Ready,
    sender_files: &tempfile::TempDir,
    number: u64,
    content: &str,
    name: &str,
    bytes: &[u8],
) -> Result<Message, String> {
    let file = sender_files.path().join(name);
    std::fs::write(&file, bytes).map_err(io_error)?;
    let text = file
        .to_str()
        .ok_or("the manual attachment path is not UTF-8")?
        .to_owned();
    let peer = connected.main.fingerprint();
    let envelope = messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(number, content).attachment(file),
    )
    .str_err()?;
    connected
        .laptop_messages
        .messages
        .drop_message(&peer, &envelope.id())
        .str_err()?;
    Message::new(
        envelope,
        attachment_document(number, content, &text, name, bytes.len() as u64),
    )
    .str_err()
}

#[cfg(unix)]
fn queue_inodes(
    machine: &Machine,
    snapshot: &[(String, Vec<u8>)],
) -> Result<Vec<(String, u64)>, String> {
    use std::os::unix::fs::MetadataExt;

    let mut inodes = Vec::with_capacity(snapshot.len());
    for (key, _) in snapshot {
        let path = machine.root.key_path(key).map_err(io_error)?;
        let inode = std::fs::metadata(&path).map_err(io_error)?.ino();
        inodes.push((key.clone(), inode));
    }
    Ok(inodes)
}

fn memory_messaging_pair() -> Result<(Sim, Machine, Machine, Messaging), String> {
    let sim = Sim::new().map_err(io_error)?;
    let main = sim.memory_machine().map_err(io_error)?;
    let laptop = sim.memory_machine().map_err(io_error)?;
    pair_both(&main, &laptop)?;
    let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
    Ok((sim, main, laptop, messaging))
}

fn rewrite(
    frame: &[u8],
    head: usize,
    tag: u8,
    with: impl Fn(&[u8]) -> Vec<u8>,
) -> Result<Vec<u8>, String> {
    let mut out = frame
        .get(..head)
        .ok_or("a frame is shorter than its magic and form")?
        .to_vec();
    let mut rest = &frame[head..];
    let mut replaced = false;
    while !rest.is_empty() {
        let (&each, after_tag) = rest.split_first().ok_or("a field has no tag")?;
        let (length, after_length) = after_tag
            .split_first_chunk::<4>()
            .ok_or("a field has no length")?;
        let length = usize::try_from(u32::from_be_bytes(*length))
            .map_err(|_| "a field is longer than this host can hold".to_owned())?;
        let (body, after_body) = after_length
            .split_at_checked(length)
            .ok_or("a field runs past the end")?;
        if each == tag && !replaced {
            replaced = true;
            let body = with(body);
            out.push(each);
            out.extend_from_slice(
                &u32::try_from(body.len())
                    .map_err(|_| "a rewritten field is longer than a u32".to_owned())?
                    .to_be_bytes(),
            );
            out.extend_from_slice(&body);
        } else {
            out.push(each);
            out.extend_from_slice(
                &u32::try_from(length)
                    .expect("a field read from a frame fits a u32")
                    .to_be_bytes(),
            );
            out.extend_from_slice(body);
        }
        rest = after_body;
    }
    if !replaced {
        return Err(format!("the frame has no {tag:#04x} field to rewrite"));
    }
    Ok(out)
}

pub(crate) fn a_message_is_queued_and_stored_as_written() -> Result<(), String> {
    block_on(async {
        let (_sim, main, laptop, messaging) = messaging_pair()?;
        let peer = main.fingerprint();
        let body = "first line\ncaf\u{e9}\tand a tab\n";
        let first = messages::send(&messaging.messages, &peer, draft(1, body)).str_err()?;
        let second = messages::send(&messaging.messages, &peer, draft(2, body)).str_err()?;
        if first.count() != 1 || second.count() != 2 {
            return Err(format!(
                "the two messages were counted {} and {}, not one and two",
                first.count(),
                second.count()
            ));
        }
        if first.id() == second.id() {
            return Err(format!("both messages are named {}", first.id()));
        }
        if first.composed_at() != NOW || second.composed_at() != NOW {
            return Err("a message was not recorded at the moment it was composed".to_owned());
        }
        let pending = messaging.messages.pending(&peer).str_err()?;
        if pending != vec![first, second] {
            return Err(format!(
                "the queue holds {pending:?}, not the two envelopes in order"
            ));
        }
        let stored = queue_snapshot(&laptop, &peer)?;
        if stored.len() != 2 {
            return Err(format!(
                "the queue holds {} records for two messages, not one record per message",
                stored.len()
            ));
        }
        for n in [1, 2] {
            let expected = document_text(n, body);
            let key = queue_key(&peer, n, NOW, &id_bytes(n));
            if stored[usize::try_from(n - 1).expect("n is one or two")]
                != (key.clone(), expected.as_bytes().to_vec())
            {
                return Err(format!(
                    "the queue does not hold the exact document {expected} in its own record \
                     under {key}: the JSON shape changed or was rendered"
                ));
            }
        }
        let stored_bytes: Vec<u8> = stored
            .iter()
            .flat_map(|(_, value)| value.iter().copied())
            .collect();
        if !holds_bytes(&stored_bytes, "caf\u{e9}".as_bytes()) {
            return Err("the queue record does not hold the content as UTF-8 text".to_owned());
        }
        if holds_bytes(&stored_bytes, b"\\u00e9") {
            return Err("the queue record escaped the content's UTF-8 text".to_owned());
        }
        if holds_bytes(&stored_bytes, b"\"attachments\"") {
            return Err("a message with no attachments carries an attachments key".to_owned());
        }

        // An empty attachment list is the same as none: no attachments key.
        messages::send(
            &messaging.messages,
            &peer,
            draft(3, "empty list").attachments(Vec::<PathBuf>::new()),
        )
        .str_err()?;
        let stored = last_queue_value(&laptop, &peer)?;
        if stored != document_text(3, "empty list").into_bytes()
            || holds_bytes(&stored, b"\"attachments\"")
        {
            return Err("an empty attachment list added an attachments key".to_owned());
        }

        // Empty content is a document with an empty string, not an absent field.
        messages::send(&messaging.messages, &peer, draft(8, "")).str_err()?;
        let stored = last_queue_value(&laptop, &peer)?;
        let empty_document = format!(
            "{{\"id\":{},\"content\":\"\"}}",
            serde_json::to_string(&uuid_text(8)).expect("UUID text is JSON")
        );
        if stored != empty_document.as_bytes() {
            return Err(format!(
                "an empty-content message did not store {empty_document}"
            ));
        }

        // A document that repeats a known key is not one this build reads.
        for duplicate in [
            format!(
                "{{\"id\":{},\"content\":\"a\",\"content\":\"b\"}}",
                serde_json::to_string(&uuid_text(1)).expect("UUID text is JSON")
            ),
            format!(
                "{{\"id\":{},\"id\":{},\"content\":\"a\"}}",
                serde_json::to_string(&uuid_text(1)).expect("UUID text is JSON"),
                serde_json::to_string(&uuid_text(1)).expect("UUID text is JSON")
            ),
            format!(
                "{{\"id\":{},\"content\":\"a\",\"attachments\":[],\"attachments\":[]}}",
                serde_json::to_string(&uuid_text(1)).expect("UUID text is JSON")
            ),
            format!(
                "{{\"id\":{},\"content\":\"a\",\"attachments\":[{{\"path\":\"/a\",\"name\":\"a\",\
                 \"size\":1,\"size\":2}}]}}",
                serde_json::to_string(&uuid_text(1)).expect("UUID text is JSON")
            ),
            format!(
                "{{\"id\":{},\"content\":\"a\",\"attachments\":[{{\"path\":\"/a\",\"path\":\"/b\",\
                 \"name\":\"a\",\"size\":1}}]}}",
                serde_json::to_string(&uuid_text(1)).expect("UUID text is JSON")
            ),
        ] {
            match Message::new(first, duplicate.clone()) {
                Err(MessageError::Document { .. }) => {}
                other => {
                    return Err(format!(
                        "a document repeating a known key was answered {other:?}: {duplicate}"
                    ));
                }
            }
        }

        // The attachments field is present only when there are attachments; an empty array is not
        // a document this build reads.
        let empty_attachments = format!(
            "{{\"id\":{},\"content\":\"a\",\"attachments\":[]}}",
            serde_json::to_string(&uuid_text(1)).expect("UUID text is JSON")
        );
        match Message::new(first, empty_attachments.clone()) {
            Err(MessageError::Document { .. }) => {}
            other => {
                return Err(format!(
                    "a document with an empty attachments array was answered {other:?}: \
                     {empty_attachments}"
                ));
            }
        }

        // An attachment path that is not absolute is not a document this build reads.
        let relative_attachments = format!(
            "{{\"id\":{},\"content\":\"a\",\"attachments\":[{{\"path\":\"note.txt\",\
             \"name\":\"note.txt\",\"size\":1}}]}}",
            serde_json::to_string(&uuid_text(1)).expect("UUID text is JSON")
        );
        match Message::new(first, relative_attachments.clone()) {
            Err(MessageError::Document { .. }) => {}
            other => {
                return Err(format!(
                    "a document with a relative attachment path was answered {other:?}: \
                     {relative_attachments}"
                ));
            }
        }

        // Attachment metadata has the fixed path, name and size shape.
        let send_dir = attachments_dir("send-attachments")?;
        let note = send_dir.path().join("note.txt");
        std::fs::write(&note, b"hello").map_err(io_error)?;
        let note_text = note
            .to_str()
            .ok_or("the attachment path is not UTF-8")?
            .to_owned();
        messages::send(
            &messaging.messages,
            &peer,
            draft(4, "see file").attachment(note.clone()),
        )
        .str_err()?;
        let stored = last_queue_value(&laptop, &peer)?;
        let attachment_document = format!(
            "{{\"id\":{},\"content\":{},\"attachments\":[{{\"path\":{},\"name\":\"note.txt\",\"size\":5}}]}}",
            serde_json::to_string(&uuid_text(4)).expect("UUID text is JSON"),
            serde_json::to_string("see file").expect("content is JSON"),
            serde_json::to_string(&note_text).expect("path is JSON")
        );
        if stored != attachment_document.as_bytes() {
            return Err(format!(
                "the queue record does not hold the attachment document {attachment_document}"
            ));
        }

        // Extra fields are carried verbatim, in their own order and spacing.
        let extra = r#"{ "b" : 2, "a": [1, 2] }"#;
        messages::send(
            &messaging.messages,
            &peer,
            draft(5, "with extra").extra_fields(extra),
        )
        .str_err()?;
        let stored = last_queue_value(&laptop, &peer)?;
        let trimmed = extra.trim();
        let inner = &trimmed[1..trimmed.len() - 1];
        let extra_document = format!(
            "{{\"id\":{},\"content\":{},{inner}}}",
            serde_json::to_string(&uuid_text(5)).expect("UUID text is JSON"),
            serde_json::to_string("with extra").expect("content is JSON")
        );
        if stored != extra_document.as_bytes() {
            return Err(format!(
                "the queue record reformatted or reordered the extra fields: expected \
                 {extra_document}"
            ));
        }

        // The product's UUID text is preserved verbatim, including its case.
        let upper = "AAAAAAAA-0000-4000-8000-00000000000A";
        messages::send(
            &messaging.messages,
            &peer,
            MessageDraft::new(upper, "upper"),
        )
        .str_err()?;
        let stored = last_queue_value(&laptop, &peer)?;
        let upper_document = format!("{{\"id\":\"{upper}\",\"content\":\"upper\"}}");
        if stored != upper_document.as_bytes() {
            return Err(format!(
                "the queue record did not preserve the given UUID text: expected {upper_document}"
            ));
        }

        // A duplicate queued identifier and an invalid one are refused before anything is written.
        let before = queue_snapshot(&laptop, &peer)?;
        let pending_before = messaging.messages.pending(&peer).str_err()?;
        match messages::send(&messaging.messages, &peer, draft(1, "duplicate")) {
            Err(MessageError::DuplicateId { id }) if id.as_bytes() == &id_bytes(1) => {}
            Err(error) => {
                return Err(format!(
                    "a duplicate queued identifier was refused with `{error}`, not as duplicate"
                ));
            }
            Ok(_) => return Err("a duplicate queued identifier was queued twice".to_owned()),
        }
        match messages::send(
            &messaging.messages,
            &peer,
            MessageDraft::new("not-a-uuid", "bad id"),
        ) {
            Err(MessageError::Id {
                reason: MessageIdError::NotUuid,
            }) => {}
            Err(error) => {
                return Err(format!(
                    "a non-UUID identifier was refused with `{error}`, not as not a UUID"
                ));
            }
            Ok(_) => return Err("a non-UUID identifier was queued".to_owned()),
        }
        for (fields, key) in [
            (r#"{"id":"other"}"#, "id"),
            (r#"{"content":"other"}"#, "content"),
            (r#"{"attachments":[]}"#, "attachments"),
        ] {
            match messages::send(
                &messaging.messages,
                &peer,
                draft(6, "reserved").extra_fields(fields),
            ) {
                Err(MessageError::Extra {
                    reason: ExtraFieldsError::ReservedKey { key: found },
                }) if found == key => {}
                Err(error) => {
                    return Err(format!(
                        "extra fields using `{key}` were refused with `{error}`, not as reserved"
                    ));
                }
                Ok(_) => return Err(format!("extra fields using `{key}` were queued")).to_owned(),
            }
        }
        match messages::send(
            &messaging.messages,
            &peer,
            draft(6, "not json").extra_fields("not json"),
        ) {
            Err(MessageError::Extra {
                reason: ExtraFieldsError::NotJson,
            }) => {}
            other => return Err(format!("non-JSON extra fields answered {other:?}")),
        }
        match messages::send(
            &messaging.messages,
            &peer,
            draft(6, "not object").extra_fields("[1, 2]"),
        ) {
            Err(MessageError::Extra {
                reason: ExtraFieldsError::NotObject,
            }) => {}
            other => return Err(format!("non-object extra fields answered {other:?}")),
        }

        // Send-time attachment validation: relative, missing, non-ordinary, total over the
        // one-gibibyte cap and metadata over its cap.
        let relative = "relative.txt";
        match messages::send(
            &messaging.messages,
            &peer,
            draft(7, "relative").attachment(relative),
        ) {
            Err(MessageError::Attachment {
                reason: AttachmentError::Relative { .. },
            }) => {}
            other => return Err(format!("a relative attachment answered {other:?}")),
        }
        let missing = send_dir.path().join("missing.txt");
        match messages::send(
            &messaging.messages,
            &peer,
            draft(7, "missing").attachment(missing),
        ) {
            Err(MessageError::Attachment {
                reason: AttachmentError::Missing { .. },
            }) => {}
            other => return Err(format!("a missing attachment answered {other:?}")),
        }
        let folder = send_dir.path().join("folder");
        std::fs::create_dir(&folder).map_err(io_error)?;
        match messages::send(
            &messaging.messages,
            &peer,
            draft(7, "folder").attachment(folder),
        ) {
            Err(MessageError::Attachment {
                reason: AttachmentError::NotFile { .. },
            }) => {}
            other => return Err(format!("a directory attachment answered {other:?}")),
        }
        #[cfg(unix)]
        {
            let bad_name = send_dir.path().join("bad.");
            std::fs::write(&bad_name, b"x").map_err(io_error)?;
            match messages::send(
                &messaging.messages,
                &peer,
                draft(7, "bad name").attachment(bad_name),
            ) {
                Err(MessageError::Attachment {
                    reason: AttachmentError::InvalidName { .. },
                }) => {}
                other => return Err(format!("a non-ordinary file name answered {other:?}")),
            }
            let target = send_dir.path().join("target.txt");
            std::fs::write(&target, b"x").map_err(io_error)?;
            let link = send_dir.path().join("link.txt");
            std::os::unix::fs::symlink(&target, &link).map_err(io_error)?;
            match messages::send(
                &messaging.messages,
                &peer,
                draft(7, "symlink").attachment(link),
            ) {
                Err(MessageError::Attachment {
                    reason: AttachmentError::NotFile { .. },
                }) => {}
                other => return Err(format!("a symlinked attachment answered {other:?}")),
            }
            use std::os::unix::ffi::OsStringExt;
            let non_utf8 = PathBuf::from(std::ffi::OsString::from_vec(vec![
                b'/', b't', b'm', b'p', b'/', b'b', b'a', b'd', 0xff,
            ]));
            match messages::send(
                &messaging.messages,
                &peer,
                draft(7, "non-UTF-8 path").attachment(non_utf8),
            ) {
                Err(MessageError::Attachment {
                    reason: AttachmentError::NotUtf8 { .. },
                }) => {}
                other => return Err(format!("a non-UTF-8 attachment path answered {other:?}")),
            }
        }
        let huge = send_dir.path().join("huge.bin");
        let file = std::fs::File::create(&huge).map_err(io_error)?;
        file.set_len(MAX_FILE_BYTES + 1).map_err(io_error)?;
        drop(file);
        match messages::send(
            &messaging.messages,
            &peer,
            draft(7, "huge").attachment(huge),
        ) {
            Err(MessageError::Attachment {
                reason: AttachmentError::TotalTooLarge { limit, .. },
            }) if limit == MAX_FILE_BYTES => {}
            other => return Err(format!("an over-cap attachment total answered {other:?}")),
        }
        let long_dir = send_dir
            .path()
            .join("a".repeat(200))
            .join("b".repeat(200))
            .join("c".repeat(200));
        std::fs::create_dir_all(&long_dir).map_err(io_error)?;
        let long_file = long_dir.join(format!("{}.txt", "d".repeat(100)));
        std::fs::write(&long_file, b"x").map_err(io_error)?;
        let long_len = long_file
            .to_str()
            .ok_or("the long attachment path is not UTF-8")?
            .len();
        let repeat = MAX_ATTACHMENT_METADATA_BYTES / long_len.max(1) + 32;
        let many = vec![long_file; repeat];
        match messages::send(
            &messaging.messages,
            &peer,
            draft(7, "many").attachments(many),
        ) {
            Err(MessageError::Attachment {
                reason: AttachmentError::MetadataTooLarge { limit, .. },
            }) if limit == MAX_ATTACHMENT_METADATA_BYTES => {}
            other => return Err(format!("over-cap attachment metadata answered {other:?}")),
        }
        if messaging.messages.pending(&peer).str_err()? != pending_before
            || queue_snapshot(&laptop, &peer)? != before
        {
            return Err("a refused send changed the queue".to_owned());
        }

        let state = messaging.messages.state(&peer).str_err()?;
        if state == QueueState::Empty {
            return Err("a machine with queued messages reports an empty queue".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn a_body_longer_than_the_cap_is_refused() -> Result<(), String> {
    block_on(async {
        let (_sim, main, laptop, messaging) = messaging_pair()?;
        let peer = main.fingerprint();
        let at_cap = "a".repeat(MAX_BODY_BYTES);
        let envelope =
            messages::send(&messaging.messages, &peer, draft(1, at_cap)).map_err(|error| {
                format!("a body of exactly {MAX_BODY_BYTES} bytes was refused: {error}")
            })?;
        let before = queue_snapshot(&laptop, &peer)?;
        let over = "b".repeat(MAX_BODY_BYTES + 1);
        match messages::send(&messaging.messages, &peer, draft(2, over.clone())) {
            Err(MessageError::Body { bytes, limit })
                if bytes == MAX_BODY_BYTES + 1 && limit == MAX_BODY_BYTES => {}
            Err(error) => {
                return Err(format!(
                    "a body of {} bytes was refused with `{error}`, not as over the \
                     {MAX_BODY_BYTES}-byte cap",
                    over.len()
                ));
            }
            Ok(queued) => {
                return Err(format!(
                    "a body of {} bytes was queued as count {}",
                    over.len(),
                    queued.count()
                ));
            }
        }
        let pending = messaging.messages.pending(&peer).str_err()?;
        if pending != vec![envelope] {
            return Err(format!(
                "the queue holds {pending:?} after a refusal, not the one message at the cap"
            ));
        }
        let after = queue_snapshot(&laptop, &peer)?;
        if after != before {
            return Err("a refused body changed the queue records".to_owned());
        }

        // The cap counts content and extra fields together, as the product hands them over.
        let extra = format!("{{\"note\":\"{}\"}}", "e".repeat(1000));
        let room = MAX_BODY_BYTES - extra.len();
        let with_extra = messages::send(
            &messaging.messages,
            &peer,
            draft(3, "c".repeat(room)).extra_fields(extra.clone()),
        )
        .map_err(|error| {
            format!(
                "content and extra fields of exactly {MAX_BODY_BYTES} bytes were refused: {error}"
            )
        })?;
        match messages::send(
            &messaging.messages,
            &peer,
            draft(4, "c".repeat(room + 1)).extra_fields(extra),
        ) {
            Err(MessageError::Body { bytes, limit })
                if bytes == MAX_BODY_BYTES + 1 && limit == MAX_BODY_BYTES => {}
            Err(error) => {
                return Err(format!(
                    "content and extra fields one byte over the cap were refused with `{error}`"
                ));
            }
            Ok(_) => {
                return Err("content and extra fields over the cap were queued".to_owned());
            }
        }
        let pending = messaging.messages.pending(&peer).str_err()?;
        if pending != vec![envelope, with_extra] {
            return Err(format!(
                "the queue holds {pending:?} after a refusal, not the two messages at the cap"
            ));
        }
        if MAX_DOCUMENT_BYTES + 256 > MAX_IN_FLIGHT_BYTES {
            return Err(format!(
                "one maximum-size document ({MAX_DOCUMENT_BYTES} bytes plus framing) does not \
                 fit the {MAX_IN_FLIGHT_BYTES}-byte in-flight budget"
            ));
        }

        // The worst-case escaped document — a body of control characters, each expanded sixfold —
        // travels and arrives byte-exact within the document ceiling.
        let (sim2, beacon) = world()?;
        let connected = ready(&sim2, &beacon, false, Arc::new(NoFloor)).await?;
        connected.serve_laptop();
        connected.serve_main();
        let full = "\u{0001}".repeat(MAX_BODY_BYTES);
        let sent = messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            draft(1, full.clone()),
        )
        .str_err()?;
        let delivered = wait_for(
            &sim2,
            &connected.main_messages.collected,
            1,
            Duration::from_secs(60),
        )
        .await?;
        let escaped = 6 * MAX_BODY_BYTES;
        if delivered.len() != 1
            || delivered[0].envelope.id() != sent.id()
            || delivered[0].document.len() < escaped
            || delivered[0].document.len() > MAX_DOCUMENT_BYTES
            || document_content(&delivered[0].document)? != full
        {
            return Err(format!(
                "the worst-case escaped document arrived as {} bytes, not byte-exact within \
                 {MAX_DOCUMENT_BYTES}",
                delivered
                    .first()
                    .map_or(0, |delivery| delivery.document.len())
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_full_queue_is_refused() -> Result<(), String> {
    block_on(async {
        let (_sim, main, laptop, messaging) = messaging_pair()?;
        let peer = main.fingerprint();
        if MAX_RECORD_VALUE_BYTES < MAX_DOCUMENT_BYTES {
            return Err(format!(
                "the record bound {MAX_RECORD_VALUE_BYTES} is under the largest document \
                 {MAX_DOCUMENT_BYTES}"
            ));
        }
        for index in 0..MAX_QUEUE {
            let id = numbered_id(index as u64);
            plant_queue_document(&laptop, &peer, &id, index as u64 + 1, NOW, "x")?;
        }
        let before = queue_snapshot(&laptop, &peer)?;
        if before.len() != MAX_QUEUE {
            return Err(format!(
                "the planted queue holds {} records, not {MAX_QUEUE}",
                before.len()
            ));
        }
        match messages::send(&messaging.messages, &peer, draft(1, "one too many")) {
            Err(MessageError::Full { limit, .. }) if limit == MAX_QUEUE => {}
            Err(error) => {
                return Err(format!(
                    "a full queue refused with `{error}`, not `full` at {MAX_QUEUE}"
                ));
            }
            Ok(envelope) => {
                return Err(format!(
                    "a full queue accepted count {} as well",
                    envelope.count()
                ));
            }
        }
        let pending = messaging.messages.pending(&peer).str_err()?;
        if pending.len() != MAX_QUEUE {
            return Err(format!(
                "the queue holds {} messages after a refusal, not {MAX_QUEUE}",
                pending.len()
            ));
        }
        if pending.first().map(Envelope::count) != Some(1)
            || pending.last().map(Envelope::count) != Some(MAX_QUEUE as u64)
        {
            return Err("the refusal changed which messages the queue holds".to_owned());
        }
        if queue_snapshot(&laptop, &peer)? != before {
            return Err("the refusal rewrote a record of the full queue".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn the_queue_survives_the_senders_restart() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, mut laptop) = paired_machines(&sim)?;
        let bodies: [&str; 2] = ["the first thing said", "the second thing said"];
        {
            let before = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
            for (index, body) in bodies.iter().enumerate() {
                messages::send(
                    &before.messages,
                    &main.fingerprint(),
                    draft(index as u64 + 1, *body),
                )
                .str_err()?;
            }
        }
        let _moved = laptop.restart().await?;
        laptop.reopen_records()?;
        let after = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let pending = after.messages.pending(&main.fingerprint()).str_err()?;
        if pending.len() != 2 {
            return Err(format!(
                "the reopened queue holds {} messages, not two",
                pending.len()
            ));
        }
        if pending[0].count() != 1 || pending[1].count() != 2 {
            return Err("the reopened queue lost the order of the two messages".to_owned());
        }
        if pending[0].composed_at() != NOW || pending[1].composed_at() != NOW {
            return Err("the reopened queue lost the moment a message was composed".to_owned());
        }
        let stored = queue_values(&laptop, &main.fingerprint())?;
        if stored.len() != 2 {
            return Err(format!(
                "the reopened queue holds {} records, not one per message",
                stored.len()
            ));
        }
        for (index, body) in bodies.iter().enumerate() {
            if stored[index] != document_text(index as u64 + 1, body).into_bytes() {
                return Err("a reopened queue lost a document".to_owned());
            }
        }
        Ok(())
    })
}

/// A record over the value bound is refused by the storage from its length without being read
/// whole or rewritten; deleting the record repairs the peer.
pub(crate) fn a_queue_that_cannot_grow_is_refused() -> Result<(), String> {
    block_on(async {
        let (_sim, main, laptop, messaging) = messaging_pair()?;
        let peer = main.fingerprint();
        let id = id_bytes(70);
        let key = queue_key(&peer, 1, NOW, &id);
        let oversized = MAX_RECORD_VALUE_BYTES + 1;
        laptop
            .storage()
            .write_key(&key, &vec![0u8; oversized])
            .map_err(io_error)?;
        let path = laptop.root.key_path(&key).map_err(io_error)?;
        let error = match messages::head(&messaging.messages, &peer) {
            Err(error) => error,
            Ok(other) => {
                return Err(format!(
                    "a record past the value bound was read as {:?}",
                    other.map(|message| message.envelope().id())
                ));
            }
        };
        let (refused_key, detail) = match &error {
            MessageError::Store { key, source } => (key.clone(), source.detail().to_owned()),
            other => {
                return Err(format!(
                    "a record past the value bound was refused with `{other}`, not as a store \
                     failure"
                ));
            }
        };
        if refused_key != key {
            return Err(format!("a store refusal named {refused_key}, not {key}"));
        }
        let path_text = path.display().to_string();
        if !detail.contains(&path_text) || !detail.contains(&MAX_RECORD_VALUE_BYTES.to_string()) {
            return Err(format!(
                "the store refusal `{detail}` does not name {path_text} and the \
                 {MAX_RECORD_VALUE_BYTES}-byte bound"
            ));
        }
        if error.retry() != Retry::Now || error.person_can_help() {
            return Err(format!(
                "an oversized record's store failure reads retry {:?} and person_can_help {}",
                error.retry(),
                error.person_can_help()
            ));
        }
        let length = std::fs::metadata(&path).map_err(io_error)?.len();
        if length != oversized as u64 {
            return Err(format!(
                "the refusal rewrote the {oversized}-byte oversized record into {length} bytes"
            ));
        }
        laptop.storage().delete_key(&key).map_err(io_error)?;
        let repaired =
            messages::send(&messaging.messages, &peer, draft(1, "after repair")).str_err()?;
        let head = messages::head(&messaging.messages, &peer)
            .str_err()?
            .ok_or("deleting the oversized record left no head")?;
        if head.envelope().id() != repaired.id()
            || head.document() != document_text(1, "after repair")
        {
            return Err("deleting the oversized record did not repair the queue".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn the_product_decides_a_queued_messages_lifetime() -> Result<(), String> {
    block_on(async {
        let (_sim, main, laptop, messaging) = messaging_pair()?;
        let peer = main.fingerprint();
        let first = messages::send(&messaging.messages, &peer, draft(1, "first")).str_err()?;
        let state = messaging.messages.state(&peer).str_err()?;
        if state != QueueState::WaitingForPair {
            return Err(format!(
                "a pair with no binding and no claim reports `{state:?}`, not `WaitingForPair`"
            ));
        }
        messaging.moment.shift(Duration::from_secs(10));
        let second = messages::send(&messaging.messages, &peer, draft(2, "second")).str_err()?;
        let waiting = messaging.messages.waiting(&peer).str_err()?;
        if waiting.len() != 2
            || waiting[0].envelope != first
            || waiting[0].waited != Duration::from_secs(10)
            || waiting[1].envelope != second
            || waiting[1].waited != Duration::ZERO
        {
            return Err(format!(
                "the waiting report is {waiting:?}, not ten seconds for the first and none for the second"
            ));
        }
        let keys_before = queue_keys_of(&laptop, &peer)?;
        let meta_before = laptop
            .storage()
            .read_key(&keys::message_meta(&peer))
            .map_err(io_error)?;
        let pruned = messaging
            .messages
            .prune(&peer, Duration::from_secs(5))
            .str_err()?;
        if pruned != 1 || messaging.messages.pending(&peer).str_err()? != vec![second] {
            return Err(format!(
                "pruning messages older than five seconds dropped {pruned}, not only the ten-second-old first"
            ));
        }
        if queue_keys_of(&laptop, &peer)? != keys_before[1..].to_vec() {
            return Err("pruning one queued message did not delete only its own record".to_owned());
        }
        if laptop
            .storage()
            .read_key(&keys::message_meta(&peer))
            .map_err(io_error)?
            != meta_before
        {
            return Err("pruning a queued message rewrote the queue metadata record".to_owned());
        }
        messaging
            .messages
            .drop_message(&peer, &second.id())
            .str_err()?;
        if !messaging.messages.pending(&peer).str_err()?.is_empty()
            || !queue_keys_of(&laptop, &peer)?.is_empty()
        {
            return Err("dropping one queued message left its record behind".to_owned());
        }
        if laptop
            .storage()
            .read_key(&keys::message_meta(&peer))
            .map_err(io_error)?
            != meta_before
        {
            return Err("dropping a queued message rewrote the queue metadata record".to_owned());
        }
        messaging
            .messages
            .drop_message(&peer, &second.id())
            .str_err()?;

        let third = messages::send(&messaging.messages, &peer, draft(3, "third")).str_err()?;
        messaging.moment.shift(Duration::from_hours(100));
        let fourth = messages::send(&messaging.messages, &peer, draft(4, "fourth")).str_err()?;
        let sweep = messaging.messages.sweep().str_err()?;
        if sweep.withdrawn != 0
            || messaging.messages.pending(&peer).str_err()? != vec![third, fourth]
        {
            return Err("the library dropped a queued message by age on its own".to_owned());
        }
        let pruned = messaging
            .messages
            .prune(&peer, Duration::from_hours(1))
            .str_err()?;
        if pruned != 1 || messaging.messages.pending(&peer).str_err()? != vec![fourth] {
            return Err(format!(
                "pruning messages older than an hour dropped {pruned}, not only the 100-hour-old third"
            ));
        }
        messaging.moment.shift(Duration::from_secs(1));
        let pruned = messaging.messages.prune(&peer, Duration::ZERO).str_err()?;
        if pruned != 1 || !messaging.messages.pending(&peer).str_err()?.is_empty() {
            return Err(
                "pruning messages older than zero seconds did not drop the one-second-old fourth"
                    .to_owned(),
            );
        }

        let fifth = messages::send(&messaging.messages, &peer, draft(5, "fifth")).str_err()?;
        messages::send(&messaging.messages, &peer, draft(6, "sixth")).str_err()?;
        laptop
            .rights()?
            .withdraw_trust(&peer, person("owner")?)
            .str_err()?;
        messaging
            .messages
            .drop_message(&peer, &fifth.id())
            .str_err()?;
        messaging.moment.shift(Duration::from_secs(10));
        let pruned = messaging
            .messages
            .prune(&peer, Duration::from_secs(5))
            .str_err()?;
        if pruned != 1
            || !messaging.messages.pending(&peer).str_err()?.is_empty()
            || messaging.messages.sweep().str_err()?.withdrawn != 0
        {
            return Err(format!(
                "the product's own drop and prune on a withdrawn peer's queue dropped {pruned} and left the rest"
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_withdrawn_trust_drops_the_queue() -> Result<(), String> {
    block_on(async {
        let (_sim, main, laptop, messaging) = messaging_pair()?;
        let main_peer = main.fingerprint();
        let envelope = messages::send(
            &messaging.messages,
            &main_peer,
            draft(1, "said to a machine no longer trusted"),
        )
        .str_err()?;
        let captured = Captured::default();
        let _guard = tracing::subscriber::set_default(captured.clone());
        laptop
            .rights()?
            .withdraw_trust(&main.fingerprint(), person("owner")?)
            .str_err()?;
        let sweep = messaging.messages.sweep().str_err()?;
        if sweep.withdrawn != 1 {
            return Err(format!(
                "the sweep dropped {} withdrawn messages, not one",
                sweep.withdrawn
            ));
        }
        if !messaging
            .messages
            .pending(&main.fingerprint())
            .str_err()?
            .is_empty()
        {
            return Err(
                "a queue for a machine this one no longer trusts is still there".to_owned(),
            );
        }
        match messages::send(
            &messaging.messages,
            &main.fingerprint(),
            draft(2, "still there?"),
        ) {
            Err(MessageError::Refused(Refusal::TrustWithdrawn)) => {}
            Err(error) => {
                return Err(format!(
                    "a message to a withdrawn machine was refused with `{error}`, not as withdrawn"
                ));
            }
            Ok(_) => return Err("a message to a withdrawn machine was queued".to_owned()),
        }

        // A whole queue dropped at once is gone on the next sweep.
        let (_sim, main, laptop, messaging) = messaging_pair()?;
        let second_peer = main.fingerprint();
        for index in 0..MAX_QUEUE {
            let id = numbered_id(index as u64);
            let count = index as u64 + 1;
            plant_queue_document(&laptop, &second_peer, &id, count, NOW, "x")?;
        }
        laptop
            .rights()?
            .withdraw_trust(&main.fingerprint(), person("owner")?)
            .str_err()?;
        let sweep = messaging.messages.sweep().str_err()?;
        if sweep.withdrawn != MAX_QUEUE {
            return Err(format!(
                "the sweep dropped {} withdrawn messages, not {MAX_QUEUE}",
                sweep.withdrawn
            ));
        }
        if !messaging
            .messages
            .pending(&main.fingerprint())
            .str_err()?
            .is_empty()
        {
            return Err("a queue of withdrawn messages is still there".to_owned());
        }
        let events = captured.events();
        let dropped = named(&events, "message_dropped");
        let sender = format!("peer={main_peer}");
        let first = format!("message_id={}", envelope.id());
        let first_dropped: Vec<&str> = dropped
            .iter()
            .copied()
            .filter(|fields| fields.contains(&sender))
            .collect();
        if first_dropped.len() != 1
            || !first_dropped[0].contains(&first)
            || !first_dropped[0].contains("reason=\"trust_withdrawn\"")
        {
            return Err(format!(
                "the sweep emitted {first_dropped:?} for the withdrawn message, not one event \
                 naming it and the withdrawal"
            ));
        }
        let whole = format!("peer={second_peer}");
        let whole_dropped: Vec<&str> = dropped
            .iter()
            .copied()
            .filter(|fields| fields.contains(&whole))
            .collect();
        if whole_dropped.len() != MAX_QUEUE
            || whole_dropped
                .iter()
                .any(|fields| !fields.contains("reason=\"trust_withdrawn\""))
        {
            return Err(format!(
                "the whole-queue sweep emitted {} message_dropped events, not one per message \
                 naming the withdrawal",
                whole_dropped.len()
            ));
        }
        Ok(())
    })
}

pub(crate) fn the_service_sweeps_its_own_queue() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            draft(1, "for a machine this one stops trusting"),
        )
        .str_err()?;
        connected.serve_laptop();
        connected
            .laptop
            .rights()?
            .withdraw_trust(&connected.main.fingerprint(), person("owner")?)
            .str_err()?;
        sim.clock().advance(Duration::from_secs(31)).await;
        let pending = connected
            .laptop_messages
            .messages
            .pending(&connected.main.fingerprint())
            .str_err()?;
        if !pending.is_empty() {
            return Err(format!(
                "a running service kept {} messages for a machine this one no longer trusts",
                pending.len()
            ));
        }
        if !connected.laptop_messages.collected.deliveries().is_empty() {
            return Err("a queue dropped by the service still delivered something".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn a_message_for_a_closed_pair_is_refused() -> Result<(), String> {
    block_on(async {
        let (_sim, main, laptop, messaging) = messaging_pair()?;
        let store = laptop.records();
        for _ in 0..3 {
            store.record_failure(&main.fingerprint()).str_err()?;
        }
        if !store.is_closed(&main.fingerprint()) {
            return Err("three failed comparisons did not close the pair".to_owned());
        }
        match messages::send(
            &messaging.messages,
            &main.fingerprint(),
            draft(1, "to a pair nobody can reopen"),
        ) {
            Err(MessageError::Refused(Refusal::Closed)) => {}
            Err(error) => {
                return Err(format!(
                    "a message to a closed pair was refused with `{error}`, not as closed"
                ));
            }
            Ok(queued) => {
                return Err(format!(
                    "a message to a closed pair was queued as count {}",
                    queued.count()
                ));
            }
        }
        if !messaging
            .messages
            .pending(&main.fingerprint())
            .str_err()?
            .is_empty()
        {
            return Err("a message refused for a closed pair was written to the queue".to_owned());
        }
        laptop
            .rights()?
            .withdraw_trust(&main.fingerprint(), person("owner")?)
            .str_err()?;
        match messages::send(
            &messaging.messages,
            &main.fingerprint(),
            draft(2, "to a machine no longer trusted"),
        ) {
            Err(MessageError::Refused(Refusal::TrustWithdrawn)) => Ok(()),
            Err(error) => Err(format!(
                "a message to a withdrawn trust was refused with `{error}`, not as withdrawn"
            )),
            Ok(_) => Err("a message to a withdrawn trust was queued".to_owned()),
        }
    })
}

pub(crate) fn the_same_envelope_reaches_the_caller_once() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let (main, laptop) = paired_machines(&sim)?;
        main.rights()?
            .bind(&laptop.fingerprint(), main_binding(&label("admin")?)?)
            .str_err()?;
        main.rights()?
            .grant(
                &pair(&laptop, &label("admin")?),
                crate::rights::write(),
                person("egor")?,
                None,
            )
            .str_err()?;
        let main_managed = Managed::start(&sim, &beacon, &main, &main.records())?;
        let laptop_managed = Managed::start(&sim, &beacon, &laptop, &laptop.records())?;
        let main_messages = Messaging::open(&sim, &main, Arc::new(NoFloor))?;
        let laptop_messages = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let connection = dial_pair(&sim, &main, &laptop, &main_managed, &laptop_managed).await?;
        main_messages.serve(&main_managed.connections, &laptop);
        let envelope = messages::send(
            &laptop_messages.messages,
            &main.fingerprint(),
            draft(1, "hello"),
        )
        .str_err()?;
        let message = Message::new(envelope, document_text(1, "hello")).str_err()?;
        let answers = within(&sim, Duration::from_secs(60), async {
            let mut answers = Vec::with_capacity(3);
            for _ in 0..3 {
                answers.push(offer_raw(&connection, &message).await?);
            }
            Ok::<Vec<Answer>, String>(answers)
        })
        .await??;
        if answers != vec![Answer::Taken, Answer::AlreadyTaken, Answer::AlreadyTaken] {
            return Err(format!(
                "three offers of one envelope were answered {answers:?}, not taken then twice \
                 already taken"
            ));
        }
        let bumped = rewrite(
            &message.encode().str_err()?,
            MESSAGE_MAGIC.len() + 5,
            0x02,
            |_| 2u64.to_be_bytes().to_vec(),
        )?;
        let answer = within(
            &sim,
            Duration::from_secs(60),
            offer_bytes(&connection, &bumped),
        )
        .await??;
        if answer != Answer::AlreadyTaken {
            return Err(format!(
                "an already-taken identifier offered under a higher count was answered \
                 `{answer:?}`, not already taken"
            ));
        }
        // The retry raises the receiver's high-water count to the count it carried: an earlier
        // attempt may have written the taken set and crashed before raising the mark.
        let meta = main
            .storage()
            .read_key(&keys::message_meta(&laptop.fingerprint()))
            .map_err(io_error)?;
        if meta != Some(codec::message_meta(1, 2)) {
            return Err(format!(
                "an already-taken offer under count two left the receiver's queue metadata \
                 {meta:?} instead of last count 2"
            ));
        }
        let rewound_id = [0xab; 16];
        let rewound = rewrite(
            &rewrite(
                &message.encode().str_err()?,
                MESSAGE_MAGIC.len() + 5,
                0x01,
                |_| rewound_id.to_vec(),
            )?,
            MESSAGE_MAGIC.len() + 5,
            0x04,
            |_| document_with_id(&rewound_id, "hello").into_bytes(),
        )?;
        let answer = within(
            &sim,
            Duration::from_secs(60),
            offer_bytes(&connection, &rewound),
        )
        .await??;
        if answer != Answer::Taken {
            return Err(format!(
                "a fresh identifier under a count already taken was answered `{answer:?}`, not \
                 taken"
            ));
        }
        let delivered = main_messages.collected.deliveries();
        if delivered.len() != 2 {
            return Err(format!(
                "the receiver's caller was handed {} messages, not the two that were offered \
                 under fresh identifiers",
                delivered.len()
            ));
        }
        if delivered[1].envelope.count() != 1 || delivered[1].gap != Some(Gap::Rewound) {
            return Err(format!(
                "a fresh identifier under a taken count arrived as count {} with gap {:?}, not \
                 as a declared rewind",
                delivered[1].envelope.count(),
                delivered[1].gap
            ));
        }
        let delivery = &delivered[0];
        if delivery.envelope.id() != envelope.id()
            || delivery.envelope.count() != envelope.count()
            || document_content(&delivery.document)? != "hello"
            || delivery.sender != laptop.fingerprint()
        {
            return Err(format!(
                "the delivery is not the message offered: {delivery:?}"
            ));
        }

        // The sender may queue the same identifier again once its own queue no longer holds it;
        // the receiver answers already taken and the sender treats that as delivered.
        laptop_messages
            .messages
            .drop_message(&main.fingerprint(), &envelope.id())
            .str_err()?;
        let again = messages::send(
            &laptop_messages.messages,
            &main.fingerprint(),
            MessageDraft::new(uuid_text(1), "hello again"),
        )
        .str_err()?;
        if again.id() != envelope.id() {
            return Err("the reused UUID text named another identifier".to_owned());
        }
        laptop_messages.serve(&laptop_managed.connections, &main);
        crate::messages::wait_empty(
            &sim,
            &laptop_messages.messages,
            &main.fingerprint(),
            Duration::from_secs(60),
        )
        .await?;
        if main_messages.collected.len() != 2 {
            return Err(format!(
                "an already-taken identifier was delivered again: the receiver's caller holds {} \
                 messages, not two",
                main_messages.collected.len()
            ));
        }
        Ok(())
    })
}

struct AttachmentRig {
    sim: Sim,
    connected: Ready,
    main_attachments: tempfile::TempDir,
    _laptop_attachments: tempfile::TempDir,
    sender_files: tempfile::TempDir,
    receiver: Messaging,
    peer: Fingerprint,
}

async fn taken_identifiers_survive_restart() -> Result<(), String> {
    let (sim, beacon) = world()?;
    let (mut main, laptop) = paired_machines(&sim)?;
    main.rights()?
        .bind(&laptop.fingerprint(), main_binding(&label("admin")?)?)
        .str_err()?;
    main.rights()?
        .grant(
            &pair(&laptop, &label("admin")?),
            crate::rights::write(),
            person("egor")?,
            None,
        )
        .str_err()?;
    let mut main_managed = Managed::start(&sim, &beacon, &main, &main.records())?;
    let laptop_managed = Managed::start(&sim, &beacon, &laptop, &laptop.records())?;
    let laptop_messages = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
    let connection = dial_pair(&sim, &main, &laptop, &main_managed, &laptop_managed).await?;
    let envelope = messages::send(
        &laptop_messages.messages,
        &main.fingerprint(),
        draft(1, "taken once"),
    )
    .str_err()?;
    let message = Message::new(envelope, document_text(1, "taken once")).str_err()?;
    {
        let before = Messaging::open(&sim, &main, Arc::new(NoFloor))?;
        before.serve(&main_managed.connections, &laptop);
        let answer = within(
            &sim,
            Duration::from_secs(60),
            offer_raw(&connection, &message),
        )
        .await??;
        if answer != Answer::Taken {
            return Err(format!(
                "the first offer was answered `{answer:?}`, not taken"
            ));
        }
        if before.collected.len() != 1 {
            return Err("the first offer was not handed to the caller".to_owned());
        }
    }
    let remembered = main.addr();
    drop(main_managed);
    let moved = main.restart().await?;
    if moved != remembered {
        main.rebind(remembered).map_err(|error| {
            format!("the restarted machine could not take its address back: {error}")
        })?;
    }
    main_managed = Managed::start(&sim, &beacon, &main, &main.records())?;
    let after = Messaging::open(&sim, &main, Arc::new(NoFloor))?;
    after.serve(&main_managed.connections, &laptop);
    let connection = dial_pair(&sim, &main, &laptop, &main_managed, &laptop_managed).await?;
    let answer = within(
        &sim,
        Duration::from_secs(60),
        offer_raw(&connection, &message),
    )
    .await??;
    if answer != Answer::AlreadyTaken {
        return Err(format!(
            "a restarted machine answered the same envelope `{answer:?}`, not already taken"
        ));
    }
    let bumped = rewrite(
        &message.encode().str_err()?,
        MESSAGE_MAGIC.len() + 5,
        0x02,
        |_| 2u64.to_be_bytes().to_vec(),
    )?;
    let answer = within(
        &sim,
        Duration::from_secs(60),
        offer_bytes(&connection, &bumped),
    )
    .await??;
    if answer != Answer::AlreadyTaken {
        return Err(format!(
            "a restarted machine answered a renumbered identifier `{answer:?}`, not already \
                 taken"
        ));
    }
    let rewound_id = [0xcd; 16];
    let rewound = rewrite(
        &rewrite(
            &message.encode().str_err()?,
            MESSAGE_MAGIC.len() + 5,
            0x01,
            |_| rewound_id.to_vec(),
        )?,
        MESSAGE_MAGIC.len() + 5,
        0x04,
        |_| document_with_id(&rewound_id, "taken once").into_bytes(),
    )?;
    let answer = within(
        &sim,
        Duration::from_secs(60),
        offer_bytes(&connection, &rewound),
    )
    .await??;
    if answer != Answer::Taken {
        return Err(format!(
            "a restarted machine answered a fresh identifier under a taken count \
                 `{answer:?}`, not taken"
        ));
    }
    let handed = after.collected.deliveries();
    if handed.len() != 1 || handed[0].envelope.count() != 1 || handed[0].gap != Some(Gap::Rewound) {
        return Err(format!(
            "a restarted machine handed its caller {handed:?}, not the one rewound message \
                 with its count declared"
        ));
    }
    Ok(())
}

async fn attachment_transfers_survive_restart() -> Result<AttachmentRig, String> {
    // An attachment transfer interrupted after a partial is written resumes from the
    // receiver's offset once the receiver layer restarts; a changed file restarts from zero
    // instead of splicing.
    let (sim2, beacon2) = world()?;
    let main_attachments = attachments_dir("resume-main-attachments")?;
    let laptop_attachments = attachments_dir("resume-laptop-attachments")?;
    let sender_files = attachments_dir("resume-sender-files")?;
    let connected = ready_with_attachments(
        &sim2,
        &beacon2,
        false,
        Arc::new(NoFloor),
        Some(main_attachments.path().to_path_buf()),
        Some(laptop_attachments.path().to_path_buf()),
    )
    .await?;
    let peer = connected.main.fingerprint();
    connected.serve_main();
    let big_file = sender_files.path().join("big.bin");
    let big: Vec<u8> = (0..12 * 1024 * 1024)
        .map(|index| u8::try_from(index % 251).expect("a byte"))
        .collect();
    std::fs::write(&big_file, &big).map_err(io_error)?;
    let big_text = big_file
        .to_str()
        .ok_or("the resume attachment path is not UTF-8")?
        .to_owned();
    let big_envelope = messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(1, "resume").attachment(big_file.clone()),
    )
    .str_err()?;
    connected
        .laptop_messages
        .messages
        .drop_message(&peer, &big_envelope.id())
        .str_err()?;
    let big_message = Message::new(
        big_envelope,
        attachment_document(1, "resume", &big_text, "big.bin", big.len() as u64),
    )
    .str_err()?;
    let big_plan = plan_frame(&digest_of(&big), big.len() as u64);
    let connection = wait_live(&sim2, &connected.laptop_managed.connections, &peer).await?;
    let (offsets, mut send, _recv) = attachment_start(&connection, &big_message, &big_plan).await?;
    if offsets != vec![0] {
        return Err(format!(
            "a first attachment attempt resumed from {offsets:?}, not zero"
        ));
    }
    let prefix = 256 * 1024;
    send.write_all(&big[..prefix]).await.str_err()?;
    let mut waited = Duration::ZERO;
    loop {
        if partial_length(main_attachments.path())?.is_some_and(|length| length > 0) {
            break;
        }
        if waited >= Duration::from_secs(60) {
            return Err("the receiver wrote no partial attachment file".to_owned());
        }
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        sim2.clock().advance(Duration::from_millis(100)).await;
        waited += Duration::from_millis(100);
    }
    connection.close(0u32.into(), b"cut mid-attachment");
    drop(send);
    drop(_recv);
    let laptop_peer = connected.laptop.fingerprint();
    wait_live(&sim2, &connected.main_managed.connections, &laptop_peer).await?;
    wait_live(&sim2, &connected.laptop_managed.connections, &peer).await?;
    connected.main_messages.stop();
    let receiver = Messaging::open_with_attachments(
        &sim2,
        &connected.main,
        Arc::new(NoFloor),
        Some(main_attachments.path().to_path_buf()),
    )?;
    receiver.serve(&connected.main_managed.connections, &connected.laptop);
    let states = std::fs::read_dir(main_attachments.path())
        .map_err(io_error)?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(".state"))
        .count();
    let cut_len = partial_length(main_attachments.path())?
        .ok_or("the interrupted attachment left no partial file")?;
    if states != 1 || cut_len == 0 || cut_len >= big.len() as u64 {
        return Err(format!(
            "the interrupted attachment left {states} state files and a {cut_len}-byte \
                 partial, not one state and a partial short of {}",
            big.len()
        ));
    }
    let connection = wait_live(&sim2, &connected.laptop_managed.connections, &peer).await?;
    let (offsets, mut send, mut recv) =
        attachment_start(&connection, &big_message, &big_plan).await?;
    if offsets != vec![cut_len] {
        return Err(format!(
            "a resumed attachment asked for offsets {offsets:?}, not the receiver's {cut_len}"
        ));
    }
    send.write_all(&big[cut_len as usize..]).await.str_err()?;
    send.finish().str_err()?;
    let final_frame = read_wire_frame(&mut recv, ANSWER_MAGIC, ANSWER_BYTES).await?;
    let final_answer = messages::decode_answer(&final_frame).str_err()?;
    if final_answer != Answer::Taken {
        return Err(format!(
            "a resumed attachment was answered `{final_answer:?}`, not taken"
        ));
    }
    let published = main_attachments.path().join("big.bin");
    if std::fs::read(&published).map_err(io_error)? != big {
        return Err("a resumed attachment did not publish the whole file's bytes".to_owned());
    }
    if partial_length(main_attachments.path())?.is_some() {
        return Err("a resumed attachment left its partial file behind".to_owned());
    }
    let first_delivery = receiver.collected.deliveries();
    if first_delivery.len() != 1 || document_content(&first_delivery[0].document)? != "resume" {
        return Err(format!(
            "a resumed attachment delivered {first_delivery:?}, not one rewritten document"
        ));
    }

    // A changed file between attempts has a different digest, so the receiver restarts from
    // zero instead of splicing the new bytes onto the old partial.
    let changed_file = sender_files.path().join("changed.bin");
    let old_bytes = vec![b'a'; 1024 * 1024];
    let new_bytes = vec![b'b'; 1024 * 1024];
    std::fs::write(&changed_file, &old_bytes).map_err(io_error)?;
    let changed_text = changed_file
        .to_str()
        .ok_or("the changed attachment path is not UTF-8")?
        .to_owned();
    let changed_envelope = messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(2, "changed").attachment(changed_file.clone()),
    )
    .str_err()?;
    connected
        .laptop_messages
        .messages
        .drop_message(&peer, &changed_envelope.id())
        .str_err()?;
    let changed_message = Message::new(
        changed_envelope,
        attachment_document(
            2,
            "changed",
            &changed_text,
            "changed.bin",
            old_bytes.len() as u64,
        ),
    )
    .str_err()?;
    let old_plan = plan_frame(&digest_of(&old_bytes), old_bytes.len() as u64);
    let connection = wait_live(&sim2, &connected.laptop_managed.connections, &peer).await?;
    let (offsets, mut send, _recv) =
        attachment_start(&connection, &changed_message, &old_plan).await?;
    if offsets != vec![0] {
        return Err(format!(
            "a first changed-file attempt resumed from {offsets:?}, not zero"
        ));
    }
    let changed_prefix = 128 * 1024;
    send.write_all(&old_bytes[..changed_prefix])
        .await
        .str_err()?;
    let mut waited = Duration::ZERO;
    loop {
        if partial_length(main_attachments.path())?.is_some_and(|length| length > 0) {
            break;
        }
        if waited >= Duration::from_secs(60) {
            return Err("the receiver wrote no partial changed file".to_owned());
        }
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        sim2.clock().advance(Duration::from_millis(100)).await;
        waited += Duration::from_millis(100);
    }
    connected.main_managed.connections.disconnect(&laptop_peer);
    drop(send);
    drop(_recv);
    wait_live(&sim2, &connected.main_managed.connections, &laptop_peer).await?;
    wait_live(&sim2, &connected.laptop_managed.connections, &peer).await?;
    sim2.clock().advance(Duration::from_secs(3)).await;
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    std::fs::write(&changed_file, &new_bytes).map_err(io_error)?;
    let new_plan = plan_frame(&digest_of(&new_bytes), new_bytes.len() as u64);
    let connection = wait_live(&sim2, &connected.laptop_managed.connections, &peer).await?;
    let (offsets, mut send, mut recv) =
        attachment_start(&connection, &changed_message, &new_plan).await?;
    if offsets != vec![0] {
        return Err(format!(
            "a changed attachment between attempts resumed from {offsets:?}, not zero"
        ));
    }
    send.write_all(&new_bytes).await.str_err()?;
    send.finish().str_err()?;
    let final_frame = read_wire_frame(&mut recv, ANSWER_MAGIC, ANSWER_BYTES).await?;
    let final_answer = messages::decode_answer(&final_frame).str_err()?;
    if final_answer != Answer::Taken {
        return Err(format!(
            "a changed attachment was answered `{final_answer:?}`, not taken"
        ));
    }
    let changed_published = main_attachments.path().join("changed.bin");
    if std::fs::read(&changed_published).map_err(io_error)? != new_bytes {
        return Err(
            "a changed attachment spliced the old partial with the new bytes instead of \
                 restarting"
                .to_owned(),
        );
    }
    let deliveries = receiver.collected.deliveries();
    if deliveries.len() != 2 || document_content(&deliveries[1].document)? != "changed" {
        return Err(format!(
            "a changed attachment delivered {deliveries:?}, not a second rewritten document"
        ));
    }
    if partial_length(main_attachments.path())?.is_some() {
        return Err("a changed attachment left its partial file behind".to_owned());
    }

    // A digest mismatch is answered as an attachment failure and the mismatched partial is
    // removed, so a later attempt does not splice onto bytes that failed verification.
    let mismatch_file = sender_files.path().join("mismatch.bin");
    let good_bytes = b"good";
    let evil_bytes = b"evil";
    std::fs::write(&mismatch_file, good_bytes).map_err(io_error)?;
    let mismatch_text = mismatch_file
        .to_str()
        .ok_or("the mismatch attachment path is not UTF-8")?
        .to_owned();
    let mismatch_envelope = messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(3, "mismatch").attachment(mismatch_file.clone()),
    )
    .str_err()?;
    connected
        .laptop_messages
        .messages
        .drop_message(&peer, &mismatch_envelope.id())
        .str_err()?;
    let mismatch_message = Message::new(
        mismatch_envelope,
        attachment_document(
            3,
            "mismatch",
            &mismatch_text,
            "mismatch.bin",
            good_bytes.len() as u64,
        ),
    )
    .str_err()?;
    let mismatch_plan = plan_frame(&digest_of(good_bytes), good_bytes.len() as u64);
    let connection = wait_live(&sim2, &connected.laptop_managed.connections, &peer).await?;
    let (offsets, mut send, mut recv) =
        attachment_start(&connection, &mismatch_message, &mismatch_plan).await?;
    if offsets != vec![0] {
        return Err(format!(
            "a digest-mismatch attempt resumed from {offsets:?}, not zero"
        ));
    }
    send.write_all(evil_bytes).await.str_err()?;
    send.finish().str_err()?;
    let final_frame = read_wire_frame(&mut recv, ANSWER_MAGIC, ANSWER_BYTES).await?;
    let final_answer = messages::decode_answer(&final_frame).str_err()?;
    if final_answer != (Answer::AttachmentFailed { index: 0 }) {
        return Err(format!(
            "a digest mismatch was answered `{final_answer:?}`, not an attachment failure"
        ));
    }
    if main_attachments.path().join("mismatch.bin").exists()
        || partial_length(main_attachments.path())?.is_some()
        || receiver.collected.deliveries().len() != 2
    {
        return Err(
            "a digest mismatch published a file, kept its partial or delivered the message"
                .to_owned(),
        );
    }
    Ok(AttachmentRig {
        sim: sim2,
        connected,
        main_attachments,
        _laptop_attachments: laptop_attachments,
        sender_files,
        receiver,
        peer,
    })
}

#[cfg(unix)]
async fn publish_failure_is_answered_as_attachment_failure(
    rig: &AttachmentRig,
) -> Result<(), String> {
    let sim2 = &rig.sim;
    let connected = &rig.connected;
    let main_attachments = &rig.main_attachments;
    let sender_files = &rig.sender_files;
    let receiver = &rig.receiver;
    let peer = rig.peer;
    use std::os::unix::fs::PermissionsExt;
    let publish_file = sender_files.path().join("publish.bin");
    let publish_bytes = vec![b'p'; 128 * 1024];
    std::fs::write(&publish_file, &publish_bytes).map_err(io_error)?;
    let publish_text = publish_file
        .to_str()
        .ok_or("the publish attachment path is not UTF-8")?
        .to_owned();
    let publish_envelope = messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(4, "publish").attachment(publish_file.clone()),
    )
    .str_err()?;
    connected
        .laptop_messages
        .messages
        .drop_message(&peer, &publish_envelope.id())
        .str_err()?;
    let publish_message = Message::new(
        publish_envelope,
        attachment_document(
            4,
            "publish",
            &publish_text,
            "publish.bin",
            publish_bytes.len() as u64,
        ),
    )
    .str_err()?;
    let publish_plan = plan_frame(&digest_of(&publish_bytes), publish_bytes.len() as u64);
    let connection = wait_live(sim2, &connected.laptop_managed.connections, &peer).await?;
    let (offsets, mut send, mut recv) =
        attachment_start(&connection, &publish_message, &publish_plan).await?;
    if offsets != vec![0] {
        return Err(format!(
            "a publish-failure attempt resumed from {offsets:?}, not zero"
        ));
    }
    let cut = publish_bytes.len() - 1024;
    send.write_all(&publish_bytes[..cut]).await.str_err()?;
    let mut waited = Duration::ZERO;
    loop {
        if partial_length(main_attachments.path())?.is_some_and(|length| length >= cut as u64) {
            break;
        }
        if waited >= Duration::from_secs(60) {
            return Err("the receiver wrote no partial publish file".to_owned());
        }
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        sim2.clock().advance(Duration::from_millis(100)).await;
        waited += Duration::from_millis(100);
    }
    std::fs::set_permissions(
        main_attachments.path(),
        std::fs::Permissions::from_mode(0o500),
    )
    .map_err(io_error)?;
    let answer = async {
        send.write_all(&publish_bytes[cut..]).await.str_err()?;
        send.finish().str_err()?;
        let frame = read_wire_frame(&mut recv, ANSWER_MAGIC, ANSWER_BYTES).await?;
        messages::decode_answer(&frame).str_err()
    }
    .await;
    std::fs::set_permissions(
        main_attachments.path(),
        std::fs::Permissions::from_mode(0o700),
    )
    .map_err(io_error)?;
    let answer = answer?;
    if answer != (Answer::AttachmentFailed { index: 0 }) {
        return Err(format!(
            "a publish failure was answered `{answer:?}`, not an attachment failure"
        ));
    }
    if main_attachments.path().join("publish.bin").exists()
        || receiver.collected.deliveries().len() != 2
    {
        return Err("a publish failure published a file or delivered the message".to_owned());
    }

    Ok(())
}

/// A publish retried after a crash reuses its own recorded copy only when the marker's original
/// name, identity, size and digest still match; a product that refuses the message keeps the
/// reused copy (it may already belong to the product) and removes the hidden attempt files.
async fn reused_published_copy_is_verified(rig: &AttachmentRig) -> Result<(), String> {
    let main_attachments = &rig.main_attachments;
    let receiver = &rig.receiver;
    let bytes = b"marker bytes";
    let reused = planted_reuse_attempt(
        rig,
        20,
        "reuse-marker.bin",
        "reused.bin",
        bytes,
        &digest_of(bytes),
        PlantedChange::Keep,
        false,
    )
    .await?;
    if reused != Answer::Taken {
        return Err(format!(
            "a planted published copy was answered `{reused:?}`, not taken"
        ));
    }
    let deliveries = receiver.collected.deliveries();
    let reused_document: serde_json::Value = serde_json::from_str(&deliveries[2].document)
        .map_err(|error| format!("the reused document is not JSON: {error}"))?;
    let reused_attachment = reused_document
        .get("attachments")
        .and_then(serde_json::Value::as_array)
        .and_then(|attachments| attachments.first())
        .ok_or("the reused document names no attachment")?;
    if reused_attachment
        .get("name")
        .and_then(serde_json::Value::as_str)
        != Some("reused.bin")
        || reused_attachment
            .get("path")
            .and_then(serde_json::Value::as_str)
            != Some(
                main_attachments
                    .path()
                    .join("reused.bin")
                    .to_str()
                    .ok_or("the reused path is not UTF-8")?,
            )
        || main_attachments.path().join("reuse-marker.bin").exists()
    {
        return Err(format!(
            "a recorded copy was not reused by identity: {reused_attachment}"
        ));
    }
    let _ = receiver.collected.pop();

    let inplace_bytes = b"original data";
    let inplace_changed = b"modified data";
    let inplace = planted_reuse_attempt(
        rig,
        23,
        "inplace-marker.bin",
        "inplace.bin",
        inplace_bytes,
        &digest_of(inplace_bytes),
        PlantedChange::Rewrite(inplace_changed),
        false,
    )
    .await?;
    if inplace != Answer::Taken {
        return Err(format!(
            "a copy changed in place was answered `{inplace:?}`, not taken"
        ));
    }
    let deliveries = receiver.collected.deliveries();
    let inplace_name = delivered_attachment_name(&deliveries[2].document)?;
    if inplace_name.as_deref() != Some("inplace-marker.bin")
        || std::fs::read(main_attachments.path().join("inplace.bin")).map_err(io_error)?
            != inplace_changed
        || std::fs::read(main_attachments.path().join("inplace-marker.bin")).map_err(io_error)?
            != inplace_bytes
    {
        return Err(format!(
            "a copy changed in place was reused or replaced: {inplace_name:?}"
        ));
    }
    let _ = receiver.collected.pop();

    let identity_bytes = b"identity bytes";
    let wrong_identity = planted_reuse_attempt(
        rig,
        24,
        "identity-marker.bin",
        "identity.bin",
        identity_bytes,
        &digest_of(identity_bytes),
        PlantedChange::WrongIdentity,
        false,
    )
    .await?;
    if wrong_identity != Answer::Taken {
        return Err(format!(
            "a copy with a wrong recorded identity was answered `{wrong_identity:?}`, not taken"
        ));
    }
    let deliveries = receiver.collected.deliveries();
    let identity_name = delivered_attachment_name(&deliveries[2].document)?;
    if identity_name.as_deref() != Some("identity-marker.bin")
        || std::fs::read(main_attachments.path().join("identity.bin")).map_err(io_error)?
            != identity_bytes
        || std::fs::read(main_attachments.path().join("identity-marker.bin")).map_err(io_error)?
            != identity_bytes
    {
        return Err(format!(
            "a copy with a wrong recorded identity was reused or replaced: {identity_name:?}"
        ));
    }
    let _ = receiver.collected.pop();

    let mismatch_bytes = b"mismatch bytes";
    let mismatch_digest = digest_of(b"another digest");
    let mismatch = planted_reuse_attempt(
        rig,
        21,
        "mismatch-marker.bin",
        "mismatch.bin",
        mismatch_bytes,
        &mismatch_digest,
        PlantedChange::Keep,
        false,
    )
    .await?;
    if mismatch != Answer::Taken {
        return Err(format!(
            "a copy whose marker digest mismatched was answered `{mismatch:?}`, not taken"
        ));
    }
    let deliveries = receiver.collected.deliveries();
    let mismatch_document: serde_json::Value = serde_json::from_str(&deliveries[2].document)
        .map_err(|error| format!("the mismatch document is not JSON: {error}"))?;
    let mismatch_name = mismatch_document
        .get("attachments")
        .and_then(serde_json::Value::as_array)
        .and_then(|attachments| attachments.first())
        .and_then(|attachment| attachment.get("name"))
        .and_then(serde_json::Value::as_str);
    if mismatch_name != Some("mismatch-marker.bin")
        || std::fs::read(main_attachments.path().join("mismatch.bin")).map_err(io_error)?
            != mismatch_bytes
        || std::fs::read(main_attachments.path().join("mismatch-marker.bin")).map_err(io_error)?
            != mismatch_bytes
    {
        return Err(format!(
            "a copy whose marker digest mismatched was reused or removed: {mismatch_name:?}"
        ));
    }
    let _ = receiver.collected.pop();

    let refused_bytes = b"kept bytes";
    let refused = planted_reuse_attempt(
        rig,
        22,
        "kept-marker.bin",
        "kept.bin",
        refused_bytes,
        &digest_of(refused_bytes),
        PlantedChange::Keep,
        true,
    )
    .await?;
    if refused != Answer::RefusedByProduct {
        return Err(format!(
            "a planted published copy the product refused was answered `{refused:?}`"
        ));
    }
    if std::fs::read(main_attachments.path().join("kept.bin")).map_err(io_error)? != refused_bytes
        || main_attachments.path().join("kept-marker.bin").exists()
        || receiver.collected.deliveries().len() != 2
    {
        return Err(
            "a product-refused reused copy was removed or a new file was published".to_owned(),
        );
    }
    let hidden: Vec<String> = std::fs::read_dir(main_attachments.path())
        .map_err(io_error)?
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| {
            let lowered = name.to_ascii_lowercase();
            lowered.starts_with(".mahbot-attachment-")
                && (lowered.ends_with(".published") || lowered.ends_with(".copy"))
        })
        .collect();
    if !hidden.is_empty() {
        return Err(format!(
            "a reused publish left hidden marker or copy files: {hidden:?}"
        ));
    }
    Ok(())
}

/// What to do to a planted published copy after its marker is written.
enum PlantedChange {
    Keep,
    /// Overwrite the copy's bytes in place with a same-length replacement.
    Rewrite(&'static [u8]),
    /// Replace the recorded identity in the marker with one no file has.
    WrongIdentity,
}

/// Plant a complete partial, its state and a recorded published copy, then drive one offer so the
/// receiver resumes at the end and publishes through the recorded marker.
#[expect(
    clippy::too_many_arguments,
    reason = "one argument per field the planted attempt varies"
)]
async fn planted_reuse_attempt(
    rig: &AttachmentRig,
    number: u64,
    original: &str,
    destination: &str,
    bytes: &[u8],
    marker_digest: &[u8; 32],
    change: PlantedChange,
    refuse: bool,
) -> Result<Answer, String> {
    let connected = &rig.connected;
    let main_attachments = &rig.main_attachments;
    let sender_files = &rig.sender_files;
    let receiver = &rig.receiver;
    let peer = rig.peer;
    let laptop_peer = connected.laptop.fingerprint();
    let sender_file = sender_files.path().join(original);
    std::fs::write(&sender_file, bytes).map_err(io_error)?;
    let text = sender_file
        .to_str()
        .ok_or("the planted reuse attachment path is not UTF-8")?
        .to_owned();
    let envelope = messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(number, "planted reuse").attachment(sender_file),
    )
    .str_err()?;
    connected
        .laptop_messages
        .messages
        .drop_message(&peer, &envelope.id())
        .str_err()?;
    let id = envelope.id();
    let message = Message::new(
        envelope,
        attachment_document(number, "planted reuse", &text, original, bytes.len() as u64),
    )
    .str_err()?;
    let digest = digest_of(bytes);
    let dir = main_attachments.path();
    let place = messages::attachment_place(dir, &laptop_peer, id, 0);
    messages::plant_published_attempt(
        dir,
        &laptop_peer,
        id,
        0,
        &digest,
        marker_digest,
        bytes,
        original,
        destination,
    )
    .str_err()?;
    match change {
        PlantedChange::Keep => {}
        PlantedChange::Rewrite(replacement) => {
            std::fs::write(dir.join(destination), replacement).map_err(io_error)?;
        }
        PlantedChange::WrongIdentity => {
            let marker = std::fs::read_to_string(&place.published).map_err(io_error)?;
            let mut lines: Vec<String> = marker.split('\n').map(str::to_owned).collect();
            if lines.len() != 6 {
                return Err("a planted publish marker is not six lines".to_owned());
            }
            lines[4] = "0".repeat(32);
            std::fs::write(&place.published, lines.join("\n")).map_err(io_error)?;
        }
    }
    if refuse {
        receiver.collected.refuse();
    }
    let plan = plan_frame(&digest, bytes.len() as u64);
    let connection = wait_live(&rig.sim, &connected.laptop_managed.connections, &peer).await?;
    let (offsets, mut send, mut recv) = attachment_start(&connection, &message, &plan).await?;
    let expected = vec![bytes.len() as u64];
    if offsets != expected {
        if refuse {
            receiver.collected.allow();
        }
        return Err(format!(
            "a planted published copy resumed from {offsets:?}, not {expected:?}"
        ));
    }
    send.finish().str_err()?;
    let frame = read_wire_frame(&mut recv, ANSWER_MAGIC, ANSWER_BYTES).await?;
    let answer = messages::decode_answer(&frame).str_err()?;
    if refuse {
        receiver.collected.allow();
    }
    for hidden in [&place.partial, &place.state, &place.copy, &place.published] {
        if hidden.exists() {
            return Err(format!(
                "a reused publish left its hidden file {}",
                hidden.display()
            ));
        }
    }
    Ok(answer)
}

#[cfg(unix)]
async fn streaming_write_failure_is_answered_as_attachment_failure(
    rig: &AttachmentRig,
) -> Result<(), String> {
    let sim2 = &rig.sim;
    let connected = &rig.connected;
    let main_attachments = &rig.main_attachments;
    let sender_files = &rig.sender_files;
    let receiver = &rig.receiver;
    let peer = rig.peer;
    let laptop_peer = connected.laptop.fingerprint();
    use std::os::unix::fs::PermissionsExt;
    let stream_first = sender_files.path().join("stream-first.bin");
    let stream_second = sender_files.path().join("stream-second.bin");
    let first_bytes = b"first bytes";
    let second_bytes = b"second bytes";
    std::fs::write(&stream_first, first_bytes).map_err(io_error)?;
    std::fs::write(&stream_second, second_bytes).map_err(io_error)?;
    let first_text = stream_first
        .to_str()
        .ok_or("the first streaming path is not UTF-8")?
        .to_owned();
    let second_text = stream_second
        .to_str()
        .ok_or("the second streaming path is not UTF-8")?
        .to_owned();
    let stream_envelope = messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(6, "stream write failure").attachments([stream_first.clone(), stream_second.clone()]),
    )
    .str_err()?;
    connected
        .laptop_messages
        .messages
        .drop_message(&peer, &stream_envelope.id())
        .str_err()?;
    let stream_document = format!(
        "{{\"id\":{},\"content\":{},\"attachments\":[{{\"path\":{},\"name\":\"stream-first.bin\",\"size\":{}}},{{\"path\":{},\"name\":\"stream-second.bin\",\"size\":{}}}]}}",
        serde_json::to_string(&uuid_text(6)).expect("UUID text is JSON"),
        serde_json::to_string("stream write failure").expect("content is JSON"),
        serde_json::to_string(&first_text).expect("path is JSON"),
        first_bytes.len(),
        serde_json::to_string(&second_text).expect("path is JSON"),
        second_bytes.len()
    );
    let stream_message = Message::new(stream_envelope, stream_document).str_err()?;
    let stream_plan = plan_frame_entries(&[
        (&digest_of(first_bytes), first_bytes.len() as u64),
        (&digest_of(second_bytes), second_bytes.len() as u64),
    ]);
    let connection = wait_live(sim2, &connected.laptop_managed.connections, &peer).await?;
    let (offsets, mut send, mut recv) =
        attachment_start(&connection, &stream_message, &stream_plan).await?;
    if offsets != vec![0, 0] {
        return Err(format!(
            "a streaming write-failure attempt resumed from {offsets:?}, not zeroes"
        ));
    }
    let second_partial = messages::attachment_place(
        main_attachments.path(),
        &laptop_peer,
        stream_message.envelope().id(),
        1,
    )
    .partial;
    if !second_partial.exists() {
        return Err("the receiver planned no second attachment partial".to_owned());
    }
    std::fs::set_permissions(&second_partial, std::fs::Permissions::from_mode(0o400))
        .map_err(io_error)?;
    send.write_all(first_bytes).await.str_err()?;
    let frame = read_wire_frame(&mut recv, ANSWER_MAGIC, ANSWER_BYTES).await?;
    let answer = messages::decode_answer(&frame).str_err()?;
    std::fs::set_permissions(&second_partial, std::fs::Permissions::from_mode(0o600))
        .map_err(io_error)?;
    if answer != (Answer::AttachmentFailed { index: 1 }) {
        return Err(format!(
            "a streaming write failure was answered `{answer:?}`, not attachment one"
        ));
    }
    if main_attachments.path().join("stream-first.bin").exists()
        || main_attachments.path().join("stream-second.bin").exists()
        || receiver.collected.deliveries().len() != 2
    {
        return Err(
            "a streaming write failure published a file or delivered the message".to_owned(),
        );
    }
    Ok(())
}

async fn plan_total_overflow_is_refused_at_plan(rig: &AttachmentRig) -> Result<(), String> {
    let sim2 = &rig.sim;
    let connected = &rig.connected;
    let sender_files = &rig.sender_files;
    let receiver = &rig.receiver;
    let peer = rig.peer;
    let plan_over_file = sender_files.path().join("plan-over.bin");
    std::fs::write(&plan_over_file, b"plan").map_err(io_error)?;
    let plan_over_envelope = messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(8, "plan total over").attachment(plan_over_file),
    )
    .str_err()?;
    connected
        .laptop_messages
        .messages
        .drop_message(&peer, &plan_over_envelope.id())
        .str_err()?;
    let large = MAX_FILE_BYTES * 3 / 5;
    let plan_over_document = format!(
        "{{\"id\":{},\"content\":{},\"attachments\":[{{\"path\":\"/a\",\"name\":\"a.bin\",\"size\":{large}}},{{\"path\":\"/b\",\"name\":\"b.bin\",\"size\":{large}}}]}}",
        serde_json::to_string(&uuid_text(8)).expect("UUID text is JSON"),
        serde_json::to_string("plan total over").expect("content is JSON")
    );
    let plan_over_message = Message::new(plan_over_envelope, plan_over_document).str_err()?;
    let plan_over_plan = plan_frame_entries(&[(&[0u8; 32], large), (&[0u8; 32], large)]);
    let connection = wait_live(sim2, &connected.laptop_managed.connections, &peer).await?;
    let (mut send, mut recv) = connection.open_bi().await.str_err()?;
    send.write_all(&plan_over_message.encode().str_err()?)
        .await
        .str_err()?;
    let ready_frame = read_wire_frame(&mut recv, ANSWER_MAGIC, ANSWER_BYTES).await?;
    if messages::decode_answer(&ready_frame).str_err()? != Answer::Ready {
        return Err("a plan-over-cap offer was not answered ready first".to_owned());
    }
    send.write_all(&plan_over_plan).await.str_err()?;
    let resume_frame = read_wire_frame(&mut recv, RESUME_MAGIC, 2 * 1024 * 1024).await?;
    if resume_frame[RESUME_MAGIC.len() + 5..]
        != [
            0x02, 0x00, 0x01, 0x02, 0x03, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01,
        ]
    {
        return Err(format!(
            "a plan whose sizes total over one gibibyte was answered {:?}, not an attachment \
                 failure at index one",
            resume_frame
        ));
    }
    if receiver.collected.deliveries().len() != 2 {
        return Err("a plan whose sizes total over one gibibyte was delivered".to_owned());
    }
    let duplicate_file = sender_files.path().join("plan-duplicate.bin");
    std::fs::write(&duplicate_file, b"plan").map_err(io_error)?;
    let duplicate_envelope = messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(9, "plan duplicate")
            .attachment(duplicate_file.clone())
            .attachment(duplicate_file),
    )
    .str_err()?;
    connected
        .laptop_messages
        .messages
        .drop_message(&peer, &duplicate_envelope.id())
        .str_err()?;
    let duplicate_document = format!(
        "{{\"id\":{},\"content\":{},\"attachments\":[{{\"path\":\"/a\",\"name\":\"a.bin\",\"size\":4}},{{\"path\":\"/a\",\"name\":\"a.bin\",\"size\":4}}]}}",
        serde_json::to_string(&uuid_text(9)).expect("UUID text is JSON"),
        serde_json::to_string("plan duplicate").expect("content is JSON")
    );
    let duplicate_message = Message::new(duplicate_envelope, duplicate_document).str_err()?;
    let duplicate_plan = plan_frame_entries(&[(&[0u8; 32], 4), (&[1u8; 32], 4)]);
    let (mut send, mut recv) = connection.open_bi().await.str_err()?;
    send.write_all(&duplicate_message.encode().str_err()?)
        .await
        .str_err()?;
    let ready_frame = read_wire_frame(&mut recv, ANSWER_MAGIC, ANSWER_BYTES).await?;
    if messages::decode_answer(&ready_frame).str_err()? != Answer::Ready {
        return Err("a duplicate-path offer was not answered ready first".to_owned());
    }
    send.write_all(&duplicate_plan).await.str_err()?;
    let resume_frame = read_wire_frame(&mut recv, RESUME_MAGIC, 2 * 1024 * 1024).await?;
    if resume_frame[RESUME_MAGIC.len() + 5..] != [0x02, 0x00, 0x01, 0x01] {
        return Err(format!(
            "a plan with conflicting duplicate entries was answered {:?}, not unreadable",
            resume_frame
        ));
    }
    if receiver.collected.deliveries().len() != 2 {
        return Err("a plan with conflicting duplicate entries was delivered".to_owned());
    }
    Ok(())
}

/// A malformed attachment plan is answered unreadable in the resume slot rather than leaving the
/// sender waiting for a resume frame that never comes.
async fn malformed_plan_is_answered_unreadable(rig: &AttachmentRig) -> Result<(), String> {
    let connected = &rig.connected;
    let main_attachments = &rig.main_attachments;
    let sender_files = &rig.sender_files;
    let receiver = &rig.receiver;
    let peer = rig.peer;
    let laptop_peer = connected.laptop.fingerprint();
    let bytes = b"malformed plan";
    let message = manual_attachment(
        connected,
        sender_files,
        25,
        "malformed plan",
        "malformed-plan.bin",
        bytes,
    )?;
    let place = messages::attachment_place(
        main_attachments.path(),
        &laptop_peer,
        message.envelope().id(),
        0,
    );
    let baseline = receiver.collected.deliveries().len();
    let connection = wait_live(&rig.sim, &connected.laptop_managed.connections, &peer).await?;
    let (mut send, mut recv) = connection.open_bi().await.str_err()?;
    send.write_all(&message.encode().str_err()?)
        .await
        .str_err()?;
    let ready = read_wire_frame(&mut recv, ANSWER_MAGIC, ANSWER_BYTES).await?;
    if messages::decode_answer(&ready).str_err()? != Answer::Ready {
        return Err("a malformed-plan offer was not answered ready first".to_owned());
    }
    send.write_all(&short_frame(PLAN_MAGIC, &[&[0u8; 4]]))
        .await
        .str_err()?;
    send.finish().str_err()?;
    let resume = read_wire_frame(&mut recv, RESUME_MAGIC, 2 * 1024 * 1024).await?;
    if resume[RESUME_MAGIC.len() + 5..] != [0x02, 0x00, 0x01, 0x01]
        || receiver.collected.deliveries().len() != baseline
        || main_attachments.path().join("malformed-plan.bin").exists()
        || place.partial.exists()
        || place.state.exists()
    {
        return Err(format!(
            "a malformed plan was answered {:?}, delivered or left files",
            resume
        ));
    }
    Ok(())
}

/// An attachment message whose id the receiver already took is answered taken and its stale hidden
/// attempt files are removed, while published files the product owns stay.
async fn already_taken_attachment_clears_hidden(rig: &AttachmentRig) -> Result<(), String> {
    let connected = &rig.connected;
    let main_attachments = &rig.main_attachments;
    let sender_files = &rig.sender_files;
    let receiver = &rig.receiver;
    let peer = rig.peer;
    let laptop_peer = connected.laptop.fingerprint();
    let bytes = b"taken hidden";
    let message = manual_attachment(
        connected,
        sender_files,
        1,
        "already taken hidden",
        "taken-hidden.bin",
        bytes,
    )?;
    let place = messages::attachment_place(
        main_attachments.path(),
        &laptop_peer,
        message.envelope().id(),
        0,
    );
    for hidden in [&place.partial, &place.state, &place.copy, &place.published] {
        std::fs::write(hidden, b"stale").map_err(io_error)?;
    }
    let baseline = receiver.collected.deliveries().len();
    let connection = wait_live(&rig.sim, &connected.laptop_managed.connections, &peer).await?;
    let (mut send, mut recv) = connection.open_bi().await.str_err()?;
    send.write_all(&message.encode().str_err()?)
        .await
        .str_err()?;
    send.finish().str_err()?;
    let frame = read_wire_frame(&mut recv, ANSWER_MAGIC, ANSWER_BYTES).await?;
    let answer = messages::decode_answer(&frame).str_err()?;
    if answer != Answer::AlreadyTaken
        || receiver.collected.deliveries().len() != baseline
        || !main_attachments.path().join("big.bin").exists()
        || !main_attachments.path().join("changed.bin").exists()
    {
        return Err(format!(
            "an already-taken attachment message was answered `{answer:?}` or lost published files"
        ));
    }
    for hidden in [&place.partial, &place.state, &place.copy, &place.published] {
        if hidden.exists() {
            return Err(format!(
                "an already-taken attachment message left {}",
                hidden.display()
            ));
        }
    }
    Ok(())
}

/// A zero-byte attachment is a valid file: it publishes empty and its document names size zero.
async fn zero_byte_attachment_delivers(rig: &AttachmentRig) -> Result<(), String> {
    let connected = &rig.connected;
    let main_attachments = &rig.main_attachments;
    let sender_files = &rig.sender_files;
    let receiver = &rig.receiver;
    let peer = rig.peer;
    let message = manual_attachment(connected, sender_files, 26, "zero byte", "empty.bin", b"")?;
    let plan = plan_frame(&digest_of(b""), 0);
    let baseline = receiver.collected.deliveries().len();
    let connection = wait_live(&rig.sim, &connected.laptop_managed.connections, &peer).await?;
    let (offsets, mut send, mut recv) = attachment_start(&connection, &message, &plan).await?;
    if offsets != vec![0] {
        return Err(format!(
            "a zero-byte attachment resumed from {offsets:?}, not zero"
        ));
    }
    send.finish().str_err()?;
    let frame = read_wire_frame(&mut recv, ANSWER_MAGIC, ANSWER_BYTES).await?;
    let answer = messages::decode_answer(&frame).str_err()?;
    let published = main_attachments.path().join("empty.bin");
    let deliveries = receiver.collected.deliveries();
    if answer != Answer::Taken
        || deliveries.len() != baseline + 1
        || std::fs::read(&published).map_err(io_error)? != b""
    {
        return Err(format!(
            "a zero-byte attachment was answered `{answer:?}` or published wrong bytes"
        ));
    }
    let document: serde_json::Value = serde_json::from_str(&deliveries[baseline].document)
        .map_err(|error| format!("the zero-byte document is not JSON: {error}"))?;
    let size = document
        .get("attachments")
        .and_then(serde_json::Value::as_array)
        .and_then(|attachments| attachments.first())
        .and_then(|attachment| attachment.get("size"))
        .and_then(serde_json::Value::as_u64);
    if size != Some(0) {
        return Err(format!(
            "a zero-byte attachment was delivered with size {size:?}"
        ));
    }
    let _ = receiver.collected.pop();
    Ok(())
}

/// A delivery error that is not a busy queue and took nothing removes only the file this attempt
/// published; the verified partial and its state stay for the next offer to resume.
async fn panicking_delivery_keeps_partial(rig: &AttachmentRig) -> Result<(), String> {
    let connected = &rig.connected;
    let main_attachments = &rig.main_attachments;
    let sender_files = &rig.sender_files;
    let receiver = &rig.receiver;
    let peer = rig.peer;
    let laptop_peer = connected.laptop.fingerprint();
    let bytes = b"panic partial bytes";
    let message = manual_attachment(
        connected,
        sender_files,
        27,
        "panic delivery",
        "panic.bin",
        bytes,
    )?;
    let plan = plan_frame(&digest_of(bytes), bytes.len() as u64);
    let place = messages::attachment_place(
        main_attachments.path(),
        &laptop_peer,
        message.envelope().id(),
        0,
    );
    let baseline = receiver.collected.deliveries().len();
    receiver
        .collected
        .during_next_delivery(|| panic!("the product panicked on purpose"));
    let connection = wait_live(&rig.sim, &connected.laptop_managed.connections, &peer).await?;
    let (offsets, mut send, mut recv) = attachment_start(&connection, &message, &plan).await?;
    if offsets != vec![0] {
        return Err(format!(
            "a panicking-delivery attachment resumed from {offsets:?}, not zero"
        ));
    }
    send.write_all(bytes).await.str_err()?;
    send.finish().str_err()?;
    let _ = read_wire_frame(&mut recv, ANSWER_MAGIC, ANSWER_BYTES).await;
    let published = main_attachments.path().join("panic.bin");
    let mut waited = Duration::ZERO;
    loop {
        let written = std::fs::metadata(&place.partial)
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        if written == bytes.len() as u64 && !published.exists() {
            break;
        }
        if waited >= Duration::from_secs(60) {
            return Err("a panicking delivery did not keep its partial".to_owned());
        }
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        rig.sim.clock().advance(Duration::from_millis(100)).await;
        waited += Duration::from_millis(100);
    }
    if !place.state.exists()
        || std::fs::read(&place.partial).map_err(io_error)? != bytes
        || receiver.collected.deliveries().len() != baseline
    {
        return Err(
            "a panicking delivery removed its verified partial, lost its state or delivered"
                .to_owned(),
        );
    }
    Ok(())
}

#[cfg(unix)]
async fn receiver_write_failure_keeps_message_queued(rig: &AttachmentRig) -> Result<(), String> {
    let sim2 = &rig.sim;
    let connected = &rig.connected;
    let main_attachments = &rig.main_attachments;
    let sender_files = &rig.sender_files;
    let receiver = &rig.receiver;
    let peer = rig.peer;
    use std::os::unix::fs::PermissionsExt;
    let write_file = sender_files.path().join("write-fail.bin");
    std::fs::write(&write_file, b"write failure").map_err(io_error)?;
    let write_text = write_file
        .to_str()
        .ok_or("the write-failure attachment path is not UTF-8")?
        .to_owned();
    std::fs::set_permissions(
        main_attachments.path(),
        std::fs::Permissions::from_mode(0o500),
    )
    .map_err(io_error)?;
    let captured = Captured::default();
    let _guard = tracing::subscriber::set_default(captured.clone());
    let write_envelope = messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(5, "write failure").attachment(write_file.clone()),
    )
    .str_err()?;
    connected.serve_laptop();
    let sender = format!("peer={peer}");
    let mut waited = Duration::ZERO;
    loop {
        if named(&captured.events(), "message_refused")
            .iter()
            .any(|fields| {
                fields.contains(&sender)
                    && fields.contains("reason=\"attachment\"")
                    && fields.contains(&write_text)
            })
        {
            break;
        }
        if waited >= Duration::from_secs(60) {
            std::fs::set_permissions(
                main_attachments.path(),
                std::fs::Permissions::from_mode(0o700),
            )
            .map_err(io_error)?;
            return Err("a receiver write failure emitted no refusal naming the file".to_owned());
        }
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        sim2.clock().advance(Duration::from_millis(100)).await;
        waited += Duration::from_millis(100);
    }
    std::fs::set_permissions(
        main_attachments.path(),
        std::fs::Permissions::from_mode(0o700),
    )
    .map_err(io_error)?;
    let pending = connected
        .laptop_messages
        .messages
        .pending(&peer)
        .str_err()?;
    if pending.len() != 1
        || pending[0].id() != write_envelope.id()
        || main_attachments.path().join("write-fail.bin").exists()
        || receiver.collected.deliveries().len() != 2
    {
        return Err(
            "a receiver write failure did not keep the message queued, tell its product \
                     once and leave nothing published"
                .to_owned(),
        );
    }
    connected
        .laptop_messages
        .messages
        .drop_message(&peer, &write_envelope.id())
        .str_err()?;
    connected.laptop_messages.stop();
    drop(_guard);
    Ok(())
}

#[cfg(all(unix, not(target_os = "macos")))]
async fn non_utf8_attachments_folder_is_refused() -> Result<(), String> {
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::PermissionsExt;
    let (sim6, beacon6) = world()?;
    let non_utf8_base = attachments_dir("nonutf8-attachments")?;
    let bad_dir = non_utf8_base
        .path()
        .join(std::ffi::OsString::from_vec(vec![b'a', 0xff]));
    std::fs::create_dir(&bad_dir).map_err(io_error)?;
    std::fs::set_permissions(&bad_dir, std::fs::Permissions::from_mode(0o700)).map_err(io_error)?;
    let laptop_dir = attachments_dir("nonutf8-laptop-attachments")?;
    let sender_dir = attachments_dir("nonutf8-sender-files")?;
    let connected = ready_with_attachments(
        &sim6,
        &beacon6,
        false,
        Arc::new(NoFloor),
        Some(bad_dir.clone()),
        Some(laptop_dir.path().to_path_buf()),
    )
    .await?;
    let peer = connected.main.fingerprint();
    let file = sender_dir.path().join("nonutf8.bin");
    std::fs::write(&file, b"nonutf8").map_err(io_error)?;
    let text = file
        .to_str()
        .ok_or("the non-UTF-8 sender path is not UTF-8")?
        .to_owned();
    let captured = Captured::default();
    let _guard = tracing::subscriber::set_default(captured.clone());
    let envelope = messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(7, "non-UTF-8 attachments folder").attachment(file),
    )
    .str_err()?;
    connected.serve_laptop();
    connected.serve_main();
    let sender = format!("peer={peer}");
    let mut waited = Duration::ZERO;
    loop {
        if named(&captured.events(), "message_refused")
            .iter()
            .any(|fields| {
                fields.contains(&sender)
                    && fields.contains("reason=\"attachment\"")
                    && fields.contains(&text)
            })
        {
            break;
        }
        if waited >= Duration::from_secs(60) {
            return Err("a non-UTF-8 attachments folder emitted no attachment refusal".to_owned());
        }
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        sim6.clock().advance(Duration::from_millis(100)).await;
        waited += Duration::from_millis(100);
    }
    let pending = connected
        .laptop_messages
        .messages
        .pending(&peer)
        .str_err()?;
    if pending.len() != 1
        || pending[0].id() != envelope.id()
        || !connected.main_messages.collected.is_empty()
        || bad_dir.join("nonutf8.bin").exists()
    {
        return Err(
            "a non-UTF-8 attachments folder delivered the message or left its published \
                     file behind"
                .to_owned(),
        );
    }
    let unexpected: Vec<String> = std::fs::read_dir(&bad_dir)
        .map_err(io_error)?
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| {
            let lowered = name.to_ascii_lowercase();
            lowered.starts_with(".mahbot-attachment-")
                && !(lowered.ends_with(".partial")
                    || lowered.ends_with(".state")
                    || lowered.ends_with(".published"))
        })
        .collect();
    if !unexpected.is_empty() {
        return Err(format!(
            "a non-UTF-8 attachments folder left unexpected hidden files: {unexpected:?}"
        ));
    }
    connected
        .laptop_messages
        .messages
        .drop_message(&peer, &envelope.id())
        .str_err()?;
    drop(_guard);
    Ok(())
}

pub(crate) fn the_receivers_memory_survives_its_restart() -> Result<(), String> {
    block_on(async {
        taken_identifiers_survive_restart().await?;
        let rig = attachment_transfers_survive_restart().await?;
        reused_published_copy_is_verified(&rig).await?;
        #[cfg(unix)]
        publish_failure_is_answered_as_attachment_failure(&rig).await?;
        #[cfg(unix)]
        streaming_write_failure_is_answered_as_attachment_failure(&rig).await?;
        plan_total_overflow_is_refused_at_plan(&rig).await?;
        malformed_plan_is_answered_unreadable(&rig).await?;
        already_taken_attachment_clears_hidden(&rig).await?;
        zero_byte_attachment_delivers(&rig).await?;
        #[cfg(unix)]
        receiver_write_failure_keeps_message_queued(&rig).await?;
        #[cfg(all(unix, not(target_os = "macos")))]
        non_utf8_attachments_folder_is_refused().await?;
        panicking_delivery_keeps_partial(&rig).await?;
        Ok(())
    })
}

pub(crate) fn a_message_the_receiver_took_is_never_recorded_as_a_drop() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            draft(1, "taken once"),
        )
        .str_err()?;
        let queue = queue_snapshot(&connected.laptop, &connected.main.fingerprint())?;
        connected.serve_laptop();
        connected.serve_main();
        wait_for(
            &sim,
            &connected.main_messages.collected,
            1,
            Duration::from_secs(120),
        )
        .await?;
        connected
            .wait_laptop_empty(&sim, Duration::from_secs(120))
            .await?;
        restore_snapshot(&connected.laptop, &queue)?;
        connected
            .wait_laptop_empty(&sim, Duration::from_secs(120))
            .await?;
        if connected.main_messages.collected.len() != 1 {
            return Err(format!(
                "the receiver's caller was handed the message {} times, not once",
                connected.main_messages.collected.len()
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_rewound_count_is_declared_and_the_message_is_delivered() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        connected.serve_laptop();
        connected.serve_main();
        let first = messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            draft(1, "the first"),
        )
        .str_err()?;
        wait_for(
            &sim,
            &connected.main_messages.collected,
            1,
            Duration::from_secs(120),
        )
        .await?;
        let peer = connected.main.fingerprint();
        for key in queue_keys_of(&connected.laptop, &peer)? {
            connected
                .laptop
                .storage()
                .delete_key(&key)
                .map_err(io_error)?;
        }
        connected
            .laptop
            .storage()
            .delete_key(&keys::message_meta(&peer))
            .map_err(io_error)?;
        let reopened = Messaging::open(&sim, &connected.laptop, Arc::new(NoFloor))?;
        if !reopened.messages.pending(&peer).str_err()?.is_empty() {
            return Err("a queue whose records were all deleted opened with messages".to_owned());
        }
        if !messages::taken(&reopened.messages, &peer)
            .str_err()?
            .is_empty()
        {
            return Err("a missing taken bucket was reported as not empty".to_owned());
        }
        let second = messages::send(
            &connected.laptop_messages.messages,
            &peer,
            draft(2, "the second"),
        )
        .str_err()?;
        if second.count() != 1 || second.id() == first.id() {
            return Err(format!(
                "a queue that was lost did not count again from one: count {}, identifier {}",
                second.count(),
                second.id()
            ));
        }
        let delivered = wait_for(
            &sim,
            &connected.main_messages.collected,
            2,
            Duration::from_secs(120),
        )
        .await?;
        if delivered[0].envelope.id() != first.id() {
            return Err(format!(
                "the first delivery is {:?}, not the message that was sent first",
                delivered[0].envelope.id()
            ));
        }
        if delivered[1].envelope.id() != second.id()
            || delivered[1].envelope.count() != 1
            || delivered[1].gap != Some(Gap::Rewound)
        {
            return Err(format!(
                "a rewound count was handed over as {:?} with gap {:?}, not as count one with \
                 a declared rewind",
                delivered[1].envelope.id(),
                delivered[1].gap
            ));
        }
        connected
            .wait_laptop_empty(&sim, Duration::from_secs(120))
            .await?;
        Ok(())
    })
}

pub(crate) fn the_queue_waits_for_the_pair_and_a_message_composed_while_away_arrives()
-> Result<(), String> {
    block_on(async {
        waiting_messages_arrive_in_order().await?;

        let (sim2, beacon2) = world()?;
        let main_attachments = attachments_dir("main-attachments")?;
        let laptop_attachments = attachments_dir("laptop-attachments")?;
        let sender_files = attachments_dir("sender-files")?;
        let connected = ready_with_attachments(
            &sim2,
            &beacon2,
            false,
            Arc::new(NoFloor),
            Some(main_attachments.path().to_path_buf()),
            Some(laptop_attachments.path().to_path_buf()),
        )
        .await?;
        connected.serve_laptop();
        connected.serve_main();
        delivery_reads_file_and_rewrites_paths(&connected, &sim2, &main_attachments, &sender_files)
            .await?;
        colliding_attachment_gets_a_suffix(&connected, &sim2, &main_attachments).await?;
        overlapping_path_prefix_is_rewritten(&connected, &sim2).await?;
        reserved_internal_name_is_renamed(&connected, &sim2, &main_attachments).await?;
        existing_file_with_same_bytes_is_not_replaced(&connected, &sim2, &main_attachments).await?;
        long_reserved_name_fits_component_ceiling(&connected, &sim2, &main_attachments).await?;
        busy_accept_keeps_published_copy(&connected, &sim2, &main_attachments, &sender_files, 7)
            .await?;
        let connection = busy_begin_leaves_offer_unanswered(
            &connected,
            &sim2,
            &main_attachments,
            &sender_files,
            8,
        )
        .await?;
        pre_delivery_busy_keeps_partial_and_resumes(
            &connection,
            &connected,
            &sim2,
            &main_attachments,
            &sender_files,
            9,
        )
        .await?;
        product_refusal_busy_keeps_partial_and_resumes(
            &connection,
            &connected,
            &sim2,
            &main_attachments,
            &sender_files,
            10,
        )
        .await?;
        Ok(())
    })
}

/// A queue with no binding and no claim reports `WaitingForPair`; messages composed while away
/// arrive in the order they were composed, with their counts.
async fn waiting_messages_arrive_in_order() -> Result<(), String> {
    let (sim, beacon) = world()?;
    let (main, laptop) = paired_machines(&sim)?;
    main.rights()?
        .bind(&laptop.fingerprint(), main_binding(&label("admin")?)?)
        .str_err()?;
    main.rights()?
        .grant(
            &pair(&laptop, &label("admin")?),
            crate::rights::write(),
            person("egor")?,
            None,
        )
        .str_err()?;
    let main_managed = Managed::start(&sim, &beacon, &main, &main.records())?;
    let laptop_managed = Managed::start(&sim, &beacon, &laptop, &laptop.records())?;
    let main_messages = Messaging::open(&sim, &main, Arc::new(NoFloor))?;
    let laptop_messages = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
    let bodies: [&str; 3] = ["composed while away", "", "and a second one"];
    for (index, body) in bodies.iter().enumerate() {
        messages::send(
            &laptop_messages.messages,
            &main.fingerprint(),
            draft(index as u64 + 1, *body),
        )
        .str_err()?;
    }
    let state = laptop_messages
        .messages
        .state(&main.fingerprint())
        .str_err()?;
    if state != QueueState::WaitingForPair {
        return Err(format!(
            "a queue with no binding and no claim reports `{state:?}`, not `WaitingForPair`"
        ));
    }
    if !main_messages.collected.is_empty() {
        return Err("a message arrived before any connection".to_owned());
    }
    main_messages.serve(&main_managed.connections, &laptop);
    laptop_messages.serve(&laptop_managed.connections, &main);
    let _keeper = spawn_keeper(&laptop_managed, &main);
    let delivered = wait_for(
        &sim,
        &main_messages.collected,
        bodies.len(),
        Duration::from_secs(120),
    )
    .await?;
    for (delivery, body) in delivered.iter().zip(bodies) {
        if document_content(&delivery.document)? != body {
            return Err(format!(
                "the deliveries are out of order: `{}` arrived where `{}` was composed",
                delivery.document, body
            ));
        }
    }
    if delivered[0].envelope.count() != 1
        || delivered[1].envelope.count() != 2
        || delivered[2].envelope.count() != 3
    {
        return Err("the three messages did not arrive in the order they were counted".to_owned());
    }
    Ok(())
}

/// The sender's file is read at delivery time, the receiver's document names its own path, every
/// path in the content is rewritten and extra fields stay byte-exact.
async fn delivery_reads_file_and_rewrites_paths(
    connected: &Ready,
    sim: &Sim,
    main_attachments: &tempfile::TempDir,
    sender_files: &tempfile::TempDir,
) -> Result<(), String> {
    let first_file = sender_files.path().join("report.txt");
    std::fs::write(&first_file, b"hello").map_err(io_error)?;
    let first_text = first_file
        .to_str()
        .ok_or("the sender's attachment path is not UTF-8")?
        .to_owned();
    let extra = r#"{ "tag" : "x", "n": 1 }"#;
    messages::send(
        &connected.laptop_messages.messages,
        &connected.main.fingerprint(),
        draft(1, format!("see {first_text} and {first_text}"))
            .attachment(first_file.clone())
            .attachment(first_file.clone())
            .extra_fields(extra),
    )
    .str_err()?;
    // The file changes after the message is queued and before it is offered; delivery reads
    // the file as it is then, with the size the document recorded.
    std::fs::write(&first_file, b"HELLO").map_err(io_error)?;
    let first_delivered = wait_for(
        sim,
        &connected.main_messages.collected,
        1,
        Duration::from_secs(60),
    )
    .await?;
    let first_document: serde_json::Value = serde_json::from_str(&first_delivered[0].document)
        .map_err(|error| format!("the delivered attachment document is not JSON: {error}"))?;
    let first_attachment = first_document
        .get("attachments")
        .and_then(serde_json::Value::as_array)
        .and_then(|attachments| attachments.first())
        .ok_or("the delivered document names no attachment")?;
    let received_path = first_attachment
        .get("path")
        .and_then(serde_json::Value::as_str)
        .ok_or("the delivered attachment has no string path")?
        .to_owned();
    if first_attachment
        .get("name")
        .and_then(serde_json::Value::as_str)
        != Some("report.txt")
        || first_attachment
            .get("size")
            .and_then(serde_json::Value::as_u64)
            != Some(5)
        || received_path
            != main_attachments
                .path()
                .join("report.txt")
                .to_str()
                .ok_or("the receiver's attachment path is not UTF-8")?
    {
        return Err(format!(
            "the delivered attachment metadata is {first_attachment}, not the receiver's \
             report.txt of five bytes"
        ));
    }
    let first_attachments = first_document
        .get("attachments")
        .and_then(serde_json::Value::as_array)
        .ok_or("the delivered document names no attachments")?;
    if first_attachments.len() != 2 || first_attachments[1] != first_attachments[0] {
        return Err(format!(
            "the same sender path attached twice did not deliver one file: {first_attachments:?}"
        ));
    }
    if main_attachments.path().join("report-1.txt").exists() {
        return Err("the same sender path attached twice published two copies".to_owned());
    }
    let expected_content = format!("see {received_path} and {received_path}");
    if first_document
        .get("content")
        .and_then(serde_json::Value::as_str)
        != Some(expected_content.as_str())
        || first_delivered[0].document.contains(&first_text)
    {
        return Err(format!(
            "the delivered content did not rewrite every sender path: {}",
            first_delivered[0].document
        ));
    }
    let trimmed = extra.trim();
    let inner = &trimmed[1..trimmed.len() - 1];
    if !first_delivered[0]
        .document
        .ends_with(&format!(",{inner}}}"))
        || first_document
            .get("tag")
            .and_then(serde_json::Value::as_str)
            != Some("x")
        || first_document.get("n").and_then(serde_json::Value::as_u64) != Some(1)
    {
        return Err(format!(
            "the delivered document did not carry the extra fields byte-exact: {}",
            first_delivered[0].document
        ));
    }
    if std::fs::read(&received_path).map_err(io_error)? != b"HELLO" {
        return Err(
            "the receiver did not publish the sender's file as it was at delivery time".to_owned(),
        );
    }
    Ok(())
}

/// A second file with the same name gets a suffix, and the document names that suffix.
async fn colliding_attachment_gets_a_suffix(
    connected: &Ready,
    sim: &Sim,
    main_attachments: &tempfile::TempDir,
) -> Result<(), String> {
    let second_dir = attachments_dir("sender-files-two")?;
    let second_file = second_dir.path().join("report.txt");
    std::fs::write(&second_file, b"second").map_err(io_error)?;
    messages::send(
        &connected.laptop_messages.messages,
        &connected.main.fingerprint(),
        draft(2, format!("again {second_file:?}")).attachment(second_file),
    )
    .str_err()?;
    let delivered = wait_for(
        sim,
        &connected.main_messages.collected,
        2,
        Duration::from_secs(60),
    )
    .await?;
    let second_document: serde_json::Value = serde_json::from_str(&delivered[1].document)
        .map_err(|error| format!("the second delivered document is not JSON: {error}"))?;
    let second_attachment = second_document
        .get("attachments")
        .and_then(serde_json::Value::as_array)
        .and_then(|attachments| attachments.first())
        .ok_or("the second delivered document names no attachment")?;
    let second_name = second_attachment
        .get("name")
        .and_then(serde_json::Value::as_str)
        .ok_or("the second attachment has no string name")?;
    let second_path = second_attachment
        .get("path")
        .and_then(serde_json::Value::as_str)
        .ok_or("the second attachment has no string path")?;
    if second_name != "report-1.txt"
        || second_path
            != main_attachments
                .path()
                .join("report-1.txt")
                .to_str()
                .ok_or("the receiver's suffixed path is not UTF-8")?
        || second_attachment
            .get("size")
            .and_then(serde_json::Value::as_u64)
            != Some(6)
    {
        return Err(format!(
            "a colliding attachment was named {second_name} at {second_path}, not report-1.txt"
        ));
    }
    if std::fs::read(second_path).map_err(io_error)? != b"second" {
        return Err("the suffixed attachment does not hold the second file's bytes".to_owned());
    }
    Ok(())
}

/// One sender path that is a prefix of another must not split the longer path's rewrite.
async fn overlapping_path_prefix_is_rewritten(connected: &Ready, sim: &Sim) -> Result<(), String> {
    let nested_dir = attachments_dir("sender-files-nested")?;
    let short_file = nested_dir.path().join("note");
    let long_file = nested_dir.path().join("note.txt");
    std::fs::write(&short_file, b"short").map_err(io_error)?;
    std::fs::write(&long_file, b"longer").map_err(io_error)?;
    let short_text = short_file
        .to_str()
        .ok_or("the short attachment path is not UTF-8")?
        .to_owned();
    let long_text = long_file
        .to_str()
        .ok_or("the long attachment path is not UTF-8")?
        .to_owned();
    messages::send(
        &connected.laptop_messages.messages,
        &connected.main.fingerprint(),
        draft(3, format!("{long_text} and {short_text}"))
            .attachment(short_file)
            .attachment(long_file),
    )
    .str_err()?;
    let delivered = wait_for(
        sim,
        &connected.main_messages.collected,
        3,
        Duration::from_secs(60),
    )
    .await?;
    let third: serde_json::Value = serde_json::from_str(&delivered[2].document)
        .map_err(|error| format!("the overlapping-path document is not JSON: {error}"))?;
    let attachments = third
        .get("attachments")
        .and_then(serde_json::Value::as_array)
        .ok_or("the overlapping-path document names no attachments")?;
    let path_of = |name: &str| -> Option<String> {
        attachments
            .iter()
            .find(|attachment| {
                attachment.get("name").and_then(serde_json::Value::as_str) == Some(name)
            })
            .and_then(|attachment| attachment.get("path"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let short_received = path_of("note").ok_or("the short attachment has no path")?;
    let long_received = path_of("note.txt").ok_or("the long attachment has no path")?;
    let expected = format!("{long_received} and {short_received}");
    if third.get("content").and_then(serde_json::Value::as_str) != Some(expected.as_str())
        || delivered[2].document.contains(&short_text)
        || delivered[2].document.contains(&long_text)
    {
        return Err(format!(
            "an overlapping attachment path was rewritten as `{}`, not `{expected}`",
            third
                .get("content")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
        ));
    }
    Ok(())
}

/// A sender file named like one of the receiver's own unfinished files is never published
/// under that name, even in another ASCII case on a case-insensitive folder: it is renamed
/// past the reserved prefix and the existing unfinished file stays untouched. The planted
/// unfinished file belongs to another message, so the sender's uppercase alias is the only
/// way publishing under the original name could collide with it.
async fn reserved_internal_name_is_renamed(
    connected: &Ready,
    sim: &Sim,
    main_attachments: &tempfile::TempDir,
) -> Result<(), String> {
    let internal_dir = attachments_dir("sender-files-internal")?;
    let unused_id = EnvelopeId::parse_uuid(&uuid_text(99))
        .ok_or("the internal-name message UUID is invalid")?;
    let place = messages::attachment_place(
        main_attachments.path(),
        &connected.laptop.fingerprint(),
        unused_id,
        0,
    );
    let planted = place.partial.clone();
    let lowercase_hidden = planted
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("the internal attachment name is not UTF-8")?
        .to_owned();
    std::fs::write(&planted, b"planted-lower").map_err(io_error)?;
    let internal_name = lowercase_hidden.to_ascii_uppercase();
    let internal_file = internal_dir.path().join(&internal_name);
    std::fs::write(&internal_file, b"internal").map_err(io_error)?;
    messages::send(
        &connected.laptop_messages.messages,
        &connected.main.fingerprint(),
        draft(4, "internal name").attachment(internal_file),
    )
    .str_err()?;
    let delivered = wait_for(
        sim,
        &connected.main_messages.collected,
        4,
        Duration::from_secs(60),
    )
    .await?;
    let fourth: serde_json::Value = serde_json::from_str(&delivered[3].document)
        .map_err(|error| format!("the internal-name document is not JSON: {error}"))?;
    let fourth_attachment = fourth
        .get("attachments")
        .and_then(serde_json::Value::as_array)
        .and_then(|attachments| attachments.first())
        .ok_or("the internal-name document names no attachment")?;
    let fourth_name = fourth_attachment
        .get("name")
        .and_then(serde_json::Value::as_str)
        .ok_or("the internal-name attachment has no string name")?;
    let fourth_path = fourth_attachment
        .get("path")
        .and_then(serde_json::Value::as_str)
        .ok_or("the internal-name attachment has no string path")?;
    if fourth_name != format!("_{internal_name}")
        || fourth_path
            != main_attachments
                .path()
                .join(format!("_{internal_name}"))
                .to_str()
                .ok_or("the renamed internal attachment path is not UTF-8")?
    {
        return Err(format!(
            "a sender file named like the receiver's unfinished file was published as \
             {fourth_name} at {fourth_path}, not past the reserved prefix"
        ));
    }
    if std::fs::read(&planted).map_err(io_error)? != b"planted-lower" {
        return Err("a sender file aliased the receiver's unfinished file".to_owned());
    }
    std::fs::remove_file(&planted).map_err(io_error)?;
    if std::fs::read(fourth_path).map_err(io_error)? != b"internal"
        || main_attachments.path().join(&internal_name).exists()
    {
        return Err("a sender file published under the receiver's unfinished name".to_owned());
    }
    let leftover = std::fs::read_dir(main_attachments.path())
        .map_err(io_error)?
        .filter_map(Result::ok)
        .any(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .to_ascii_lowercase()
                .starts_with(".mahbot-attachment-")
        });
    if leftover {
        return Err("an accepted attachment left a hidden partial or state file".to_owned());
    }
    Ok(())
}

/// A file already in the folder with the same name and bytes is the product's, not an
/// earlier copy of this message: the attachment gets a suffix and the existing file stays.
async fn existing_file_with_same_bytes_is_not_replaced(
    connected: &Ready,
    sim: &Sim,
    main_attachments: &tempfile::TempDir,
) -> Result<(), String> {
    let collision_dir = attachments_dir("sender-files-collision")?;
    let collision_file = collision_dir.path().join("taken.bin");
    std::fs::write(&collision_file, b"taken").map_err(io_error)?;
    let collision_target = main_attachments.path().join("taken.bin");
    std::fs::write(&collision_target, b"taken").map_err(io_error)?;
    messages::send(
        &connected.laptop_messages.messages,
        &connected.main.fingerprint(),
        draft(5, "collision").attachment(collision_file),
    )
    .str_err()?;
    let delivered = wait_for(
        sim,
        &connected.main_messages.collected,
        5,
        Duration::from_secs(60),
    )
    .await?;
    let fifth: serde_json::Value = serde_json::from_str(&delivered[4].document)
        .map_err(|error| format!("the collision document is not JSON: {error}"))?;
    let fifth_attachment = fifth
        .get("attachments")
        .and_then(serde_json::Value::as_array)
        .and_then(|attachments| attachments.first())
        .ok_or("the collision document names no attachment")?;
    let fifth_name = fifth_attachment
        .get("name")
        .and_then(serde_json::Value::as_str);
    let fifth_path = fifth_attachment
        .get("path")
        .and_then(serde_json::Value::as_str);
    let suffixed = main_attachments.path().join("taken-1.bin");
    if fifth_name != Some("taken-1.bin")
        || fifth_path
            != Some(
                suffixed
                    .to_str()
                    .ok_or("the suffixed collision path is not UTF-8")?,
            )
        || std::fs::read(&collision_target).map_err(io_error)? != b"taken"
        || std::fs::read(&suffixed).map_err(io_error)? != b"taken"
    {
        return Err(format!(
            "a pre-existing file was not suffixed or was replaced: {fifth_attachment}"
        ));
    }
    Ok(())
}

/// A reserved-looking sender name at the component ceiling is moved past the prefix and
/// fitted to one component.
async fn long_reserved_name_fits_component_ceiling(
    connected: &Ready,
    sim: &Sim,
    main_attachments: &tempfile::TempDir,
) -> Result<(), String> {
    let long_dir = attachments_dir("sender-files-long-internal")?;
    let long_suffix = "a".repeat(255 - ".mahbot-attachment-".len() - 64 - 1);
    let long_name = format!(".mahbot-attachment-{}.{long_suffix}", "0".repeat(64));
    if long_name.len() != 255 {
        return Err("the long reserved attachment name is not 255 bytes".to_owned());
    }
    let long_file = long_dir.path().join(&long_name);
    std::fs::write(&long_file, b"long").map_err(io_error)?;
    messages::send(
        &connected.laptop_messages.messages,
        &connected.main.fingerprint(),
        draft(6, "long internal name").attachment(long_file),
    )
    .str_err()?;
    let delivered = wait_for(
        sim,
        &connected.main_messages.collected,
        6,
        Duration::from_secs(60),
    )
    .await?;
    let sixth: serde_json::Value = serde_json::from_str(&delivered[5].document)
        .map_err(|error| format!("the long internal document is not JSON: {error}"))?;
    let sixth_attachment = sixth
        .get("attachments")
        .and_then(serde_json::Value::as_array)
        .and_then(|attachments| attachments.first())
        .ok_or("the long internal document names no attachment")?;
    let sixth_name = sixth_attachment
        .get("name")
        .and_then(serde_json::Value::as_str)
        .ok_or("the long internal attachment has no string name")?;
    let expected_long = format!("_{}", &long_name[..254]);
    if sixth_name != expected_long
        || sixth_name.len() != 255
        || std::fs::read(main_attachments.path().join(&expected_long)).map_err(io_error)? != b"long"
        || main_attachments.path().join(&long_name).exists()
    {
        return Err(format!(
            "a 255-byte reserved-looking attachment was published as {sixth_name}, not past \
             the reserved prefix within the component ceiling"
        ));
    }
    Ok(())
}

/// The receiving product takes a message whose attachment has just been published, but another
/// writer holds the receiver's queue: the published file stays with the product, the hidden
/// partials and state are removed, the sender keeps the message queued and the next offer
/// delivers it again (at-least-once) beside the kept copy.
async fn busy_accept_keeps_published_copy(
    connected: &Ready,
    sim: &Sim,
    main_attachments: &tempfile::TempDir,
    sender_files: &tempfile::TempDir,
    number: u64,
) -> Result<(), String> {
    let peer = connected.main.fingerprint();
    let busy_file = sender_files.path().join("busy.bin");
    let busy_bytes = b"busy accept bytes";
    std::fs::write(&busy_file, busy_bytes).map_err(io_error)?;
    // The receiver's message records start failing as the product takes the message, so the
    // take cannot be recorded.
    let faults = connected.main.root.faults();
    let armed = Arc::new(AtomicBool::new(false));
    let armed_hook = Arc::clone(&armed);
    let faults_hook = Arc::clone(&faults);
    connected
        .main_messages
        .collected
        .during_next_delivery(move || {
            faults_hook.fail_all(keys::message_prefix());
            armed_hook.store(true, Ordering::SeqCst);
        });
    let baseline = connected.main_messages.collected.len();
    let envelope = messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(number, "busy accept").attachment(busy_file.clone()),
    )
    .str_err()?;
    let mut waited = Duration::ZERO;
    loop {
        if armed.load(Ordering::SeqCst) && connected.main_messages.collected.len() > baseline {
            break;
        }
        if waited >= Duration::from_secs(60) {
            faults.allow_all();
            return Err("the busy-accept delivery did not reach the product".to_owned());
        }
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        sim.clock().advance(Duration::from_millis(100)).await;
        waited += Duration::from_millis(100);
    }
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    let published = main_attachments.path().join("busy.bin");
    if std::fs::read(&published).map_err(io_error)? != busy_bytes {
        return Err(
            "a busy-accept delivery did not leave the published file with the product".to_owned(),
        );
    }
    let hidden: Vec<String> = std::fs::read_dir(main_attachments.path())
        .map_err(io_error)?
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.to_ascii_lowercase().starts_with(".mahbot-attachment-"))
        .collect();
    if !hidden.is_empty() {
        return Err(format!(
            "a busy-accept delivery left hidden files: {hidden:?}"
        ));
    }
    let pending = connected
        .laptop_messages
        .messages
        .pending(&peer)
        .str_err()?;
    if pending.iter().all(|queued| queued.id() != envelope.id()) {
        return Err("a busy-accept delivery removed the sender's queued message".to_owned());
    }
    faults.allow_all();
    wait_for(
        sim,
        &connected.main_messages.collected,
        baseline + 2,
        Duration::from_secs(60),
    )
    .await?;
    connected
        .wait_laptop_empty(sim, Duration::from_secs(60))
        .await?;
    let deliveries = connected.main_messages.collected.deliveries();
    let first: serde_json::Value = serde_json::from_str(&deliveries[baseline].document)
        .map_err(|error| format!("the busy-accept document is not JSON: {error}"))?;
    let second: serde_json::Value = serde_json::from_str(&deliveries[baseline + 1].document)
        .map_err(|error| format!("the retried busy-accept document is not JSON: {error}"))?;
    let name_of = |document: &serde_json::Value| {
        document
            .get("attachments")
            .and_then(serde_json::Value::as_array)
            .and_then(|attachments| attachments.first())
            .and_then(|attachment| attachment.get("name"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    if name_of(&first).as_deref() != Some("busy.bin")
        || name_of(&second).as_deref() != Some("busy-1.bin")
        || std::fs::read(&published).map_err(io_error)? != busy_bytes
        || std::fs::read(main_attachments.path().join("busy-1.bin")).map_err(io_error)?
            != busy_bytes
    {
        return Err(format!(
            "a busy-accept retry did not deliver beside the kept copy: {:?}, {:?}",
            name_of(&first),
            name_of(&second)
        ));
    }
    Ok(())
}

/// A second offer while the first offer's identifier is still in flight: the receiver leaves it
/// unanswered and publishes nothing.
async fn busy_begin_leaves_offer_unanswered(
    connected: &Ready,
    sim: &Sim,
    main_attachments: &tempfile::TempDir,
    sender_files: &tempfile::TempDir,
    number: u64,
) -> Result<Connection, String> {
    let peer = connected.main.fingerprint();
    let laptop_peer = connected.laptop.fingerprint();
    let begin_bytes = b"busy begin bytes";
    let begin_file = sender_files.path().join("begin.bin");
    std::fs::write(&begin_file, begin_bytes).map_err(io_error)?;
    let begin_text = begin_file
        .to_str()
        .ok_or("the begin-busy attachment path is not UTF-8")?
        .to_owned();
    let begin_envelope = messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(number, "busy begin").attachment(begin_file),
    )
    .str_err()?;
    connected
        .laptop_messages
        .messages
        .drop_message(&peer, &begin_envelope.id())
        .str_err()?;
    let begin_message = Message::new(
        begin_envelope,
        attachment_document(
            number,
            "busy begin",
            &begin_text,
            "begin.bin",
            begin_bytes.len() as u64,
        ),
    )
    .str_err()?;
    let connection = wait_live(sim, &connected.laptop_managed.connections, &peer).await?;
    let begin_baseline = connected.main_messages.collected.len();
    let begin_place = messages::attachment_place(
        main_attachments.path(),
        &laptop_peer,
        begin_envelope.id(),
        0,
    );
    let encoded = begin_message.encode().str_err()?;
    // The first offer claims the identifier and waits for its plan.
    let (mut first_send, mut first_recv) = connection.open_bi().await.str_err()?;
    first_send.write_all(&encoded).await.str_err()?;
    let ready_frame = read_wire_frame(&mut first_recv, ANSWER_MAGIC, ANSWER_BYTES).await?;
    let ready = messages::decode_answer(&ready_frame).str_err()?;
    if ready != Answer::Ready {
        return Err(format!(
            "the first offer was answered `{ready:?}`, not ready"
        ));
    }
    // A second concurrent offer of the same identifier meets the in-flight claim: no answer, no
    // delivery and no filed copy.
    let (mut second_send, mut second_recv) = connection.open_bi().await.str_err()?;
    second_send.write_all(&encoded).await.str_err()?;
    second_send.finish().str_err()?;
    let second_answer = read_wire_frame(&mut second_recv, ANSWER_MAGIC, ANSWER_BYTES).await;
    if second_answer.is_ok()
        || connected.main_messages.collected.len() != begin_baseline
        || main_attachments.path().join("begin.bin").exists()
        || begin_place.partial.exists()
        || begin_place.state.exists()
        || begin_place.copy.exists()
        || begin_place.published.exists()
    {
        return Err(format!(
            "a second offer while the first was in flight was answered \
             `{second_answer:?}`, delivered or published"
        ));
    }
    // Dropping the first stream releases its claim and leaves the connection usable.
    let _ = first_send.finish();
    drop(first_send);
    drop(first_recv);
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    if main_attachments.path().join("begin.bin").exists()
        || begin_place.partial.exists()
        || begin_place.state.exists()
        || begin_place.copy.exists()
        || begin_place.published.exists()
    {
        return Err("the abandoned first offer left files behind".to_owned());
    }
    Ok(connection)
}

/// The receiver's records are unreachable while the files are published: the product is not
/// called, the file this attempt published is removed and the verified partial stays for the next
/// offer to resume from its end.
async fn pre_delivery_busy_keeps_partial_and_resumes(
    connection: &Connection,
    connected: &Ready,
    sim: &Sim,
    main_attachments: &tempfile::TempDir,
    sender_files: &tempfile::TempDir,
    number: u64,
) -> Result<(), String> {
    let laptop_peer = connected.laptop.fingerprint();
    let partial_bytes = b"busy partial bytes";
    let partial_message = manual_attachment(
        connected,
        sender_files,
        number,
        "busy before delivery",
        "partial.bin",
        partial_bytes,
    )?;
    let partial_plan = plan_frame(&digest_of(partial_bytes), partial_bytes.len() as u64);
    let partial_place = messages::attachment_place(
        main_attachments.path(),
        &laptop_peer,
        partial_message.envelope().id(),
        0,
    );
    let partial_baseline = connected.main_messages.collected.len();
    let (offsets, mut send, mut recv) =
        attachment_start(connection, &partial_message, &partial_plan).await?;
    if offsets != vec![0] {
        return Err(format!(
            "a pre-delivery busy attempt resumed from {offsets:?}, not zero"
        ));
    }
    // With the receiver's records unreachable while the files arrive, the accept cannot record
    // the take: the product is not called, the created copy is removed and the verified partial
    // stays. On a host with no unix modes the root lock stands in.
    #[cfg(unix)]
    let partial_hidden = connected
        .main
        .storage()
        .hide_records_dir()
        .map_err(io_error)?;
    #[cfg(not(unix))]
    connected.main.storage().fail_all(keys::message_prefix());
    send.write_all(partial_bytes).await.str_err()?;
    send.finish().str_err()?;
    let partial_answer = read_wire_frame(&mut recv, ANSWER_MAGIC, ANSWER_BYTES).await;
    let mut waited = Duration::ZERO;
    loop {
        let written = std::fs::metadata(&partial_place.partial)
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        if written == partial_bytes.len() as u64
            && !main_attachments.path().join("partial.bin").exists()
        {
            break;
        }
        if waited >= Duration::from_secs(60) {
            #[cfg(unix)]
            partial_hidden.restore().map_err(io_error)?;
            #[cfg(not(unix))]
            connected.main.storage().allow_all();
            return Err("a pre-delivery busy attempt did not keep its partial".to_owned());
        }
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        sim.clock().advance(Duration::from_millis(100)).await;
        waited += Duration::from_millis(100);
    }
    #[cfg(unix)]
    partial_hidden.restore().map_err(io_error)?;
    #[cfg(not(unix))]
    connected.main.storage().allow_all();
    if partial_answer.is_ok()
        || connected.main_messages.collected.len() != partial_baseline
        || !partial_place.state.exists()
    {
        return Err(
            "a pre-delivery busy attempt was answered or delivered, or lost its state".to_owned(),
        );
    }
    let (offsets, mut send, mut recv) =
        attachment_start(connection, &partial_message, &partial_plan).await?;
    if offsets != vec![partial_bytes.len() as u64] {
        return Err(format!(
            "a resumed pre-delivery busy attempt asked for {offsets:?}, not the partial's end"
        ));
    }
    send.finish().str_err()?;
    let frame = read_wire_frame(&mut recv, ANSWER_MAGIC, ANSWER_BYTES).await?;
    let answer = messages::decode_answer(&frame).str_err()?;
    if answer != Answer::Taken
        || connected.main_messages.collected.len() != partial_baseline + 1
        || std::fs::read(main_attachments.path().join("partial.bin")).map_err(io_error)?
            != partial_bytes
    {
        return Err(format!(
            "a resumed pre-delivery busy attempt was answered `{answer:?}` or published nothing"
        ));
    }
    for hidden in [
        &partial_place.partial,
        &partial_place.state,
        &partial_place.copy,
        &partial_place.published,
    ] {
        if hidden.exists() {
            return Err(format!(
                "a resumed pre-delivery busy attempt left {}",
                hidden.display()
            ));
        }
    }
    Ok(())
}

/// The product refuses a message while the receiver's records fail: no answer is
/// sent, the file this attempt published is removed, and the verified partial stays so the next
/// offer resumes from its end; once the store works again the refusal is answered and the hidden
/// files are removed.
async fn product_refusal_busy_keeps_partial_and_resumes(
    connection: &Connection,
    connected: &Ready,
    sim: &Sim,
    main_attachments: &tempfile::TempDir,
    sender_files: &tempfile::TempDir,
    number: u64,
) -> Result<(), String> {
    let laptop_peer = connected.laptop.fingerprint();
    let bytes = b"refused busy partial bytes";
    let message = manual_attachment(
        connected,
        sender_files,
        number,
        "refused busy",
        "refused-busy.bin",
        bytes,
    )?;
    let plan = plan_frame(&digest_of(bytes), bytes.len() as u64);
    let place = messages::attachment_place(
        main_attachments.path(),
        &laptop_peer,
        message.envelope().id(),
        0,
    );
    let faults = connected.main.root.faults();
    let armed = Arc::new(AtomicBool::new(false));
    let armed_hook = Arc::clone(&armed);
    let faults_hook = Arc::clone(&faults);
    connected
        .main_messages
        .collected
        .during_next_delivery(move || {
            faults_hook.fail_all(keys::message_prefix());
            armed_hook.store(true, Ordering::SeqCst);
        });
    connected.main_messages.collected.refuse();
    let baseline = connected.main_messages.collected.len();
    let (offsets, mut send, mut recv) = attachment_start(connection, &message, &plan).await?;
    if offsets != vec![0] {
        return Err(format!(
            "a refused-busy attempt resumed from {offsets:?}, not zero"
        ));
    }
    send.write_all(bytes).await.str_err()?;
    send.finish().str_err()?;
    let first_answer = read_wire_frame(&mut recv, ANSWER_MAGIC, ANSWER_BYTES).await;
    let published = main_attachments.path().join("refused-busy.bin");
    let mut waited = Duration::ZERO;
    loop {
        let written = std::fs::metadata(&place.partial)
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        if written == bytes.len() as u64 && !published.exists() && armed.load(Ordering::SeqCst) {
            break;
        }
        if waited >= Duration::from_secs(60) {
            faults.allow_all();
            return Err("a refused-busy attempt did not keep its partial".to_owned());
        }
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        sim.clock().advance(Duration::from_millis(100)).await;
        waited += Duration::from_millis(100);
    }
    faults.allow_all();
    if first_answer.is_ok()
        || !place.state.exists()
        || connected.main_messages.collected.len() != baseline
    {
        return Err("a refused-busy attempt was answered, delivered, or lost its state".to_owned());
    }
    let (offsets, mut send, mut recv) = attachment_start(connection, &message, &plan).await?;
    if offsets != vec![bytes.len() as u64] {
        return Err(format!(
            "a resumed refused-busy attempt asked for {offsets:?}, not the partial's end"
        ));
    }
    send.finish().str_err()?;
    let frame = read_wire_frame(&mut recv, ANSWER_MAGIC, ANSWER_BYTES).await?;
    let answer = messages::decode_answer(&frame).str_err()?;
    connected.main_messages.collected.allow();
    if answer != Answer::RefusedByProduct {
        return Err(format!(
            "a resumed refused-busy attempt was answered `{answer:?}`, not the product refusal"
        ));
    }
    for hidden in [&place.partial, &place.state, &place.copy, &place.published] {
        if hidden.exists() {
            return Err(format!(
                "a resumed refused-busy attempt left {}",
                hidden.display()
            ));
        }
    }
    if published.exists() || connected.main_messages.collected.len() != baseline {
        return Err("a resumed refused-busy attempt published or delivered a file".to_owned());
    }
    Ok(())
}

pub(crate) fn order_is_kept_within_a_pair_and_two_peers_do_not_share_it() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let receiver = sim.machine().map_err(io_error)?;
        let first = sim.machine().map_err(io_error)?;
        let second = sim.machine().map_err(io_error)?;
        pair_both(&receiver, &first)?;
        pair_both(&receiver, &second)?;
        for sender in [&first, &second] {
            receiver
                .rights()?
                .bind(&sender.fingerprint(), main_binding(&label("admin")?)?)
                .str_err()?;
            receiver
                .rights()?
                .grant(
                    &pair(sender, &label("admin")?),
                    crate::rights::write(),
                    person("egor")?,
                    None,
                )
                .str_err()?;
        }
        let receiver_managed = Managed::start(&sim, &beacon, &receiver, &receiver.records())?;
        let first_managed = Managed::start(&sim, &beacon, &first, &first.records())?;
        let second_managed = Managed::start(&sim, &beacon, &second, &second.records())?;
        let receiver_messages = Messaging::open(&sim, &receiver, Arc::new(NoFloor))?;
        let first_messages = Messaging::open(&sim, &first, Arc::new(NoFloor))?;
        let second_messages = Messaging::open(&sim, &second, Arc::new(NoFloor))?;
        for round in 0..3u64 {
            messages::send(
                &first_messages.messages,
                &receiver.fingerprint(),
                draft(round + 1, format!("first {round}")),
            )
            .str_err()?;
            messages::send(
                &second_messages.messages,
                &receiver.fingerprint(),
                draft(round + 1, format!("second {round}")),
            )
            .str_err()?;
        }
        receiver_messages.serve(&receiver_managed.connections, &first);
        receiver_messages.serve(&receiver_managed.connections, &second);
        first_messages.serve(&first_managed.connections, &receiver);
        second_messages.serve(&second_managed.connections, &receiver);
        let _first_keeper = spawn_keeper(&first_managed, &receiver);
        let _second_keeper = spawn_keeper(&second_managed, &receiver);
        let delivered = wait_for(
            &sim,
            &receiver_messages.collected,
            6,
            Duration::from_secs(180),
        )
        .await?;
        let counts_of = |sender: &Machine| -> Vec<u64> {
            delivered
                .iter()
                .filter(|delivery| delivery.sender == sender.fingerprint())
                .map(|delivery| delivery.envelope.count())
                .collect()
        };
        let first_counts = counts_of(&first);
        let second_counts = counts_of(&second);
        if first_counts != vec![1, 2, 3] {
            return Err(format!(
                "the first sender's counts arrived as {first_counts:?}, not 1, 2, 3 in order"
            ));
        }
        if second_counts != vec![1, 2, 3] {
            return Err(format!(
                "the second sender's counts arrived as {second_counts:?}, not 1, 2, 3 in order"
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_dropped_message_is_declared_as_a_gap() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let (main, laptop) = paired_machines(&sim)?;
        main.rights()?
            .bind(&laptop.fingerprint(), main_binding(&label("admin")?)?)
            .str_err()?;
        main.rights()?
            .grant(
                &pair(&laptop, &label("admin")?),
                crate::rights::write(),
                person("egor")?,
                None,
            )
            .str_err()?;
        let main_managed = Managed::start(&sim, &beacon, &main, &main.records())?;
        let laptop_managed = Managed::start(&sim, &beacon, &laptop, &laptop.records())?;
        let main_messages = Messaging::open(&sim, &main, Arc::new(NoFloor))?;
        let laptop_messages = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let first = messages::send(
            &laptop_messages.messages,
            &main.fingerprint(),
            draft(1, "first"),
        )
        .str_err()?;
        let lost = messages::send(
            &laptop_messages.messages,
            &main.fingerprint(),
            draft(2, "lost on the way"),
        )
        .str_err()?;
        let third = messages::send(
            &laptop_messages.messages,
            &main.fingerprint(),
            draft(3, "third"),
        )
        .str_err()?;
        if lost.count() != 2 || third.count() != 3 {
            return Err("the sender did not count the three messages one, two, three".to_owned());
        }
        let connection = dial_pair(&sim, &main, &laptop, &main_managed, &laptop_managed).await?;
        main_messages.serve(&main_managed.connections, &laptop);
        let one = Message::new(first, document_text(1, "first")).str_err()?;
        let three = Message::new(third, document_text(3, "third")).str_err()?;
        for (message, expected) in [(&one, "taken"), (&three, "taken")] {
            let answer = within(
                &sim,
                Duration::from_secs(60),
                offer_raw(&connection, message),
            )
            .await??;
            if answer != Answer::Taken {
                return Err(format!(
                    "the offer of a {expected} message was answered {answer:?}"
                ));
            }
        }
        let delivered = main_messages.collected.deliveries();
        if delivered.len() != 2 {
            return Err(format!(
                "the receiver's caller was handed {} messages, not two",
                delivered.len()
            ));
        }
        if delivered[0].envelope.count() != 1 || delivered[0].gap.is_some() {
            return Err(format!(
                "the first delivery is count {} with gap {:?}, not one with no gap",
                delivered[0].envelope.count(),
                delivered[0].gap
            ));
        }
        if delivered[1].envelope.count() != 3 || delivered[1].gap != Some(Gap::Missing { count: 1 })
        {
            return Err(format!(
                "the second delivery is count {} with gap {:?}, not three declaring one missing",
                delivered[1].envelope.count(),
                delivered[1].gap
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_damaged_record_blocks_its_operation_and_the_service_continues() -> Result<(), String>
{
    block_on(async {
        let (sim, beacon) = world()?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            draft(1, "a message the receiver's taken memory cannot hold"),
        )
        .str_err()?;
        let connection = wait_live(
            &sim,
            &connected.laptop_managed.connections,
            &connected.main.fingerprint(),
        )
        .await?;

        // A damaged taken bucket blocks taking for that peer alone: the offer is answered
        // nothing, nothing is delivered, and the service keeps reading the connection.
        let receiver_key = keys::message_taken(&connected.laptop.fingerprint(), 0);
        connected
            .main
            .storage()
            .write_key(&receiver_key, b"not a taken bucket")
            .map_err(io_error)?;
        connected.serve_main();
        let envelope = connected
            .laptop_messages
            .messages
            .pending(&connected.main.fingerprint())
            .str_err()?
            .into_iter()
            .next()
            .ok_or("the sender's queue lost the message the case composed")?;
        let message = Message::new(
            envelope,
            document_text(1, "a message the receiver's taken memory cannot hold"),
        )
        .str_err()?;
        let offered = within(
            &sim,
            Duration::from_secs(30),
            offer_raw(&connection, &message),
        )
        .await;
        match offered {
            // The receiver answered nothing: the sender reads an empty answer.
            Ok(Err(_)) => {}
            Ok(Ok(answer)) => {
                return Err(format!(
                    "an offer blocked by a damaged taken record was answered `{answer:?}`"
                ));
            }
            Err(error) => {
                return Err(format!(
                    "the receiver did not leave the blocked offer unanswered promptly: {error}"
                ));
            }
        }
        if !connected.main_messages.collected.is_empty() {
            return Err(format!(
                "a damaged taken bucket still delivered {} messages",
                connected.main_messages.collected.len()
            ));
        }
        if connected
            .main
            .storage()
            .read_key(&receiver_key)
            .map_err(io_error)?
            .as_deref()
            != Some(b"not a taken bucket".as_slice())
        {
            return Err("reading the blocked offer rewrote the damaged record".to_owned());
        }
        // Deleting the damaged record repairs the peer; the same offer is then taken.
        connected
            .main
            .storage()
            .delete_key(&receiver_key)
            .map_err(io_error)?;
        let answer = within(
            &sim,
            Duration::from_secs(30),
            offer_raw(&connection, &message),
        )
        .await??;
        if answer != Answer::Taken || connected.main_messages.collected.len() != 1 {
            return Err(format!(
                "the repaired receiver answered `{answer:?}` and delivered {} messages, not one",
                connected.main_messages.collected.len()
            ));
        }

        // A damaged taken record on the sender does not stop its offers: its queue sweep skips
        // the damaged record and the next message is delivered.
        messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            draft(2, "a second message from a sender with a damaged record"),
        )
        .str_err()?;
        let sender_key = keys::message_taken(&connected.main.fingerprint(), 0);
        connected
            .laptop
            .storage()
            .write_key(&sender_key, b"not a taken bucket")
            .map_err(io_error)?;
        connected.serve_laptop();
        let delivered = wait_for(
            &sim,
            &connected.main_messages.collected,
            2,
            Duration::from_secs(60),
        )
        .await?;
        if delivered[1].envelope.id().as_bytes() != &id_bytes(2)
            || document_content(&delivered[1].document)?
                != "a second message from a sender with a damaged record"
        {
            return Err(format!(
                "a sender with a damaged taken record delivered {delivered:?}"
            ));
        }
        if connected
            .laptop
            .storage()
            .read_key(&sender_key)
            .map_err(io_error)?
            .as_deref()
            != Some(b"not a taken bucket".as_slice())
        {
            return Err("the sender's damaged taken record was rewritten".to_owned());
        }
        Ok(())
    })
}

pub(super) async fn raw_peer(
    sim: &Sim,
    peer: &Machine,
    trusts: Fingerprint,
    at: SocketAddr,
    window: Option<u32>,
    placeholder: Option<u8>,
) -> Result<(quinn::Endpoint, Connection), String> {
    let (endpoint, connection) = raw_connection(sim, peer, trusts, at, window).await?;
    if let Some(placeholder) = placeholder {
        let (mut send, mut recv) = connection.open_bi().await.str_err()?;
        send.write_all(&exchange_frame(placeholder))
            .await
            .str_err()?;
        send.finish().str_err()?;
        let _ = recv.read_to_end(MAX_EXCHANGE_BYTES).await;
    }
    Ok((endpoint, connection))
}

/// A raw peer that sends `frame` as the connection exchange and answers with the machine's own
/// exchange frame.
pub(super) async fn raw_peer_exchange(
    sim: &Sim,
    peer: &Machine,
    trusts: Fingerprint,
    at: SocketAddr,
    frame: &[u8],
) -> Result<(quinn::Endpoint, Connection, Vec<u8>), String> {
    let (endpoint, connection) = raw_connection(sim, peer, trusts, at, None).await?;
    let answer = raw_exchange(&connection, frame, async { Ok(()) }).await?;
    Ok((endpoint, connection, answer))
}

/// As [`raw_peer_exchange`], running `before_frame` after the exchange stream is opened and
/// before the raw frame is written.
pub(super) async fn raw_peer_exchange_after<F, Fut>(
    sim: &Sim,
    peer: &Machine,
    trusts: Fingerprint,
    at: SocketAddr,
    frame: &[u8],
    before_frame: F,
) -> Result<(quinn::Endpoint, Connection, Vec<u8>), String>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let (endpoint, connection, answer) =
        raw_peer_exchange_after_answer(sim, peer, trusts, at, frame, before_frame).await?;
    Ok((endpoint, connection, answer?))
}

/// As [`raw_peer_exchange_after`], keeping the connection even when reading the answer fails
/// because the accepting side closed it.
pub(super) async fn raw_peer_exchange_after_answer<F, Fut>(
    sim: &Sim,
    peer: &Machine,
    trusts: Fingerprint,
    at: SocketAddr,
    frame: &[u8],
    before_frame: F,
) -> Result<(quinn::Endpoint, Connection, Result<Vec<u8>, String>), String>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let (endpoint, connection) = raw_connection(sim, peer, trusts, at, None).await?;
    let answer = raw_exchange(&connection, frame, before_frame()).await;
    Ok((endpoint, connection, answer))
}

async fn raw_exchange(
    connection: &Connection,
    frame: &[u8],
    before_frame: impl std::future::Future<Output = Result<(), String>>,
) -> Result<Vec<u8>, String> {
    let (mut send, mut recv) = connection.open_bi().await.str_err()?;
    before_frame.await?;
    send.write_all(frame).await.str_err()?;
    send.finish().str_err()?;
    recv.read_to_end(MAX_EXCHANGE_BYTES).await.str_err()
}

async fn raw_connection(
    sim: &Sim,
    peer: &Machine,
    trusts: Fingerprint,
    at: SocketAddr,
    window: Option<u32>,
) -> Result<(quinn::Endpoint, Connection), String> {
    let policy = TrustSet::default();
    policy.insert(trusts);
    let tls = mahbot_peers::internals::tls::client_config(
        &peer.identity,
        Arc::new(policy),
        mahbot_peers::internals::tls::ALPN,
    )
    .str_err()?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls))
        .map_err(|error| format!("{error:?}"))?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    if let Some(window) = window {
        transport.stream_receive_window(window.into());
    }
    config.transport_config(Arc::new(transport));
    let socket = sim.link().attach_next();
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        Arc::clone(&socket) as Arc<dyn quinn::AsyncUdpSocket>,
        sim.clock().runtime(),
    )
    .str_err()?;
    let connection = endpoint
        .connect_with(config, at, mahbot_peers::internals::net::SERVER_NAME)
        .str_err()?
        .await
        .str_err()?;
    Ok((endpoint, connection))
}

pub(crate) fn a_failing_queue_store_does_not_stop_the_service() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        connected.serve_laptop();
        connected.serve_main();
        messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            draft(1, "queued while the record store fails"),
        )
        .str_err()?;
        connected
            .laptop
            .storage()
            .fail_writes(keys::message_prefix());
        connected
            .laptop
            .storage()
            .fail_deletes(keys::message_prefix());
        sim.clock().advance(Duration::from_secs(5)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let pending = connected
            .laptop_messages
            .messages
            .pending(&connected.main.fingerprint())
            .str_err()?;
        if pending.len() != 1 {
            return Err(format!(
                "a failing queue store kept {} messages, not the one it could not remove",
                pending.len()
            ));
        }
        sim.clock().advance(Duration::from_secs(3)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        connected.laptop.storage().allow_all();
        sim.clock().advance(Duration::from_secs(1)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let pending = connected
            .laptop_messages
            .messages
            .pending(&connected.main.fingerprint())
            .str_err()?;
        if !pending.is_empty() {
            return Err(format!(
                "the queue still holds {} messages after the other writer let go",
                pending.len()
            ));
        }
        if connected.main_messages.collected.len() != 1 {
            return Err(format!(
                "the caller was handed the message {} times, not once",
                connected.main_messages.collected.len()
            ));
        }
        let admin = label("admin")?;
        let bound = pair(&connected.laptop, &admin);
        let owner = person("owner")?;
        connected
            .main
            .rights()?
            .withdraw(&bound, crate::rights::write(), owner.clone())
            .str_err()?;
        let captured = Captured::default();
        let _guard = tracing::subscriber::set_default(captured.clone());
        messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            draft(2, "refused while the queue is held"),
        )
        .str_err()?;
        connected
            .laptop
            .storage()
            .fail_writes(keys::message_prefix());
        connected
            .laptop
            .storage()
            .fail_deletes(keys::message_prefix());
        sim.clock().advance(Duration::from_secs(10)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let events = captured.events();
        let refusals = named(&events, "message_refused").len();
        if refusals == 0 {
            return Err("a refusal met while the queue was held emitted no event".to_owned());
        }
        if refusals > 15 {
            return Err(format!(
                "a failing queue store was refused {refusals} times in ten seconds: the \
                 service is spinning through its queue records"
            ));
        }
        connected.laptop.storage().allow_all();
        sim.clock().advance(Duration::from_secs(3)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let pending = connected
            .laptop_messages
            .messages
            .pending(&connected.main.fingerprint())
            .str_err()?;
        if !pending.is_empty() {
            return Err(format!(
                "the queue still holds {} refused messages after the other writer let go",
                pending.len()
            ));
        }
        if connected.main_messages.collected.len() != 1 {
            return Err(format!(
                "a refused message reached the caller: {} deliveries, not the one taken before",
                connected.main_messages.collected.len()
            ));
        }
        Ok(())
    })
}

#[cfg(unix)]
pub(crate) fn a_queue_that_cannot_be_written_is_retried_and_a_record_that_cannot_be_read_ends()
-> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            draft(1, "taken into a queue that cannot shrink"),
        )
        .str_err()?;
        // Removing a taken message deletes its record in the records directory, so a directory no
        // account may write cannot lose a message the receiver took.
        connected
            .laptop
            .storage()
            .set_records_dir_mode(0o500)
            .map_err(io_error)?;
        connected.serve_laptop();
        connected.serve_main();
        wait_for(
            &sim,
            &connected.main_messages.collected,
            1,
            Duration::from_secs(120),
        )
        .await?;
        sim.clock().advance(PROMPT).await;
        if !connected.laptop_messages.running() {
            return Err(
                "a queue the operating system will not write ended the sender's service instead \
                 of being retried"
                    .to_owned(),
            );
        }
        let pending = connected
            .laptop_messages
            .messages
            .pending(&connected.main.fingerprint())
            .str_err()?;
        if pending.len() != 1 {
            return Err(format!(
                "a queue that could not remove a taken message holds {} of them, not the one",
                pending.len()
            ));
        }
        connected
            .laptop
            .storage()
            .set_records_dir_mode(0o700)
            .map_err(io_error)?;
        connected
            .wait_laptop_empty(&sim, Duration::from_secs(120))
            .await?;
        if connected.main_messages.collected.len() != 1 {
            return Err(format!(
                "the caller was handed {} messages, not the one the receiver took once",
                connected.main_messages.collected.len()
            ));
        }
        if !connected.laptop_messages.running() {
            return Err("the sender's service ended after the fault passed".to_owned());
        }

        let second = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        let record = second
            .laptop
            .storage()
            .record_name(&second.main.fingerprint())
            .map_err(io_error)?;
        second.serve_laptop();
        sim.clock().advance(Duration::from_secs(3)).await;
        second
            .laptop
            .storage()
            .write_record(&second.main.fingerprint(), b"not a record")
            .map_err(io_error)?;
        let ending = single_ending(&sim, &second.laptop_messages, PROMPT).await?;
        let Err(text) = ending else {
            return Err("a record that cannot be read ended the service cleanly".to_owned());
        };
        if !text.contains(&record) {
            return Err(format!(
                "the service's ending does not name {record}: `{text}`"
            ));
        }
        // A stream task's decision outlives its round: a deferred record fault from an earlier
        // round does not end the service, while the malformed record's folder decision filed in
        // the same cell does.
        let scaffold = pairing::scaffold()?;
        let folder = FolderName::new("shared").str_err()?;
        let folder_impl = MemoryFolder::new();
        let right_supplies = Supplies {
            folders: vec![(folder.clone(), Arc::clone(&folder_impl) as Arc<dyn Folder>)],
            ..Supplies::default()
        };
        let (left_runner, right_runner) =
            pairing::paired(&scaffold, Supplies::default(), right_supplies).await?;
        let right_pair = pair(&scaffold.left, &label(pairing::RIGHT_LABEL)?);
        let egor = person("egor")?;
        right_runner
            .machine
            .rights()
            .grant(&right_pair, crate::rights::take_files(), egor, None)
            .str_err()?;
        let hidden = scaffold
            .right
            .storage()
            .hide_records_dir()
            .map_err(io_error)?;
        let _first = within(
            &scaffold.sim,
            Duration::from_secs(60),
            left_runner
                .machine
                .list_folder(&scaffold.right.fingerprint(), &folder),
        )
        .await
        .map_err(|error| format!("first folder request: {error}"))?;
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        if right_runner.any_ended() {
            return Err(
                "a transient record fault ended the receiving service instead of being retried"
                    .to_owned(),
            );
        }
        hidden.restore().map_err(io_error)?;
        scaffold.sim.clock().advance(Duration::from_secs(2)).await;
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        let left_peer = scaffold.left.fingerprint();
        let record = scaffold
            .right
            .storage()
            .record_name(&left_peer)
            .map_err(io_error)?;
        scaffold
            .right
            .root
            .write_record(&left_peer, b"not a record")
            .map_err(io_error)?;
        let sender = Arc::clone(&left_runner.machine);
        let right_peer = scaffold.right.fingerprint();
        let asked = folder.clone();
        let asking = tokio::spawn(async move { sender.list_folder(&right_peer, &asked).await });
        let ending = within(
            &scaffold.sim,
            Duration::from_secs(60),
            right_runner.wait_end(),
        )
        .await
        .map_err(|error| format!("waiting for the runner: {error}"))?;
        asking.abort();
        let Some(refusal) = ending else {
            return Err("the receiving service did not end on the record's decision".to_owned());
        };
        let text = refusal.to_string();
        if !text.contains(&record) {
            return Err(format!(
                "the refusal does not name the record {record}: `{text}`"
            ));
        }
        Ok(())
    })
}

pub(crate) fn the_hosts_floor_refuses_a_message_and_its_words_stay_local() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let words = "the host does not take messages";
        let floor: Arc<dyn Floor> = Arc::new(|_pair: &Pair, right: &RightName| {
            (right == &crate::rights::write()).then(|| words.to_owned())
        });
        let connected = ready(&sim, &beacon, false, floor).await?;
        let captured = Captured::default();
        let _guard = tracing::subscriber::set_default(captured.clone());
        messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            draft(1, "will you take this?"),
        )
        .str_err()?;
        connected.serve_laptop();
        connected.serve_main();
        connected
            .wait_laptop_empty(&sim, Duration::from_secs(120))
            .await?;
        if !connected.main_messages.collected.is_empty() {
            return Err(format!(
                "a host whose floor refuses messages was handed {} of them",
                connected.main_messages.collected.len()
            ));
        }
        let events = captured.events();
        let sender = format!("peer={}", connected.main.fingerprint());
        let refused = named(&events, "message_refused");
        if !refused
            .iter()
            .any(|fields| fields.contains(&sender) && fields.contains("reason=\"floor\""))
        {
            return Err(format!(
                "the sender emitted no floor refusal of a message the host's floor refused: \
                 {refused:?}"
            ));
        }
        if events
            .iter()
            .any(|event| event.fields.contains(&sender) && event.fields.contains(words))
        {
            return Err("the sender's events carried the host's own floor wording".to_owned());
        }
        let expected = format!("refusal=the floor refused: {words}");
        let floors = named(&events, "refused");
        if !floors
            .iter()
            .any(|fields| fields.contains("right=write") && fields.contains(&expected))
        {
            return Err(format!(
                "the receiver's refusal event did not name the host's own floor wording: {floors:?}"
            ));
        }
        let admin = label("admin")?;
        let question = Question {
            speaker: Speaker::Authenticated(connected.laptop.fingerprint()),
            pair: pair(&connected.laptop, &admin),
            operation: Operation::ReceiveMessage,
        };
        match mahbot_peers::internals::peer::rights::decide(
            &connected.main.rights()?,
            &question,
            &NoFloor,
            NOW,
        )
        .str_err()?
        {
            Decision::Allowed { .. } => Ok(()),
            Decision::Refused { refusal } => Err(format!(
                "a host's floor refusal left the pair's write right refused at the `{}` step",
                refusal_step(&refusal)
            )),
        }
    })
}

async fn rights_refusal_drops_and_queue_moves_on() -> Result<(), String> {
    let (sim, beacon) = world()?;
    let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
    let admin = label("admin")?;
    let pair = pair(&connected.laptop, &admin);
    let owner = person("owner")?;
    connected
        .main
        .rights()?
        .withdraw(&pair, crate::rights::write(), owner.clone())
        .str_err()?;
    let bodies: [&str; 2] = ["refused one", "refused two"];
    let mut envelopes = Vec::new();
    for (index, body) in bodies.iter().enumerate() {
        envelopes.push(
            messages::send(
                &connected.laptop_messages.messages,
                &connected.main.fingerprint(),
                draft(index as u64 + 1, *body),
            )
            .str_err()?,
        );
    }
    connected.serve_laptop();
    connected.serve_main();
    connected
        .wait_laptop_empty(&sim, Duration::from_secs(120))
        .await?;
    sim.clock().advance(Duration::from_secs(5)).await;
    if !connected
        .laptop_messages
        .messages
        .pending(&connected.main.fingerprint())
        .str_err()?
        .is_empty()
    {
        return Err("a refused message was queued again".to_owned());
    }
    if !connected.main_messages.collected.is_empty() {
        return Err("a refused message reached the receiver's caller".to_owned());
    }
    connected
        .main
        .rights()?
        .grant(&pair, crate::rights::write(), owner, None)
        .str_err()?;
    messages::send(
        &connected.laptop_messages.messages,
        &connected.main.fingerprint(),
        draft(3, "and this one"),
    )
    .str_err()?;
    let delivered = wait_for(
        &sim,
        &connected.main_messages.collected,
        1,
        Duration::from_secs(120),
    )
    .await?;
    let delivery = &delivered[0];
    if document_content(&delivery.document)? != "and this one" {
        return Err("the message after the refusals did not arrive".to_owned());
    }
    if delivery.envelope.count() != 3 || delivery.gap != Some(Gap::Missing { count: 2 }) {
        return Err(format!(
            "the message after two refusals is count {} with gap {:?}, not three declaring \
                 two missing",
            delivery.envelope.count(),
            delivery.gap
        ));
    }
    // A document larger than the stream window still reaches its refusal: the blocked write is
    // answered on the reverse half of the stream.
    connected
        .main
        .rights()?
        .withdraw(&pair, crate::rights::write(), person("owner")?)
        .str_err()?;
    let large = "\u{1}".repeat(2 * 1024 * 1024);
    let large_envelope = messages::send(
        &connected.laptop_messages.messages,
        &connected.main.fingerprint(),
        draft(4, large),
    )
    .str_err()?;
    if large_envelope.count() != 4 {
        return Err(format!(
            "the large refused message is count {}, not four",
            large_envelope.count()
        ));
    }
    connected
        .wait_laptop_empty(&sim, Duration::from_secs(120))
        .await?;
    if connected.main_messages.collected.len() != 1 {
        return Err("a large refused message reached the receiver's caller".to_owned());
    }
    // The attachment exchange gets the same early answer for a document past the stream window.
    let large_file_dir = attachments_dir("large-refusal-files")?;
    let large_file = large_file_dir.path().join("large.bin");
    std::fs::write(&large_file, b"attachment").map_err(io_error)?;
    let large_attachment = messages::send(
        &connected.laptop_messages.messages,
        &connected.main.fingerprint(),
        draft(5, "\u{1}".repeat(2 * 1024 * 1024)).attachment(large_file),
    )
    .str_err()?;
    if large_attachment.count() != 5 {
        return Err(format!(
            "the large refused attachment message is count {}, not five",
            large_attachment.count()
        ));
    }
    connected
        .wait_laptop_empty(&sim, Duration::from_secs(120))
        .await?;
    if connected.main_messages.collected.len() != 1 {
        return Err("a large refused attachment message reached the receiver's caller".to_owned());
    }
    Ok(())
}

async fn attachment_failure_stays_queued_and_emits_once() -> Result<(), String> {
    let (sim2, beacon2) = world()?;
    let main_attachments = attachments_dir("main-delivery-attachments")?;
    let laptop_attachments = attachments_dir("laptop-delivery-attachments")?;
    let sender_files = attachments_dir("sender-delivery-files")?;
    let connected = ready_with_attachments(
        &sim2,
        &beacon2,
        false,
        Arc::new(NoFloor),
        Some(main_attachments.path().to_path_buf()),
        Some(laptop_attachments.path().to_path_buf()),
    )
    .await?;
    let peer = connected.main.fingerprint();
    let sender = format!("peer={peer}");
    let captured = Captured::default();
    let _guard = tracing::subscriber::set_default(captured.clone());
    connected.serve_laptop();
    connected.serve_main();

    let missing_file = sender_files.path().join("missing.bin");
    std::fs::write(&missing_file, b"12345").map_err(io_error)?;
    let missing_text = missing_file
        .to_str()
        .ok_or("the missing attachment path is not UTF-8")?
        .to_owned();
    messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(1, "missing at delivery").attachment(missing_file.clone()),
    )
    .str_err()?;
    std::fs::remove_file(&missing_file).map_err(io_error)?;
    sim2.clock().advance(Duration::from_secs(5)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    let count_named = |file: &str| -> usize {
        let events = captured.events();
        named(&events, "message_refused")
            .into_iter()
            .filter(|fields| {
                fields.contains(&sender)
                    && fields.contains("reason=\"attachment\"")
                    && fields.contains(file)
            })
            .count()
    };
    if count_named(&missing_text) != 1 {
        return Err(format!(
            "a missing attachment emitted {} refusal events naming it, not one",
            count_named(&missing_text)
        ));
    }
    if !connected.main_messages.collected.is_empty()
        || connected
            .laptop_messages
            .messages
            .pending(&peer)
            .str_err()?
            .len()
            != 1
    {
        return Err(
            "a missing attachment was delivered or dropped instead of staying queued".to_owned(),
        );
    }
    sim2.clock().advance(Duration::from_secs(5)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    if count_named(&missing_text) != 1 {
        return Err(
            "a missing attachment emitted its refusal more than once across retries".to_owned(),
        );
    }
    let queued = connected
        .laptop_messages
        .messages
        .pending(&peer)
        .str_err()?;
    let id = queued
        .first()
        .ok_or("the missing-attachment message left the queue")?
        .id();
    connected
        .laptop_messages
        .messages
        .drop_message(&peer, &id)
        .str_err()?;

    // A file whose size changed after queueing is refused the same way.
    let changed_file = sender_files.path().join("changed.bin");
    std::fs::write(&changed_file, b"12345").map_err(io_error)?;
    let changed_text = changed_file
        .to_str()
        .ok_or("the changed attachment path is not UTF-8")?
        .to_owned();
    messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(2, "changed at delivery").attachment(changed_file.clone()),
    )
    .str_err()?;
    std::fs::write(&changed_file, b"123456").map_err(io_error)?;
    sim2.clock().advance(Duration::from_secs(5)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    if count_named(&changed_text) != 1
        || !connected.main_messages.collected.is_empty()
        || connected
            .laptop_messages
            .messages
            .pending(&peer)
            .str_err()?
            .len()
            != 1
    {
        return Err(format!(
            "a changed-size attachment emitted {} refusal events and stayed queued: \
                 expected one refusal and one queued message",
            count_named(&changed_text)
        ));
    }
    let queued = connected
        .laptop_messages
        .messages
        .pending(&peer)
        .str_err()?;
    let id = queued
        .first()
        .ok_or("the changed-attachment message left the queue")?
        .id();
    connected
        .laptop_messages
        .messages
        .drop_message(&peer, &id)
        .str_err()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let unreadable_file = sender_files.path().join("unreadable.bin");
        std::fs::write(&unreadable_file, b"12345").map_err(io_error)?;
        let unreadable_text = unreadable_file
            .to_str()
            .ok_or("the unreadable attachment path is not UTF-8")?
            .to_owned();
        messages::send(
            &connected.laptop_messages.messages,
            &peer,
            draft(3, "unreadable at delivery").attachment(unreadable_file.clone()),
        )
        .str_err()?;
        std::fs::set_permissions(&unreadable_file, std::fs::Permissions::from_mode(0o000))
            .map_err(io_error)?;
        sim2.clock().advance(Duration::from_secs(5)).await;
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        let count = count_named(&unreadable_text);
        std::fs::set_permissions(&unreadable_file, std::fs::Permissions::from_mode(0o600))
            .map_err(io_error)?;
        if count != 1
            || !connected.main_messages.collected.is_empty()
            || connected
                .laptop_messages
                .messages
                .pending(&peer)
                .str_err()?
                .len()
                != 1
        {
            return Err(format!(
                "an unreadable attachment emitted {count} refusal events and stayed queued: \
                     expected one refusal and one queued message"
            ));
        }
        let queued = connected
            .laptop_messages
            .messages
            .pending(&peer)
            .str_err()?;
        let id = queued
            .first()
            .ok_or("the unreadable-attachment message left the queue")?
            .id();
        connected
            .laptop_messages
            .messages
            .drop_message(&peer, &id)
            .str_err()?;
    }
    drop(_guard);
    Ok(())
}

async fn delivery_total_overflow_stays_queued_and_emits_once() -> Result<(), String> {
    // A queued document whose attachment sizes each match their files but total more than
    // one gibibyte is refused at delivery naming the file that crossed the cap.
    let (sim_overflow, beacon_overflow) = world()?;
    let overflow_main = attachments_dir("overflow-main")?;
    let overflow_laptop = attachments_dir("overflow-laptop")?;
    let overflow_sender = attachments_dir("overflow-sender")?;
    let overflow_pair = ready_with_attachments(
        &sim_overflow,
        &beacon_overflow,
        false,
        Arc::new(NoFloor),
        Some(overflow_main.path().to_path_buf()),
        Some(overflow_laptop.path().to_path_buf()),
    )
    .await?;
    let overflow_peer = overflow_pair.main.fingerprint();
    let large = MAX_FILE_BYTES * 3 / 5;
    let overflow_first = overflow_sender.path().join("overflow-first.bin");
    let overflow_second = overflow_sender.path().join("overflow-second.bin");
    for path in [&overflow_first, &overflow_second] {
        let file = std::fs::File::create(path).map_err(io_error)?;
        file.set_len(large).map_err(io_error)?;
    }
    let overflow_first_text = overflow_first
        .to_str()
        .ok_or("the first overflowing attachment path is not UTF-8")?
        .to_owned();
    let overflow_second_text = overflow_second
        .to_str()
        .ok_or("the second overflowing attachment path is not UTF-8")?
        .to_owned();
    let overflow_document = format!(
        "{{\"id\":{},\"content\":{},\"attachments\":[{{\"path\":{},\"name\":\"overflow-first.bin\",\"size\":{large}}},{{\"path\":{},\"name\":\"overflow-second.bin\",\"size\":{large}}}]}}",
        serde_json::to_string(&uuid_text(4)).expect("UUID text is JSON"),
        serde_json::to_string("overflowing total").expect("content is JSON"),
        serde_json::to_string(&overflow_first_text).expect("path is JSON"),
        serde_json::to_string(&overflow_second_text).expect("path is JSON")
    );
    let overflow_id = id_bytes(4);
    let overflow_key = queue_key(&overflow_peer, 1, NOW, &overflow_id);
    overflow_pair
        .laptop
        .storage()
        .write_key(&overflow_key, overflow_document.as_bytes())
        .map_err(io_error)?;
    let overflow_captured = Captured::default();
    let _overflow_guard = tracing::subscriber::set_default(overflow_captured.clone());
    overflow_pair.serve_laptop();
    overflow_pair.serve_main();
    sim_overflow.clock().advance(Duration::from_secs(5)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    let overflow_sender_field = format!("peer={overflow_peer}");
    let overflow_named = |file: &str| -> usize {
        named(&overflow_captured.events(), "message_refused")
            .into_iter()
            .filter(|fields| {
                fields.contains(&overflow_sender_field)
                    && fields.contains("reason=\"attachment\"")
                    && fields.contains(file)
            })
            .count()
    };
    if overflow_named(&overflow_second_text) != 1
        || overflow_named(&overflow_first_text) != 0
        || !overflow_pair.main_messages.collected.is_empty()
        || overflow_pair
            .laptop_messages
            .messages
            .pending(&overflow_peer)
            .str_err()?
            .len()
            != 1
    {
        return Err(format!(
            "a delivery-time total overflow emitted {} refusal events naming the second file \
                 and stayed queued: expected one refusal naming the overflowing file and one \
                 queued message",
            overflow_named(&overflow_second_text)
        ));
    }
    let queued = overflow_pair
        .laptop_messages
        .messages
        .pending(&overflow_peer)
        .str_err()?;
    let id = queued
        .first()
        .ok_or("the overflow message left the queue")?
        .id();
    overflow_pair
        .laptop_messages
        .messages
        .drop_message(&overflow_peer, &id)
        .str_err()?;
    drop(_overflow_guard);
    Ok(())
}

async fn receiver_without_attachments_folder_refuses() -> Result<(), String> {
    // A receiver without an attachments folder has no supply for receiving attachments; the
    // sender drops the message and emits the not-supplied refusal.
    let (sim3, beacon3) = world()?;
    let laptop_only = attachments_dir("laptop-only-attachments")?;
    let sender_only = attachments_dir("sender-only-files")?;
    let no_folder = ready_with_attachments(
        &sim3,
        &beacon3,
        false,
        Arc::new(NoFloor),
        None,
        Some(laptop_only.path().to_path_buf()),
    )
    .await?;
    let no_folder_file = sender_only.path().join("no-folder.bin");
    std::fs::write(&no_folder_file, b"no folder").map_err(io_error)?;
    let captured = Captured::default();
    let _guard = tracing::subscriber::set_default(captured.clone());
    messages::send(
        &no_folder.laptop_messages.messages,
        &no_folder.main.fingerprint(),
        draft(1, "no attachments folder").attachment(no_folder_file),
    )
    .str_err()?;
    no_folder.serve_laptop();
    no_folder.serve_main();
    no_folder
        .wait_laptop_empty(&sim3, Duration::from_secs(60))
        .await?;
    if !no_folder.main_messages.collected.is_empty() {
        return Err(
            "a receiver without an attachments folder delivered an attachment message".to_owned(),
        );
    }
    let events = captured.events();
    let sender = format!("peer={}", no_folder.main.fingerprint());
    if !named(&events, "message_refused")
        .iter()
        .any(|fields| fields.contains(&sender) && fields.contains("reason=\"not-supplied\""))
    {
        return Err(format!(
            "a receiver without an attachments folder emitted no not-supplied refusal: {:?}",
            named(&events, "message_refused")
        ));
    }
    if !named(&events, "refused").iter().any(|fields| {
        fields.contains("operation=receiving a message's attachments")
            && fields.contains(
                "refusal=this machine has no supply for receiving a message's attachments",
            )
    }) {
        return Err(format!(
            "a receiver without an attachments folder emitted no unsupplied attachments refusal: \
             {:?}",
            named(&events, "refused")
        ));
    }
    drop(_guard);
    Ok(())
}

async fn unmapped_or_ungranted_attachments_right_refuses() -> Result<(), String> {
    // A receiver that maps no right to receiving attachments, or maps it to a right the pair
    // does not hold, refuses a message carrying attachments on the attachments operation.
    for (what, config, expected_refusal) in [
        (
            "an unmapped attachments operation",
            crate::rights::without_receive_attachments(),
            "refusal=the product mapped no right to receiving a message's attachments",
        ),
        (
            "an ungranted attachments right",
            crate::rights::standard()
                .operation(Operation::ReceiveAttachments, crate::rights::take_files()),
            "refusal=the pair holds no `take files from me` right",
        ),
    ] {
        let (sim5, beacon5) = world()?;
        let main_attachments = attachments_dir("main-attachments-right")?;
        let laptop_attachments = attachments_dir("laptop-attachments-right")?;
        let sender_files = attachments_dir("sender-attachments-right")?;
        let connected = ready_with_attachments(
            &sim5,
            &beacon5,
            false,
            Arc::new(NoFloor),
            Some(main_attachments.path().to_path_buf()),
            Some(laptop_attachments.path().to_path_buf()),
        )
        .await?;
        connected.main_messages.stop();
        let receiver = Messaging::open_with_config(
            &sim5,
            &connected.main,
            Arc::new(NoFloor),
            Some(main_attachments.path().to_path_buf()),
            config,
        )?;
        receiver.serve(&connected.main_managed.connections, &connected.laptop);
        let file = sender_files.path().join("right.bin");
        std::fs::write(&file, b"right").map_err(io_error)?;
        let captured = Captured::default();
        let _guard = tracing::subscriber::set_default(captured.clone());
        messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            draft(1, what).attachment(file),
        )
        .str_err()?;
        connected.serve_laptop();
        connected
            .wait_laptop_empty(&sim5, Duration::from_secs(60))
            .await?;
        let events = captured.events();
        let sender = format!("peer={}", connected.main.fingerprint());
        if !named(&events, "message_refused")
            .iter()
            .any(|fields| fields.contains(&sender) && fields.contains("reason=\"rights\""))
        {
            return Err(format!(
                "{what} emitted no rights refusal to the sender: {:?}",
                named(&events, "message_refused")
            ));
        }
        if !named(&events, "refused").iter().any(|fields| {
            fields.contains("operation=receiving a message's attachments")
                && fields.contains(expected_refusal)
        }) {
            return Err(format!(
                "{what} emitted no attachments refusal on the receiver: {:?}",
                named(&events, "refused")
            ));
        }
        if !receiver.collected.is_empty() {
            return Err(format!("{what} delivered an attachment message"));
        }
        receiver.stop();
        drop(_guard);
    }
    // An id the receiver already took is answered as taken even when the attachments operation is
    // now unmapped: the id is the message's identity, not a new request to admit.
    let (sim6, beacon6) = world()?;
    let main_taken = attachments_dir("main-taken-attachments")?;
    let laptop_taken = attachments_dir("laptop-taken-attachments")?;
    let sender_taken = attachments_dir("sender-taken-files")?;
    let connected = ready_with_attachments(
        &sim6,
        &beacon6,
        false,
        Arc::new(NoFloor),
        Some(main_taken.path().to_path_buf()),
        Some(laptop_taken.path().to_path_buf()),
    )
    .await?;
    let peer = connected.main.fingerprint();
    let taken_file = sender_taken.path().join("taken.bin");
    std::fs::write(&taken_file, b"taken").map_err(io_error)?;
    connected.serve_laptop();
    connected.serve_main();
    messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(1, "taken").attachment(taken_file.clone()),
    )
    .str_err()?;
    wait_for(
        &sim6,
        &connected.main_messages.collected,
        1,
        Duration::from_secs(60),
    )
    .await?;
    connected
        .wait_laptop_empty(&sim6, Duration::from_secs(60))
        .await?;
    connected.main_messages.stop();
    let receiver = Messaging::open_with_config(
        &sim6,
        &connected.main,
        Arc::new(NoFloor),
        Some(main_taken.path().to_path_buf()),
        crate::rights::without_receive_attachments(),
    )?;
    receiver.serve(&connected.main_managed.connections, &connected.laptop);
    let captured = Captured::default();
    let _guard = tracing::subscriber::set_default(captured.clone());
    messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(1, "taken again").attachment(taken_file),
    )
    .str_err()?;
    connected
        .wait_laptop_empty(&sim6, Duration::from_secs(60))
        .await?;
    let events = captured.events();
    let sender = format!("peer={peer}");
    if named(&events, "message_refused")
        .iter()
        .any(|fields| fields.contains(&sender))
        || !receiver.collected.is_empty()
        || connected.main_messages.collected.len() != 1
    {
        return Err(format!(
            "an already-taken attachment message with an unmapped attachments operation was \
             refused or delivered again: {:?}",
            named(&events, "message_refused")
        ));
    }
    drop(_guard);
    receiver.stop();
    Ok(())
}

async fn granted_attachments_right_delivers() -> Result<(), String> {
    // With the attachments folder configured and the right granted, the same message arrives.
    let (sim4, beacon4) = world()?;
    let main_granted = attachments_dir("main-granted-attachments")?;
    let laptop_granted = attachments_dir("laptop-granted-attachments")?;
    let sender_granted = attachments_dir("sender-granted-files")?;
    let granted = ready_with_attachments(
        &sim4,
        &beacon4,
        false,
        Arc::new(NoFloor),
        Some(main_granted.path().to_path_buf()),
        Some(laptop_granted.path().to_path_buf()),
    )
    .await?;
    let granted_file = sender_granted.path().join("granted.bin");
    std::fs::write(&granted_file, b"granted").map_err(io_error)?;
    granted.serve_laptop();
    granted.serve_main();
    messages::send(
        &granted.laptop_messages.messages,
        &granted.main.fingerprint(),
        draft(1, "granted attachments").attachment(granted_file),
    )
    .str_err()?;
    let delivered = wait_for(
        &sim4,
        &granted.main_messages.collected,
        1,
        Duration::from_secs(60),
    )
    .await?;
    if delivered.len() != 1 || !delivered[0].document.contains("granted.bin") {
        return Err(
            "a granted attachment right did not deliver the attachment document".to_owned(),
        );
    }
    Ok(())
}

async fn attachment_retry_throttle_clears_on_drop_prune_and_withdraw() -> Result<(), String> {
    let admin = label("admin")?;
    // A failed attachment waits out its retry throttle: the queue reports the wait, a file
    // restored during it is delivered only after it, and dropping, pruning or withdrawing
    // trust clears the wait.
    let (sim7, beacon7) = world()?;
    let throttle_main = attachments_dir("throttle-main")?;
    let throttle_laptop = attachments_dir("throttle-laptop")?;
    let throttle_sender = attachments_dir("throttle-sender")?;
    let connected = ready_with_attachments(
        &sim7,
        &beacon7,
        false,
        Arc::new(NoFloor),
        Some(throttle_main.path().to_path_buf()),
        Some(throttle_laptop.path().to_path_buf()),
    )
    .await?;
    let peer = connected.main.fingerprint();
    connected.serve_laptop();
    connected.serve_main();
    let throttle_file = throttle_sender.path().join("throttle.bin");
    std::fs::write(&throttle_file, b"throttle").map_err(io_error)?;
    messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(1, "throttled retry").attachment(throttle_file.clone()),
    )
    .str_err()?;
    std::fs::remove_file(&throttle_file).map_err(io_error)?;
    sim7.clock().advance(Duration::from_secs(2)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    let state = connected.laptop_messages.messages.state(&peer).str_err()?;
    if !matches!(state, QueueState::Throttled { retry_after } if retry_after > Duration::ZERO) {
        return Err(format!(
            "an attachment failure left the queue {state:?}, not throttled"
        ));
    }
    std::fs::write(&throttle_file, b"throttle").map_err(io_error)?;
    sim7.clock().advance(Duration::from_secs(1)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    if !connected.main_messages.collected.is_empty() {
        return Err("an attachment was offered before its retry wait ended".to_owned());
    }
    sim7.clock().advance(Duration::from_secs(4)).await;
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    wait_for(
        &sim7,
        &connected.main_messages.collected,
        1,
        Duration::from_secs(60),
    )
    .await?;
    connected
        .wait_laptop_empty(&sim7, Duration::from_secs(60))
        .await?;

    let drop_missing = throttle_sender.path().join("throttle-drop.bin");
    std::fs::write(&drop_missing, b"drop").map_err(io_error)?;
    let drop_envelope = messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(2, "drop clears retry").attachment(drop_missing.clone()),
    )
    .str_err()?;
    std::fs::remove_file(&drop_missing).map_err(io_error)?;
    sim7.clock().advance(Duration::from_secs(2)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    if !matches!(
        connected.laptop_messages.messages.state(&peer).str_err()?,
        QueueState::Throttled { .. }
    ) {
        return Err("an attachment failure before a drop was not throttled".to_owned());
    }
    connected
        .laptop_messages
        .messages
        .drop_message(&peer, &drop_envelope.id())
        .str_err()?;
    let after_drop = messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(3, "after drop"),
    )
    .str_err()?;
    if !matches!(
        connected.laptop_messages.messages.state(&peer).str_err()?,
        QueueState::Ready
    ) {
        return Err("dropping a failed message left its retry wait behind".to_owned());
    }
    connected
        .laptop_messages
        .messages
        .drop_message(&peer, &after_drop.id())
        .str_err()?;

    let prune_missing = throttle_sender.path().join("throttle-prune.bin");
    std::fs::write(&prune_missing, b"prune").map_err(io_error)?;
    messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(4, "prune clears retry").attachment(prune_missing.clone()),
    )
    .str_err()?;
    std::fs::remove_file(&prune_missing).map_err(io_error)?;
    sim7.clock().advance(Duration::from_secs(2)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    if !matches!(
        connected.laptop_messages.messages.state(&peer).str_err()?,
        QueueState::Throttled { .. }
    ) {
        return Err("an attachment failure before a prune was not throttled".to_owned());
    }
    if connected
        .laptop_messages
        .messages
        .prune(&peer, Duration::ZERO)
        .str_err()?
        != 1
    {
        return Err("pruning the failed message removed something else".to_owned());
    }
    let after_prune = messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(5, "after prune"),
    )
    .str_err()?;
    if !matches!(
        connected.laptop_messages.messages.state(&peer).str_err()?,
        QueueState::Ready
    ) {
        return Err("pruning a failed message left its retry wait behind".to_owned());
    }
    connected
        .laptop_messages
        .messages
        .drop_message(&peer, &after_prune.id())
        .str_err()?;

    let withdraw_missing = throttle_sender.path().join("throttle-withdraw.bin");
    std::fs::write(&withdraw_missing, b"withdraw").map_err(io_error)?;
    messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(6, "withdraw clears retry").attachment(withdraw_missing.clone()),
    )
    .str_err()?;
    std::fs::remove_file(&withdraw_missing).map_err(io_error)?;
    sim7.clock().advance(Duration::from_secs(2)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    if !matches!(
        connected.laptop_messages.messages.state(&peer).str_err()?,
        QueueState::Throttled { .. }
    ) {
        return Err("an attachment failure before a withdrawal was not throttled".to_owned());
    }
    connected
        .laptop
        .rights()?
        .withdraw_trust(&peer, person("owner")?)
        .str_err()?;
    connected.laptop_messages.messages.sweep().str_err()?;
    connected
        .laptop
        .rights()?
        .restore_trust(&pair(&connected.main, &admin), person("owner")?)
        .str_err()?;
    let after_withdraw = messages::send(
        &connected.laptop_messages.messages,
        &peer,
        draft(7, "after withdrawal"),
    )
    .str_err()?;
    if matches!(
        connected.laptop_messages.messages.state(&peer).str_err()?,
        QueueState::Throttled { .. }
    ) {
        return Err("withdrawing trust left the failed message's retry wait behind".to_owned());
    }
    connected
        .laptop_messages
        .messages
        .drop_message(&peer, &after_withdraw.id())
        .str_err()?;
    Ok(())
}

pub(crate) fn a_refusal_is_final_and_the_queue_moves_on() -> Result<(), String> {
    block_on(async {
        rights_refusal_drops_and_queue_moves_on().await?;
        attachment_failure_stays_queued_and_emits_once().await?;
        delivery_total_overflow_stays_queued_and_emits_once().await?;
        receiver_without_attachments_folder_refuses().await?;
        unmapped_or_ungranted_attachments_right_refuses().await?;
        granted_attachments_right_delivers().await?;
        attachment_retry_throttle_clears_on_drop_prune_and_withdraw().await?;
        Ok(())
    })
}

pub(crate) fn a_flood_is_throttled_and_the_sender_is_told() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let connected = ready(&sim, &beacon, true, Arc::new(NoFloor)).await?;
        let admin = label("admin")?;
        let bound = pair(&connected.laptop, &admin);
        let rights = connected.main.rights()?;
        let before = rights.rights(&bound).str_err()?;
        let connection = dial_pair(
            &sim,
            &connected.main,
            &connected.laptop,
            &connected.main_managed,
            &connected.laptop_managed,
        )
        .await?;
        connected.serve_main();
        let envelope = messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            draft(1, "flood"),
        )
        .str_err()?;
        let message = Message::new(envelope, document_text(1, "flood")).str_err()?;
        let answers = within(&sim, LONG, async {
            let mut answers = Vec::with_capacity(MAX_OFFERS_PER_WINDOW as usize + 1);
            for _ in 0..=MAX_OFFERS_PER_WINDOW {
                answers.push(offer_raw(&connection, &message).await?);
            }
            Ok::<Vec<Answer>, String>(answers)
        })
        .await??;
        if answers.first() != Some(&Answer::Taken) {
            return Err(format!(
                "the first offer was answered `{:?}`, not taken",
                answers.first()
            ));
        }
        if answers[1..MAX_OFFERS_PER_WINDOW as usize]
            .iter()
            .any(|answer| *answer != Answer::AlreadyTaken)
        {
            return Err("an offer inside the window was not answered already taken".to_owned());
        }
        match answers.last() {
            Some(Answer::Throttled { retry_after }) => {
                if *retry_after > MESSAGE_WINDOW {
                    return Err(format!(
                        "the sender was told to wait {retry_after:?}, past one {MESSAGE_WINDOW:?} \
                         window"
                    ));
                }
            }
            other => {
                return Err(format!(
                    "offer {} was answered `{other:?}`, not throttled",
                    MAX_OFFERS_PER_WINDOW + 1
                ));
            }
        }
        // The sender's own projection of that throttle: a relative wait within the receiver's
        // window, counted down as time passes rather than an instant.
        connected.serve_laptop();
        let first = wait_throttled(
            &sim,
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            LONG,
        )
        .await?;
        if !(MIN_THROTTLE_WAIT..=MESSAGE_WINDOW).contains(&first) {
            return Err(format!(
                "the sender's queue reported a wait of {first:?}, outside \
                 {MIN_THROTTLE_WAIT:?}..={MESSAGE_WINDOW:?}"
            ));
        }
        sim.clock().advance(Duration::from_secs(2)).await;
        let later = wait_throttled(
            &sim,
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            LONG,
        )
        .await?;
        if later >= first {
            return Err(format!(
                "the sender's queue wait did not count down: {first:?} became {later:?}"
            ));
        }
        let after = rights.rights(&bound).str_err()?;
        if after != before {
            return Err(format!(
                "a throttle changed the pair's rights: {before:?} became {after:?}"
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_taken_message_is_the_pairs_traffic() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        let keeper = &connected.keeper;
        connected.serve_laptop();
        connected.serve_main();
        let mut delivered = 0usize;
        for round in 0..=RECOVERY_DIALS {
            messages::send(
                &connected.laptop_messages.messages,
                &connected.main.fingerprint(),
                draft(u64::from(round) + 1, format!("round {round}")),
            )
            .str_err()?;
            delivered += 1;

            wait_for(
                &sim,
                &connected.main_messages.collected,
                delivered,
                Duration::from_secs(120),
            )
            .await?;
            connected
                .wait_laptop_empty(&sim, Duration::from_secs(120))
                .await?;

            connected
                .main_managed
                .connections
                .disconnect(&connected.laptop.fingerprint());

            wait_live(
                &sim,
                &connected.laptop_managed.connections,
                &connected.main.fingerprint(),
            )
            .await?;
        }
        if keeper.is_finished() {
            return Err(format!(
                "the keeper stopped after {delivered} dials that each carried a taken message"
            ));
        }
        keeper.abort();
        Ok(())
    })
}

#[cfg(unix)]
pub(crate) fn a_message_file_is_private_to_the_account() -> Result<(), String> {
    block_on(async {
        let (sim, main, laptop, opened) = messaging_pair()?;
        let peer = main.fingerprint();
        let mode = laptop.storage().records_dir_mode().map_err(io_error)?;
        if mode != 0o700 {
            return Err(format!(
                "the records directory the store creates is {mode:o}, not 0700"
            ));
        }
        messages::send(&opened.messages, &peer, draft(1, "private")).str_err()?;
        drop(opened);
        laptop
            .storage()
            .set_records_dir_mode(0o777)
            .map_err(io_error)?;
        match FileStorage::open(laptop.root.path()) {
            Err(error) if error.to_string().contains("not private") => {}
            Err(error) => {
                return Err(format!(
                    "a records directory another account can write reads `{error}`"
                ));
            }
            Ok(_) => {
                return Err("a records directory another account can write was accepted".to_owned());
            }
        }
        laptop
            .storage()
            .set_records_dir_mode(0o700)
            .map_err(io_error)?;
        let queue_key = queue_keys_of(&laptop, &peer)?
            .into_iter()
            .next()
            .ok_or("the queued message left no record")?;
        laptop
            .storage()
            .set_key_mode(&queue_key, 0o644)
            .map_err(io_error)?;
        let reopened = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let head_error = match messages::head(&reopened.messages, &peer) {
            Err(error) => error,
            Ok(other) => {
                return Err(format!(
                    "a queue record another account can read was read as {:?}",
                    other.map(|message| message.envelope().id())
                ));
            }
        };
        let (refused_key, detail) = match &head_error {
            MessageError::Store { key, source } => (key.clone(), source.detail().to_owned()),
            other => {
                return Err(format!(
                    "an insecure queue record was refused with `{other}`, not as a store failure"
                ));
            }
        };
        let path_text = laptop
            .root
            .key_path(&queue_key)
            .map_err(io_error)?
            .display()
            .to_string();
        if refused_key != queue_key
            || !detail.contains(&path_text)
            || !detail.contains("permission bits")
        {
            return Err(format!(
                "the insecure queue record's store failure names {refused_key} with `{detail}`, \
                 not {queue_key} at {path_text} and its permission bits"
            ));
        }
        if head_error.retry() != Retry::Never || !head_error.person_can_help() {
            return Err(format!(
                "a store failure on an insecure record reads retry {:?} and person_can_help {}",
                head_error.retry(),
                head_error.person_can_help()
            ));
        }
        laptop
            .storage()
            .set_key_mode(&queue_key, 0o600)
            .map_err(io_error)?;
        let head = messages::head(&reopened.messages, &peer)
            .str_err()?
            .ok_or("the repaired queue record left no head")?;
        if head.document() != document_text(1, "private") {
            return Err(format!(
                "the repaired queue record holds {:?}, not the private document",
                head.document()
            ));
        }
        if reopened.messages.pending(&peer).str_err()?.len() != 1 {
            return Err("the repaired queue does not hold one message".to_owned());
        }
        laptop
            .storage()
            .replace_records_dir_with_a_link()
            .map_err(io_error)?;
        match FileStorage::open(laptop.root.path()) {
            Err(error)
                if error.to_string().contains("not private")
                    && error.to_string().contains("symbolic link") =>
            {
                Ok(())
            }
            Err(error) => Err(format!("a linked records directory reads `{error}`")),
            Ok(_) => Err("a linked records directory was accepted".to_owned()),
        }
    })
}

/// Records carry their own magic and placeholder one, a record this build cannot read is named
/// as malformed and left for a person to delete, a damaged queued document is skipped by head,
/// and deleting a damaged record repairs the peer.
pub(crate) fn a_message_file_writes_version_one_and_damage_is_refused() -> Result<(), String> {
    block_on(async {
        let (_sim, main, laptop, messaging) = messaging_pair()?;
        let peer = main.fingerprint();

        // One queue record per message, holding the exact document bytes, and metadata with magic,
        // placeholder one and the next and last counts big-endian.
        let first = messages::send(&messaging.messages, &peer, draft(1, "the first")).str_err()?;
        let first_key = queue_key(&peer, 1, NOW, first.id().as_bytes());
        let first_document = document_text(1, "the first").into_bytes();
        if laptop.storage().read_key(&first_key).map_err(io_error)? != Some(first_document) {
            return Err(format!(
                "the queue record {first_key} does not hold the first message's exact document"
            ));
        }
        let meta_key = keys::message_meta(&peer);
        let meta = laptop
            .storage()
            .read_key(&meta_key)
            .map_err(io_error)?
            .ok_or("the queued message wrote no metadata record")?;
        let meta_magic = b"mahbot-peer-meta";
        if !meta.starts_with(meta_magic)
            || meta.get(meta_magic.len()) != Some(&1)
            || meta != codec::message_meta(2, 0)
        {
            return Err(format!(
                "the metadata record is not magic, placeholder one and counts 2/0: {meta:?}"
            ));
        }
        // The placeholder byte is written one and never read: another value is read normally and
        // the next enqueue writes one back.
        let mut other = meta.clone();
        other[meta_magic.len()] = 4;
        laptop
            .storage()
            .write_key(&meta_key, &other)
            .map_err(io_error)?;
        if messaging.messages.pending(&peer).str_err()?.len() != 1 {
            return Err("a metadata record with placeholder 4 was not read".to_owned());
        }
        let second =
            messages::send(&messaging.messages, &peer, draft(2, "the second")).str_err()?;
        if second.count() != 2 {
            return Err(format!(
                "a metadata placeholder 4 changed the second count to {}",
                second.count()
            ));
        }
        if laptop.storage().read_key(&meta_key).map_err(io_error)?
            != Some(codec::message_meta(3, 0))
        {
            return Err(
                "the next enqueue did not rewrite the metadata record with placeholder one"
                    .to_owned(),
            );
        }

        // Taken buckets carry their own magic, placeholder one, count and entries; a missing
        // bucket is simply empty.
        if !messages::taken(&messaging.messages, &peer)
            .str_err()?
            .is_empty()
        {
            return Err("a peer with no taken buckets reported taken identifiers".to_owned());
        }
        let taken_id = id_bytes(50);
        let taken_bucket = keys::bucket(&taken_id);
        let taken_key = keys::message_taken(&peer, taken_bucket);
        let taken_value = codec::message_taken(&[(taken_id, NOW.unix_seconds())]);
        let taken_magic = b"mahbot-peer-taken";
        if !taken_value.starts_with(taken_magic) || taken_value.get(taken_magic.len()) != Some(&1) {
            return Err("the taken record codec wrote another magic or placeholder".to_owned());
        }
        laptop
            .storage()
            .write_key(&taken_key, &taken_value)
            .map_err(io_error)?;
        let taken = messages::taken(&messaging.messages, &peer).str_err()?;
        if taken.len() != 1 || taken[0].as_bytes() != &taken_id {
            return Err(format!(
                "a taken bucket holding one identifier read as {taken:?}"
            ));
        }
        laptop.storage().delete_key(&taken_key).map_err(io_error)?;

        // Malformed metadata: wrong magic, a short header and an empty record are each a person's
        // to delete, never rewritten, and deleting the record repairs the peer.
        let mut wrong_magic = meta.clone();
        wrong_magic[0] = b'X';
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &meta_key,
            &wrong_magic,
            "does not begin with the magic",
        )?;
        laptop.storage().delete_key(&meta_key).map_err(io_error)?;
        let third = messages::send(&messaging.messages, &peer, draft(3, "the third")).str_err()?;
        if third.count() != 3 {
            return Err(format!(
                "deleting the malformed metadata record counted the next message {} not 3",
                third.count()
            ));
        }
        let mut short_meta = meta_magic.to_vec();
        short_meta.push(1);
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &meta_key,
            &short_meta,
            "it stops before the byte that follows the magic",
        )?;
        laptop.storage().delete_key(&meta_key).map_err(io_error)?;
        let fourth =
            messages::send(&messaging.messages, &peer, draft(4, "the fourth")).str_err()?;
        if fourth.count() != 4 {
            return Err(format!(
                "deleting a short metadata record counted the next message {} not 4",
                fourth.count()
            ));
        }
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &meta_key,
            b"",
            "the record is empty",
        )?;
        laptop.storage().delete_key(&meta_key).map_err(io_error)?;
        let fifth = messages::send(&messaging.messages, &peer, draft(5, "the fifth")).str_err()?;
        if fifth.count() != 5 {
            return Err(format!(
                "deleting an empty metadata record counted the next message {} not 5",
                fifth.count()
            ));
        }

        // Malformed taken buckets: wrong magic and wrong length each refuse taking for the peer,
        // naming their key and staying untouched; a deleted bucket is empty again.
        let bad_taken = keys::message_taken(&peer, taken_bucket);
        taken_refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &bad_taken,
            b"not a taken bucket",
            "does not begin with the magic",
        )?;
        laptop.storage().delete_key(&bad_taken).map_err(io_error)?;
        if !messages::taken(&messaging.messages, &peer)
            .str_err()?
            .is_empty()
        {
            return Err("deleting a malformed taken bucket did not leave it empty".to_owned());
        }
        let mut short_taken = taken_magic.to_vec();
        short_taken.push(1);
        short_taken.extend_from_slice(&1u32.to_be_bytes());
        short_taken.extend_from_slice(&[0u8; 31]);
        taken_refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &bad_taken,
            &short_taken,
            "its body is 31 bytes where its count names 24",
        )?;
        laptop.storage().delete_key(&bad_taken).map_err(io_error)?;
        if !messages::taken(&messaging.messages, &peer)
            .str_err()?
            .is_empty()
        {
            return Err("deleting a short taken bucket did not leave it empty".to_owned());
        }

        // A valid queue record whose document body is damaged is skipped by head and left
        // untouched; a later valid record is still delivered.
        let (_sim2, beacon2) = world()?;
        let connected = ready(&_sim2, &beacon2, false, Arc::new(NoFloor)).await?;
        let delivery_peer = connected.main.fingerprint();
        let damaged_id = id_bytes(90);
        let damaged_key = queue_key(&delivery_peer, 1, NOW, &damaged_id);
        let damaged_value = b"old-build message bytes".to_vec();
        connected
            .laptop
            .storage()
            .write_key(&damaged_key, &damaged_value)
            .map_err(io_error)?;
        let valid_id = id_bytes(91);
        let valid_key = queue_key(&delivery_peer, 2, NOW, &valid_id);
        let valid_document = document_with_id(&valid_id, "after the damaged record");
        connected
            .laptop
            .storage()
            .write_key(&valid_key, valid_document.as_bytes())
            .map_err(io_error)?;
        let pending = connected
            .laptop_messages
            .messages
            .pending(&delivery_peer)
            .str_err()?;
        if pending.len() != 2 || pending[0].id().as_bytes() != &damaged_id {
            return Err(format!(
                "the queue keys do not name the damaged record first: {pending:?}"
            ));
        }
        let head = messages::head(&connected.laptop_messages.messages, &delivery_peer)
            .str_err()?
            .ok_or("the damaged head record left no valid head")?;
        if head.envelope().id().as_bytes() != &valid_id || head.document() != valid_document {
            return Err(format!(
                "head did not skip the damaged document to the valid record: {head:?}"
            ));
        }
        if connected
            .laptop
            .storage()
            .read_key(&damaged_key)
            .map_err(io_error)?
            != Some(damaged_value.clone())
        {
            return Err("skipping a damaged queued document rewrote its record".to_owned());
        }
        connected.serve_laptop();
        connected.serve_main();
        let delivered = wait_for(
            &_sim2,
            &connected.main_messages.collected,
            1,
            Duration::from_secs(60),
        )
        .await?;
        if delivered[0].envelope.id().as_bytes() != &valid_id
            || document_content(&delivered[0].document)? != "after the damaged record"
        {
            return Err(format!(
                "the valid record after a damaged one delivered {delivered:?}"
            ));
        }
        if connected
            .laptop
            .storage()
            .read_key(&damaged_key)
            .map_err(io_error)?
            != Some(damaged_value.clone())
        {
            return Err("delivery rewrote the damaged queued record".to_owned());
        }
        // The queue is now damaged-only: it still holds its record, so pending and state are
        // non-empty; the product can reclaim the slot by dropping the record's identifier.
        let pending = connected
            .laptop_messages
            .messages
            .pending(&delivery_peer)
            .str_err()?;
        if pending.len() != 1 || pending[0].id().as_bytes() != &damaged_id {
            return Err(format!("a damaged-only queue reported pending {pending:?}"));
        }
        let waiting = connected
            .laptop_messages
            .messages
            .waiting(&delivery_peer)
            .str_err()?;
        if waiting.len() != 1 || waiting[0].envelope.id().as_bytes() != &damaged_id {
            return Err(format!("a damaged-only queue reported waiting {waiting:?}"));
        }
        let state = connected
            .laptop_messages
            .messages
            .state(&delivery_peer)
            .str_err()?;
        if state == QueueState::Empty {
            return Err("a damaged-only queue reported QueueState::Empty".to_owned());
        }
        let damaged_envelope = EnvelopeId::parse_uuid(&uuid_text(90))
            .ok_or("the damaged message identifier is not a UUID")?;
        connected
            .laptop_messages
            .messages
            .drop_message(&delivery_peer, &damaged_envelope)
            .str_err()?;
        if !connected
            .laptop_messages
            .messages
            .pending(&delivery_peer)
            .str_err()?
            .is_empty()
            || connected
                .laptop_messages
                .messages
                .state(&delivery_peer)
                .str_err()?
                != QueueState::Empty
        {
            return Err("dropping a damaged queued record did not empty the queue".to_owned());
        }
        Ok(())
    })
}

/// Deleted queue records are gone rather than compacted tombstones: planting an alternating
/// enqueue/removal history and deleting all but one record leaves only the live messages.
pub(crate) fn deleted_queue_records_leave_only_live_messages() -> Result<(), String> {
    block_on(async {
        let (_sim, main, laptop, messaging) = memory_messaging_pair()?;
        let peer = main.fingerprint();
        let pairs = 2048u64;
        let survivor = pairs / 2;
        let mut surviving_key = String::new();
        let mut surviving_id = [0u8; 16];
        for index in 0..pairs {
            let id = id_bytes(index + 1);
            let count = index + 1;
            plant_queue_document(&laptop, &peer, &id, count, NOW, "x")?;
            if index == survivor {
                surviving_key = queue_key(&peer, count, NOW, &id);
                surviving_id = id;
            }
        }
        for index in 0..pairs {
            if index == survivor {
                continue;
            }
            let key = queue_key(&peer, index + 1, NOW, &id_bytes(index + 1));
            laptop.storage().delete_key(&key).map_err(io_error)?;
        }
        let after = messages::send(&messaging.messages, &peer, draft(9000, "after alternating"))
            .str_err()?;
        if after.count() != survivor + 2 {
            return Err(format!(
                "the message after the alternating history counted {}, not {}",
                after.count(),
                survivor + 2
            ));
        }
        let pending = messaging.messages.pending(&peer).str_err()?;
        if pending.len() != 2
            || pending[0].id().as_bytes() != &surviving_id
            || pending[1].id() != after.id()
        {
            return Err(format!(
                "the alternating enqueue/removals left {pending:?}, not the one surviving record \
                 and the one enqueued after it"
            ));
        }
        let keys = queue_keys_of(&laptop, &peer)?;
        let after_key = queue_key(&peer, after.count(), NOW, after.id().as_bytes());
        if keys != vec![surviving_key, after_key] {
            return Err(format!(
                "the deleted queue records left keys {keys:?}, not only the two live ones"
            ));
        }
        Ok(())
    })
}

fn refused_and_kept(
    machine: &Machine,
    messaging: &Messaging,
    peer: &Fingerprint,
    key: &str,
    planted: &[u8],
    named: &str,
) -> Result<MessageMalformed, String> {
    machine
        .storage()
        .write_key(key, planted)
        .map_err(io_error)?;
    let error = match messages::send(&messaging.messages, peer, draft(77, "one more")) {
        Err(error) => error,
        Ok(envelope) => {
            return Err(format!(
                "a damaged record `{key}` accepted count {} as well",
                envelope.count()
            ));
        }
    };
    let said_error = error.to_string();
    if !said_error.contains(key) || !said_error.contains("delete") {
        return Err(format!(
            "a damaged record's error names neither `{key}` nor its deletion: `{said_error}`"
        ));
    }
    if error.retry() != Retry::Never || !error.person_can_help() {
        return Err(format!(
            "a damaged record reads retry {:?} and person_can_help {}",
            error.retry(),
            error.person_can_help()
        ));
    }
    let (refused_key, reason) = match error {
        MessageError::Malformed { key, reason } => (key, reason),
        other => {
            return Err(format!(
                "a damaged record `{key}` was refused as `{other}`, not as malformed"
            ));
        }
    };
    if refused_key != key {
        return Err(format!(
            "a damaged record was refused naming {refused_key}, not {key}"
        ));
    }
    let said = reason.to_string();
    if !said.contains(named) {
        return Err(format!(
            "a damaged record `{key}` was refused as `{said}`, not `{named}`"
        ));
    }
    if machine.storage().read_key(key).map_err(io_error)? != Some(planted.to_vec()) {
        return Err(format!(
            "the refusal rewrote or deleted the damaged record `{key}`"
        ));
    }
    Ok(reason)
}

fn taken_refused_and_kept(
    machine: &Machine,
    messaging: &Messaging,
    peer: &Fingerprint,
    key: &str,
    planted: &[u8],
    named: &str,
) -> Result<MessageMalformed, String> {
    machine
        .storage()
        .write_key(key, planted)
        .map_err(io_error)?;
    let error = match messages::taken(&messaging.messages, peer) {
        Err(error) => error,
        Ok(ids) => {
            return Err(format!(
                "a damaged taken bucket `{key}` was read as {} identifiers",
                ids.len()
            ));
        }
    };
    let said_error = error.to_string();
    if !said_error.contains(key) || !said_error.contains("delete") {
        return Err(format!(
            "a damaged taken bucket's error names neither `{key}` nor its deletion: `{said_error}`"
        ));
    }
    if error.retry() != Retry::Never || !error.person_can_help() {
        return Err(format!(
            "a damaged taken bucket reads retry {:?} and person_can_help {}",
            error.retry(),
            error.person_can_help()
        ));
    }
    let (refused_key, reason) = match error {
        MessageError::Malformed { key, reason } => (key, reason),
        other => {
            return Err(format!(
                "a damaged taken bucket `{key}` was refused as `{other}`, not as malformed"
            ));
        }
    };
    if refused_key != key {
        return Err(format!(
            "a damaged taken bucket was refused naming {refused_key}, not {key}"
        ));
    }
    let said = reason.to_string();
    if !said.contains(named) {
        return Err(format!(
            "a damaged taken bucket `{key}` was refused as `{said}`, not `{named}`"
        ));
    }
    if machine.storage().read_key(key).map_err(io_error)? != Some(planted.to_vec()) {
        return Err(format!(
            "the refusal rewrote or deleted the damaged taken bucket `{key}`"
        ));
    }
    Ok(reason)
}

async fn serving(sim: &Sim, beacon: &TestBeacon) -> Result<(Ready, Fingerprint), String> {
    let connected = ready(sim, beacon, false, Arc::new(NoFloor)).await?;
    connected.serve_laptop();
    connected.serve_main();
    let peer = connected.main.fingerprint();
    Ok((connected, peer))
}

async fn send_and_settle(
    sim: &Sim,
    connected: &Ready,
    peer: &Fingerprint,
    n: u64,
    content: &str,
    delivered: usize,
) -> Result<Envelope, String> {
    let envelope =
        messages::send(&connected.laptop_messages.messages, peer, draft(n, content)).str_err()?;
    wait_for(
        sim,
        &connected.main_messages.collected,
        delivered,
        Duration::from_secs(60),
    )
    .await?;
    connected
        .wait_laptop_empty(sim, Duration::from_secs(60))
        .await?;
    Ok(envelope)
}

/// A taken identifier is remembered for the taken identifiers' seven days and no longer, even
/// when trust is withdrawn; past it the same message can be delivered again.
pub(crate) fn a_taken_identifier_ages_out_after_the_week_even_when_withdrawn() -> Result<(), String>
{
    block_on(async {
        let (sim, beacon) = world()?;
        let (connected, peer) = serving(&sim, &beacon).await?;
        let envelope = send_and_settle(&sim, &connected, &peer, 1, "taken", 1).await?;
        let sender = connected.laptop.fingerprint();
        connected
            .main
            .rights()?
            .withdraw_trust(&sender, person("owner")?)
            .str_err()?;
        connected.main_messages.moment.shift(
            TAKEN_RETENTION
                .checked_sub(Duration::from_hours(1))
                .ok_or("the taken retention is shorter than an hour")?,
        );
        connected.main_messages.messages.sweep().str_err()?;
        let taken = messages::taken(&connected.main_messages.messages, &sender).str_err()?;
        if taken != [envelope.id()] {
            return Err(format!(
                "a withdrawn peer's taken identifier an hour short of the week was {taken:?}, not the one taken"
            ));
        }
        connected
            .main_messages
            .moment
            .shift(Duration::from_hours(2));
        connected.main_messages.messages.sweep().str_err()?;
        if !messages::taken(&connected.main_messages.messages, &sender)
            .str_err()?
            .is_empty()
        {
            return Err(
                "a withdrawn peer's taken identifier outlived the taken identifiers' week"
                    .to_owned(),
            );
        }
        Ok(())
    })
}

fn snapshot_taken(
    laptop: &Machine,
    peer: &Fingerprint,
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut snapshot = BTreeMap::new();
    for key in laptop
        .storage()
        .list_keys(&keys::message_taken_prefix(peer))
        .map_err(io_error)?
    {
        let value = laptop
            .storage()
            .read_key(&key)
            .map_err(io_error)?
            .ok_or_else(|| format!("the taken record `{key}` disappeared"))?;
        snapshot.insert(key, value);
    }
    Ok(snapshot)
}

fn keeps_newest(max: usize) -> Result<(), String> {
    block_on(async {
        let (_sim, main, laptop, messaging) = memory_messaging_pair()?;
        let peer = main.fingerprint();
        let base = NOW.unix_seconds();
        let cap = u64::try_from(max).expect("the taken cap fits a u64");
        let mut entries = Vec::new();
        for index in 0..cap {
            let bucket = u8::try_from(index % 64).expect("a bucket fits a u8");
            entries.push((id_in_bucket(bucket, index), base + index));
        }
        plant_taken_entries(&laptop, &peer, &entries)?;
        let before = snapshot_taken(&laptop, &peer)?;
        if before.len() != 64 {
            return Err(format!(
                "the planted taken memory holds {} buckets, not 64",
                before.len()
            ));
        }
        // One more take at the cap drops the oldest existing identifier and remembers the new one.
        let new_bucket = u8::try_from(cap % 64).expect("a bucket fits a u8");
        let new_id = id_in_bucket(new_bucket, cap);
        let at = Timestamp::from_unix_seconds(base + cap);
        if messages::record_taken(&messaging.messages, &peer, new_id, 1, at).str_err()? {
            return Err("a fresh identifier at the cap was reported already taken".to_owned());
        }
        let kept = messages::taken(&messaging.messages, &peer).str_err()?;
        if kept.len() != max {
            return Err(format!(
                "a taken memory holding {cap} identifiers kept {} after one more take, not {max}",
                kept.len()
            ));
        }
        for (offset, id) in kept.iter().enumerate() {
            let index = u64::try_from(offset).expect("an offset fits a u64") + 1;
            let bucket = u8::try_from(index % 64).expect("a bucket fits a u8");
            let expected = id_in_bucket(bucket, index);
            if id.as_bytes() != &expected {
                return Err(format!(
                    "the count bound kept {id} at position {offset}, not the {index}-th identifier \
                     in (at, id) order"
                ));
            }
        }
        let after = snapshot_taken(&laptop, &peer)?;
        if after.len() != 64 {
            return Err(format!(
                "the cap take left {} taken buckets, not 64",
                after.len()
            ));
        }
        let changed_buckets: BTreeSet<u8> = [0, new_bucket].into_iter().collect();
        for (key, previous) in &before {
            let (_, bucket) = keys::parse_message_taken(key)
                .ok_or_else(|| format!("the taken key `{key}` does not parse"))?;
            let current = after
                .get(key)
                .ok_or_else(|| format!("the cap take deleted the taken bucket `{key}`"))?;
            if changed_buckets.contains(&bucket) {
                if current == previous {
                    return Err(format!(
                        "the cap take did not rewrite the bucket `{key}` that lost or gained an \
                         identifier"
                    ));
                }
            } else if current != previous {
                return Err(format!(
                    "the cap take rewrote the untouched taken bucket `{key}`"
                ));
            }
        }

        // A take under a backwards-moving clock still remembers its identifier: the inserted
        // oldest is kept and another identifier is evicted instead.
        let backwards_bucket = u8::try_from((cap + 1) % 64).expect("a bucket fits a u8");
        let backwards_id = id_in_bucket(backwards_bucket, cap + 1);
        let backwards_at = Timestamp::from_unix_seconds(1);
        if messages::record_taken(&messaging.messages, &peer, backwards_id, 1, backwards_at)
            .str_err()?
        {
            return Err(
                "a fresh identifier under a backwards clock was reported already taken".to_owned(),
            );
        }
        let kept = messages::taken(&messaging.messages, &peer).str_err()?;
        if kept.len() != max || !kept.iter().any(|id| id.as_bytes() == &backwards_id) {
            return Err(format!(
                "a take under a backwards clock kept {} identifiers and {} its own identifier",
                kept.len(),
                if kept.iter().any(|id| id.as_bytes() == &backwards_id) {
                    "remembered"
                } else {
                    "forgot"
                }
            ));
        }

        // A retry whose earlier attempt wrote the taken set but crashed before raising the
        // high-water mark still records the mark when the identifier answers already taken.
        let meta_key = keys::message_meta(&peer);
        laptop
            .storage()
            .write_key(&meta_key, &codec::message_meta(2, 0))
            .map_err(io_error)?;
        if !messages::record_taken(&messaging.messages, &peer, backwards_id, 5, backwards_at)
            .str_err()?
        {
            return Err(
                "an already-taken identifier was not reported already taken on a retry".to_owned(),
            );
        }
        let meta = laptop.storage().read_key(&meta_key).map_err(io_error)?;
        if meta != Some(codec::message_meta(2, 5)) {
            return Err(format!(
                "an already-taken retry left the queue metadata {meta:?} instead of last count 5"
            ));
        }

        // A family over the cap is damage: it is reported naming its record and never rewritten.
        let mut over = Vec::new();
        for index in 0..=cap {
            let bucket = u8::try_from(index % 64).expect("a bucket fits a u8");
            over.push((id_in_bucket(bucket, index), base + index));
        }
        plant_taken_entries(&laptop, &peer, &over)?;
        let before_over = snapshot_taken(&laptop, &peer)?;
        let error = messaging
            .messages
            .sweep()
            .err()
            .ok_or("a taken family over its cap was swept as if sound")?;
        let detail = error.to_string();
        if !detail.contains(&keys::message_taken_prefix(&peer)) {
            return Err(format!(
                "an over-cap taken family was refused without naming a record: {detail}"
            ));
        }
        if snapshot_taken(&laptop, &peer)? != before_over {
            return Err("an over-cap taken family was rewritten instead of reported".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn a_taken_list_keeps_the_newest_65536() -> Result<(), String> {
    keeps_newest(MAX_TAKEN)
}

/// A receiving product's refusal is its own typed answer; the sender drops the message at once and
/// emits the reason in a `message_refused` event, so its product can learn of it.
pub(crate) fn a_product_refuses_a_message_and_the_sender_drops_it() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        let peer = connected.main.fingerprint();
        let connection = wait_live(&sim, &connected.laptop_managed.connections, &peer).await?;
        connected.serve_main();
        connected.main_messages.collected.refuse();
        let envelope = messages::send(
            &connected.laptop_messages.messages,
            &peer,
            draft(1, "the product will not take this"),
        )
        .str_err()?;
        let message =
            Message::new(envelope, document_text(1, "the product will not take this")).str_err()?;
        let answer = within(
            &sim,
            Duration::from_secs(60),
            offer_raw(&connection, &message),
        )
        .await??;
        if answer != Answer::RefusedByProduct {
            return Err(format!(
                "a refusing product answered `{answer:?}`, not the typed product refusal"
            ));
        }
        if !connected.main_messages.collected.is_empty() {
            return Err("a refusing product still handed the message to its caller".to_owned());
        }
        connected.serve_laptop();
        connected
            .wait_laptop_empty(&sim, Duration::from_secs(60))
            .await?;
        if !connected.main_messages.collected.is_empty() {
            return Err("a refused message reached the receiving product".to_owned());
        }
        connected.main_messages.collected.allow();
        messages::send(
            &connected.laptop_messages.messages,
            &peer,
            draft(2, "the product will take this one"),
        )
        .str_err()?;
        let delivered = wait_for(
            &sim,
            &connected.main_messages.collected,
            1,
            Duration::from_secs(60),
        )
        .await?;
        if delivered[0].gap.is_some() {
            return Err(format!(
                "the message after a refused one reported a gap: {:?}",
                delivered[0].gap
            ));
        }

        // A product that refuses a message with attachments makes the receiver remove the files
        // it wrote; the sender drops the queue entry and emits the product refusal once.
        let (sim2, beacon2) = world()?;
        let main_attachments = attachments_dir("main-product-attachments")?;
        let laptop_attachments = attachments_dir("laptop-product-attachments")?;
        let sender_files = attachments_dir("sender-product-files")?;
        let connected = ready_with_attachments(
            &sim2,
            &beacon2,
            false,
            Arc::new(NoFloor),
            Some(main_attachments.path().to_path_buf()),
            Some(laptop_attachments.path().to_path_buf()),
        )
        .await?;
        let peer = connected.main.fingerprint();
        let sender = format!("peer={peer}");
        let refused_file = sender_files.path().join("refused.bin");
        std::fs::write(&refused_file, b"refused").map_err(io_error)?;
        let product_file = main_attachments.path().join("refused.bin");
        std::fs::write(&product_file, b"refused").map_err(io_error)?;
        connected.serve_main();
        connected.main_messages.collected.refuse();
        let captured = Captured::default();
        let _guard = tracing::subscriber::set_default(captured.clone());
        messages::send(
            &connected.laptop_messages.messages,
            &peer,
            draft(1, "refused attachment").attachment(refused_file),
        )
        .str_err()?;
        connected.serve_laptop();
        connected
            .wait_laptop_empty(&sim2, Duration::from_secs(60))
            .await?;
        let events = captured.events();
        let refusals = named(&events, "message_refused");
        if !refusals
            .iter()
            .any(|fields| fields.contains(&sender) && fields.contains("reason=\"product\""))
        {
            return Err(format!(
                "a product-refused attachment emitted no product refusal: {refusals:?}"
            ));
        }
        if !connected.main_messages.collected.is_empty() {
            return Err("a refused attachment reached the receiving product".to_owned());
        }
        let mut names: Vec<String> = std::fs::read_dir(main_attachments.path())
            .map_err(io_error)?
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        if names != ["refused.bin"] || std::fs::read(&product_file).map_err(io_error)? != b"refused"
        {
            return Err(format!(
                "a product-refused attachment changed the receiver's folder: {names:?}"
            ));
        }
        let refusals_before = refusals.len();
        sim2.clock().advance(Duration::from_secs(5)).await;
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        if named(&captured.events(), "message_refused").len() != refusals_before {
            return Err("a product-refused attachment was offered again".to_owned());
        }
        drop(_guard);

        // A document that grows past the document ceiling once its paths are rewritten is
        // answered unreadable: the receiver removes the files and the sender drops the message.
        let (sim3, beacon3) = world()?;
        let receiver_base = attachments_dir("receiver-ceiling")?;
        let base_len = receiver_base
            .path()
            .to_str()
            .ok_or("the receiver's base path is not UTF-8")?
            .len();
        let component = 900usize.saturating_sub(base_len).saturating_sub(20) / 4;
        let long_dir = receiver_base
            .path()
            .join("a".repeat(component))
            .join("b".repeat(component))
            .join("c".repeat(component))
            .join("d".repeat(component));
        std::fs::create_dir_all(&long_dir).map_err(io_error)?;
        let laptop_ceiling = attachments_dir("laptop-ceiling")?;
        let sender_ceiling = attachments_dir("sender-ceiling")?;
        let ceiling_file = sender_ceiling.path().join("payload.bin");
        std::fs::write(&ceiling_file, b"x").map_err(io_error)?;
        let ceiling_text = ceiling_file
            .to_str()
            .ok_or("the ceiling attachment path is not UTF-8")?
            .to_owned();
        let receiver_text = long_dir.join("payload.bin");
        let receiver_text = receiver_text
            .to_str()
            .ok_or("the receiver's attachment path is not UTF-8")?;
        let repeat = MAX_DOCUMENT_BYTES / receiver_text.len() + 2;
        if repeat.saturating_mul(ceiling_text.len()) > MAX_BODY_BYTES - 1024 {
            return Err(
                "the ceiling case's receiver path is too short to grow the document".to_owned(),
            );
        }
        let content = ceiling_text.repeat(repeat);
        let connected = ready_with_attachments(
            &sim3,
            &beacon3,
            false,
            Arc::new(NoFloor),
            Some(long_dir.clone()),
            Some(laptop_ceiling.path().to_path_buf()),
        )
        .await?;
        let peer = connected.main.fingerprint();
        let sender = format!("peer={peer}");
        let captured = Captured::default();
        let _guard = tracing::subscriber::set_default(captured.clone());
        connected.serve_laptop();
        connected.serve_main();
        messages::send(
            &connected.laptop_messages.messages,
            &peer,
            draft(1, content).attachment(ceiling_file),
        )
        .str_err()?;
        connected
            .wait_laptop_empty(&sim3, Duration::from_secs(120))
            .await?;
        let events = captured.events();
        let refusals = named(&events, "message_refused");
        if !refusals
            .iter()
            .any(|fields| fields.contains(&sender) && fields.contains("reason=\"unreadable\""))
        {
            return Err(format!(
                "an over-ceiling rewritten document emitted no unreadable refusal: {refusals:?}"
            ));
        }
        if !connected.main_messages.collected.is_empty() {
            return Err("an over-ceiling rewritten document was delivered".to_owned());
        }
        if std::fs::read_dir(&long_dir)
            .map_err(io_error)?
            .next()
            .is_some()
        {
            return Err(
                "an over-ceiling rewritten document left files in the receiver's attachments \
                 folder"
                    .to_owned(),
            );
        }

        // Dropping an in-flight message and queueing another with the same product-chosen id
        // keeps the new one when the old offer settles a refusal: removal matches the offered
        // count, not just the id.
        let (sim4, beacon4) = world()?;
        let connected = ready(&sim4, &beacon4, false, Arc::new(NoFloor)).await?;
        let peer = connected.main.fingerprint();
        let sender = connected.laptop_messages.messages.clone();
        let receiver = connected.main_messages.collected.clone();
        connected.serve_laptop();
        connected.serve_main();
        let envelope = messages::send(
            &connected.laptop_messages.messages,
            &peer,
            draft(1, "first in flight"),
        )
        .str_err()?;
        let old_id = envelope.id();
        let old_count = envelope.count();
        let sender_hook = Arc::clone(&sender);
        receiver.during_next_delivery(move || {
            sender_hook
                .drop_message(&peer, &old_id)
                .expect("the in-flight message drops");
            let replacement = messages::send(&sender_hook, &peer, draft(1, "replacement"))
                .expect("the replacement queues");
            assert_eq!(replacement.count(), old_count + 1);
        });
        receiver.refuse();
        let captured = Captured::default();
        let _guard = tracing::subscriber::set_default(captured.clone());
        let mut waited = Duration::ZERO;
        loop {
            let refused = named(&captured.events(), "message_refused")
                .iter()
                .any(|fields| fields.contains(&format!("message_id={old_id}")));
            if refused {
                break;
            }
            if waited >= Duration::from_secs(60) {
                return Err("an in-flight refusal was never settled".to_owned());
            }
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
            sim4.clock().advance(Duration::from_millis(100)).await;
            waited += Duration::from_millis(100);
        }
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        let pending = sender.pending(&peer).str_err()?;
        if pending.len() != 1 || pending[0].id() != old_id || pending[0].count() != old_count + 1 {
            return Err(format!(
                "settling an in-flight refusal removed the replacement queued under the same id: \
                 {pending:?}"
            ));
        }
        drop(_guard);
        receiver.allow();
        let delivered = wait_for(
            &sim4,
            &connected.main_messages.collected,
            1,
            Duration::from_secs(60),
        )
        .await?;
        if delivered[0].envelope.id() != old_id
            || delivered[0].envelope.count() != old_count + 1
            || document_content(&delivered[0].document)? != "replacement"
        {
            return Err(format!(
                "the replacement queued under the refused id was not delivered: {:?}",
                delivered[0]
            ));
        }
        connected
            .wait_laptop_empty(&sim4, Duration::from_secs(60))
            .await?;
        Ok(())
    })
}

/// Queue records survive a restart unchanged; a damaged queued record is skipped by head and
/// left untouched, and a later valid record still delivers.
pub(crate) fn the_queue_keeps_one_record_per_message_and_skips_damage() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, mut laptop) = paired_machines(&sim)?;
        let peer = main.fingerprint();
        let bodies = ["first", "second"];
        let queue_before;
        {
            let before = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
            for (index, body) in bodies.iter().enumerate() {
                messages::send(&before.messages, &peer, draft(index as u64 + 1, *body))
                    .str_err()?;
            }
            queue_before = queue_snapshot(&laptop, &peer)?;
            if queue_before.len() != bodies.len() {
                return Err(format!(
                    "the queue holds {} records for two messages, not one per message",
                    queue_before.len()
                ));
            }
            for (index, body) in bodies.iter().enumerate() {
                let count = index as u64 + 1;
                let expected = (
                    queue_key(&peer, count, NOW, &id_bytes(count)),
                    document_text(count, body).into_bytes(),
                );
                if queue_before[index] != expected {
                    return Err(format!(
                        "the queue record for message {count} is not its exact document"
                    ));
                }
            }
        }
        let _moved = laptop.restart().await?;
        laptop.reopen_records()?;
        let after = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let pending = after.messages.pending(&peer).str_err()?;
        if pending.len() != 2
            || pending[0].count() != 1
            || pending[1].count() != 2
            || pending[0].composed_at() != NOW
            || pending[1].composed_at() != NOW
        {
            return Err(format!(
                "the reopened queue holds {pending:?}, not the two envelopes in order"
            ));
        }
        if queue_snapshot(&laptop, &peer)? != queue_before {
            return Err("the queue records changed across the restart".to_owned());
        }
        let head = messages::head(&after.messages, &peer)
            .str_err()?
            .ok_or("the reopened queue has no head")?;
        if head.document() != document_text(1, "first") {
            return Err(format!(
                "the reopened queue's head is {:?}, not the first document",
                head.document()
            ));
        }
        for envelope in &pending {
            after
                .messages
                .drop_message(&peer, &envelope.id())
                .str_err()?;
        }

        // A damaged queued record is left untouched and skipped by head; the valid record after
        // it still delivers.
        let (sim2, beacon2) = world()?;
        let connected = ready(&sim2, &beacon2, false, Arc::new(NoFloor)).await?;
        let delivery_peer = connected.main.fingerprint();
        let damaged_id = id_bytes(90);
        let damaged_key = queue_key(&delivery_peer, 1, NOW, &damaged_id);
        let damaged_value = b"a torn document that is not a message".to_vec();
        connected
            .laptop
            .storage()
            .write_key(&damaged_key, &damaged_value)
            .map_err(io_error)?;
        let valid_id = id_bytes(91);
        let valid_key = queue_key(&delivery_peer, 2, NOW, &valid_id);
        let valid_document = document_with_id(&valid_id, "after the torn record");
        connected
            .laptop
            .storage()
            .write_key(&valid_key, valid_document.as_bytes())
            .map_err(io_error)?;
        let keys = queue_keys_of(&connected.laptop, &delivery_peer)?;
        if keys != vec![damaged_key.clone(), valid_key] {
            return Err(format!(
                "the queue keys are {keys:?}, not the damaged record and the valid one"
            ));
        }
        let head = messages::head(&connected.laptop_messages.messages, &delivery_peer)
            .str_err()?
            .ok_or("the damaged head record left no valid head")?;
        if head.envelope().id().as_bytes() != &valid_id || head.document() != valid_document {
            return Err("head did not skip the damaged record to the valid one".to_owned());
        }
        if connected
            .laptop
            .storage()
            .read_key(&damaged_key)
            .map_err(io_error)?
            != Some(damaged_value.clone())
        {
            return Err("skipping the damaged record rewrote or deleted it".to_owned());
        }
        connected.serve_laptop();
        connected.serve_main();
        let delivered = wait_for(
            &sim2,
            &connected.main_messages.collected,
            1,
            Duration::from_secs(60),
        )
        .await?;
        if delivered[0].envelope.id().as_bytes() != &valid_id
            || delivered[0].envelope.count() != 2
            || document_content(&delivered[0].document)? != "after the torn record"
        {
            return Err(format!(
                "the valid record after a damaged one delivered {delivered:?}"
            ));
        }
        if connected
            .laptop
            .storage()
            .read_key(&damaged_key)
            .map_err(io_error)?
            != Some(damaged_value)
        {
            return Err("delivery rewrote the damaged queued record".to_owned());
        }
        Ok(())
    })
}

/// Queue records, metadata counts and a deleted record survive a store reopen; later appends
/// continue from the persisted count and leave the surviving records untouched.
pub(crate) fn the_queue_keeps_its_counts_and_survivors_across_a_reopen() -> Result<(), String> {
    block_on(async {
        let (sim, main, mut laptop, messaging) = messaging_pair()?;
        let peer = main.fingerprint();
        let bodies = ["first", "second", "third"];
        let mut envelopes = Vec::new();
        for (index, body) in bodies.iter().enumerate() {
            envelopes.push(
                messages::send(&messaging.messages, &peer, draft(index as u64 + 1, *body))
                    .str_err()?,
            );
        }
        let meta_key = keys::message_meta(&peer);
        let meta_before = laptop
            .storage()
            .read_key(&meta_key)
            .map_err(io_error)?
            .ok_or("the queue wrote no metadata record")?;
        if meta_before != codec::message_meta(4, 0) {
            return Err(format!(
                "the queue metadata holds {meta_before:?}, not next and last counts 4/0"
            ));
        }
        let before = queue_snapshot(&laptop, &peer)?;
        if before.len() != 3 {
            return Err(format!(
                "the queue holds {} records, not three",
                before.len()
            ));
        }
        messaging
            .messages
            .drop_message(&peer, &envelopes[1].id())
            .str_err()?;
        let after_drop = queue_snapshot(&laptop, &peer)?;
        if after_drop != vec![before[0].clone(), before[2].clone()] {
            return Err("dropping the middle record did not delete only its own record".to_owned());
        }
        drop(messaging);
        let _moved = laptop.restart().await?;
        laptop.reopen_records()?;
        let reopened = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let pending = reopened.messages.pending(&peer).str_err()?;
        if pending.len() != 2 || pending[0] != envelopes[0] || pending[1] != envelopes[2] {
            return Err(format!(
                "the reopened queue holds {pending:?}, not the first and third envelopes"
            ));
        }
        if queue_snapshot(&laptop, &peer)? != after_drop {
            return Err("the surviving queue records changed across the reopen".to_owned());
        }
        if laptop.storage().read_key(&meta_key).map_err(io_error)? != Some(meta_before) {
            return Err("the queue metadata record changed across the reopen".to_owned());
        }
        let head = messages::head(&reopened.messages, &peer)
            .str_err()?
            .ok_or("the reopened queue has no head")?;
        if head.document() != document_text(1, "first") {
            return Err(format!(
                "the reopened queue's head is {:?}, not the first document",
                head.document()
            ));
        }
        let fourth = messages::send(&reopened.messages, &peer, draft(4, "fourth")).str_err()?;
        if fourth.count() != 4 {
            return Err(format!(
                "the append after the reopen counted {}, not the persisted next count 4",
                fourth.count()
            ));
        }
        let final_snapshot = queue_snapshot(&laptop, &peer)?;
        if final_snapshot.len() != 3
            || final_snapshot[0] != after_drop[0]
            || final_snapshot[1] != after_drop[1]
        {
            return Err(
                "appending after the reopen rewrote a surviving record or lost one".to_owned(),
            );
        }
        let fourth_key = queue_key(&peer, 4, fourth.composed_at(), fourth.id().as_bytes());
        let fourth_document = document_text(4, "fourth").into_bytes();
        if final_snapshot[2] != (fourth_key.clone(), fourth_document) {
            return Err(
                "the fourth message is not the exact document under its count key".to_owned(),
            );
        }
        let expected_keys = vec![after_drop[0].0.clone(), after_drop[1].0.clone(), fourth_key];
        if queue_keys_of(&laptop, &peer)? != expected_keys {
            return Err(
                "the reopened queue holds a record other than the three live ones".to_owned(),
            );
        }
        if laptop.storage().read_key(&meta_key).map_err(io_error)?
            != Some(codec::message_meta(5, 0))
        {
            return Err("the append after the reopen did not persist the next count 5".to_owned());
        }
        Ok(())
    })
}

/// The queue's cap is one record per message at MAX_QUEUE: a full queue refuses another send
/// with `Full` and leaves every existing record unchanged.
pub(crate) fn the_queue_refuses_at_its_cap_leaving_every_record() -> Result<(), String> {
    block_on(async {
        let (_sim, main, laptop, messaging) = memory_messaging_pair()?;
        let peer = main.fingerprint();
        for index in 0..MAX_QUEUE {
            let id = numbered_id(index as u64);
            plant_queue_document(&laptop, &peer, &id, index as u64 + 1, NOW, "x")?;
        }
        let before = queue_snapshot(&laptop, &peer)?;
        if before.len() != MAX_QUEUE {
            return Err(format!(
                "the planted queue holds {} records, not {MAX_QUEUE}",
                before.len()
            ));
        }
        match messages::send(&messaging.messages, &peer, draft(1, "one too many")) {
            Err(MessageError::Full { limit, .. }) if limit == MAX_QUEUE => {}
            Err(error) => {
                return Err(format!(
                    "a queue at its {MAX_QUEUE}-message cap refused with `{error}`, not `full`"
                ));
            }
            Ok(envelope) => {
                return Err(format!(
                    "a queue at its cap accepted count {} as well",
                    envelope.count()
                ));
            }
        }
        if queue_snapshot(&laptop, &peer)? != before {
            return Err("the refusal at the queue cap rewrote or removed a record".to_owned());
        }
        let pending = messaging.messages.pending(&peer).str_err()?;
        if pending.len() != MAX_QUEUE
            || pending.first().map(Envelope::count) != Some(1)
            || pending.last().map(Envelope::count) != Some(MAX_QUEUE as u64)
        {
            return Err(
                "the refusal at the queue cap changed which messages the queue holds".to_owned(),
            );
        }
        Ok(())
    })
}

/// A full queue refuses another send without rewriting or removing any record; dropping one
/// message deletes only its record and the next send adds only a new one, leaving the rest
/// byte-identical and in place.
pub(crate) fn a_full_queue_churns_without_rewriting_every_message() -> Result<(), String> {
    block_on(async {
        let (_sim, main, laptop, messaging) = messaging_pair()?;
        let peer = main.fingerprint();
        for index in 0..MAX_QUEUE {
            let id = numbered_id(index as u64);
            plant_queue_document(&laptop, &peer, &id, index as u64 + 1, NOW, "x")?;
        }
        let before = queue_snapshot(&laptop, &peer)?;
        if before.len() != MAX_QUEUE {
            return Err(format!(
                "the planted full queue holds {} records, not {MAX_QUEUE}",
                before.len()
            ));
        }
        #[cfg(unix)]
        let before_inodes = queue_inodes(&laptop, &before)?;
        match messages::send(&messaging.messages, &peer, draft(1, "one too many")) {
            Err(MessageError::Full { limit, .. }) if limit == MAX_QUEUE => {}
            Err(error) => {
                return Err(format!(
                    "a full queue refused with `{error}`, not `full` at {MAX_QUEUE}"
                ));
            }
            Ok(envelope) => {
                return Err(format!(
                    "a full queue accepted count {} as well",
                    envelope.count()
                ));
            }
        }
        if queue_snapshot(&laptop, &peer)? != before {
            return Err("the refusal on a full queue rewrote or removed a record".to_owned());
        }
        #[cfg(unix)]
        if queue_inodes(&laptop, &before)? != before_inodes {
            return Err("the refusal on a full queue replaced a record file".to_owned());
        }

        let pending = messaging.messages.pending(&peer).str_err()?;
        let dropped = pending
            .first()
            .ok_or("the full queue holds no message")?
            .id();
        messaging.messages.drop_message(&peer, &dropped).str_err()?;
        let after_drop = queue_snapshot(&laptop, &peer)?;
        if after_drop[..] != before[1..] {
            return Err(
                "dropping one queued message changed a record other than its own".to_owned(),
            );
        }
        #[cfg(unix)]
        if queue_inodes(&laptop, &after_drop)? != before_inodes[1..] {
            return Err("dropping one queued message rewrote a surviving record".to_owned());
        }

        let replacement =
            messages::send(&messaging.messages, &peer, draft(5000, "replacement")).str_err()?;
        if replacement.count() != MAX_QUEUE as u64 + 1 {
            return Err(format!(
                "the enqueue into a churned queue counted {}, not {}",
                replacement.count(),
                MAX_QUEUE as u64 + 1
            ));
        }
        let after_send = queue_snapshot(&laptop, &peer)?;
        if after_send.len() != MAX_QUEUE || after_send[..MAX_QUEUE - 1] != after_drop[..] {
            return Err("the enqueue into a churned queue rewrote a surviving record".to_owned());
        }
        let new_key = queue_key(
            &peer,
            replacement.count(),
            replacement.composed_at(),
            replacement.id().as_bytes(),
        );
        let new_document = document_text(5000, "replacement").into_bytes();
        if after_send[MAX_QUEUE - 1] != (new_key, new_document) {
            return Err("the churned queue's new record is not the exact replacement".to_owned());
        }
        #[cfg(unix)]
        if queue_inodes(&laptop, &after_send[..MAX_QUEUE - 1])?
            != queue_inodes(&laptop, &after_drop)?
        {
            return Err(
                "the enqueue into a churned queue replaced a surviving record file".to_owned(),
            );
        }
        Ok(())
    })
}

/// Taken-bucket expiry deletes an empty bucket record, rewrites only the buckets whose entries
/// changed, and leaves every untouched bucket byte-identical.
pub(crate) fn taken_expiry_rewrites_only_changed_buckets() -> Result<(), String> {
    block_on(async {
        let (_sim, main, laptop, messaging) = memory_messaging_pair()?;
        let peer = main.fingerprint();
        let now = NOW;
        let old = Timestamp::from_unix_seconds(
            now.unix_seconds()
                .checked_sub(8 * 24 * 3600)
                .ok_or("the case's clock is before eight days")?,
        );
        let expired_only_bucket = 1u8;
        let fresh_only_bucket = 7u8;
        let fresh_other_bucket = 19u8;
        let mixed_bucket = 45u8;
        let expired_only = id_in_bucket(expired_only_bucket, 1);
        let fresh_one = id_in_bucket(fresh_only_bucket, 2);
        let fresh_two = id_in_bucket(fresh_other_bucket, 3);
        let mixed_expired = id_in_bucket(mixed_bucket, 4);
        let mixed_fresh = id_in_bucket(mixed_bucket, 5);
        let fresh_second = Timestamp::from_unix_seconds(now.unix_seconds() + 10);
        let fresh_third = Timestamp::from_unix_seconds(now.unix_seconds() + 20);
        plant_taken_entries(
            &laptop,
            &peer,
            &[
                (expired_only, old.unix_seconds()),
                (fresh_one, now.unix_seconds()),
                (fresh_two, fresh_second.unix_seconds()),
                (mixed_expired, old.unix_seconds()),
                (mixed_fresh, fresh_third.unix_seconds()),
            ],
        )?;
        let taken_key = |bucket: u8| keys::message_taken(&peer, bucket);
        let watched = [
            expired_only_bucket,
            fresh_only_bucket,
            fresh_other_bucket,
            mixed_bucket,
        ];
        let mut before = BTreeMap::new();
        for bucket in watched {
            let key = taken_key(bucket);
            let value = laptop
                .storage()
                .read_key(&key)
                .map_err(io_error)?
                .ok_or_else(|| format!("the planted taken bucket `{key}` disappeared"))?;
            before.insert(key, value);
        }
        messaging.messages.sweep().str_err()?;
        let expired_key = taken_key(expired_only_bucket);
        if laptop
            .storage()
            .read_key(&expired_key)
            .map_err(io_error)?
            .is_some()
        {
            return Err("expiry left an empty taken bucket record behind".to_owned());
        }
        for bucket in [fresh_only_bucket, fresh_other_bucket] {
            let key = taken_key(bucket);
            if laptop.storage().read_key(&key).map_err(io_error)? != before.get(&key).cloned() {
                return Err(format!("expiry rewrote the untouched taken bucket `{key}`"));
            }
        }
        let mixed_key = taken_key(mixed_bucket);
        let expected_mixed = codec::message_taken(&[(mixed_fresh, fresh_third.unix_seconds())]);
        if laptop.storage().read_key(&mixed_key).map_err(io_error)? != Some(expected_mixed) {
            return Err(
                "expiry did not rewrite the mixed taken bucket to its fresh entry alone".to_owned(),
            );
        }
        let taken = messages::taken(&messaging.messages, &peer).str_err()?;
        if taken.len() != 3
            || taken[0].as_bytes() != &fresh_one
            || taken[1].as_bytes() != &fresh_two
            || taken[2].as_bytes() != &mixed_fresh
        {
            return Err(format!(
                "expiry left {taken:?}, not the three fresh identifiers in (at, id) order"
            ));
        }
        let mut after_first = BTreeMap::new();
        for bucket in watched
            .iter()
            .copied()
            .filter(|bucket| *bucket != expired_only_bucket)
        {
            let key = taken_key(bucket);
            let value = laptop
                .storage()
                .read_key(&key)
                .map_err(io_error)?
                .ok_or_else(|| format!("the taken bucket `{key}` disappeared"))?;
            after_first.insert(key, value);
        }
        messaging.messages.sweep().str_err()?;
        for (key, value) in &after_first {
            if laptop.storage().read_key(key).map_err(io_error)? != Some(value.clone()) {
                return Err(format!(
                    "a sweep with nothing left to expire rewrote the untouched bucket `{key}`"
                ));
            }
        }
        if laptop
            .storage()
            .read_key(&expired_key)
            .map_err(io_error)?
            .is_some()
        {
            return Err("a second sweep recreated the deleted empty taken bucket".to_owned());
        }
        Ok(())
    })
}
