//! Message-layer cases: the queue, its format, the offer, the receiver's answers and the rights
//! around them.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::internals::peer::MAX_MESSAGES_BYTES;
use mahbot_peers::internals::peer::messages;
use mahbot_peers::internals::peer::refusal_step;
use mahbot_peers::internals::peer::{
    Answer, AttachmentError, Decision, Envelope, EnvelopeId, ExtraFieldsError, Floor, Gap,
    MAX_ATTACHMENT_METADATA_BYTES, MAX_BODY_BYTES, MAX_DOCUMENT_BYTES, MAX_EXCHANGE_BYTES,
    MAX_IN_FLIGHT_BYTES, MAX_OFFERS_PER_WINDOW, MAX_QUEUE, MESSAGE_WINDOW, Message, MessageError,
    MessageIdError, MessageMalformed, NoFloor, Operation, Pair, Question, QueueState,
    RECOVERY_DIALS, Refusal, RightName, Speaker, Timestamp,
};
use mahbot_peers::peer::{
    Folder, FolderName, MAX_FILE_BYTES, MAX_TAKEN, MIN_THROTTLE_WAIT, MessageDraft, TAKEN_RETENTION,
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

const QUEUE_MAGIC: &[u8] = b"mahbot-peer-messages";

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

fn queued_record_valid(id: &[u8; 16], count: u64, at: Timestamp, content: &str) -> Vec<u8> {
    queued_record(id, count, at, &queued_document(id, content))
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

fn queue_head(next: u64, last: u64, records: u64) -> Vec<u8> {
    let mut bytes = QUEUE_MAGIC.to_vec();
    bytes.push(1);
    bytes.extend_from_slice(&1u64.to_be_bytes());
    bytes.extend_from_slice(&next.to_be_bytes());
    bytes.extend_from_slice(&last.to_be_bytes());
    bytes.extend_from_slice(&records.to_be_bytes());
    bytes
}

const QUEUE_RECORDS_AT: usize = QUEUE_MAGIC.len() + 1 + 3 * 8;

fn queue_records(bytes: &[u8]) -> u64 {
    u64::from_be_bytes(
        bytes[QUEUE_RECORDS_AT..QUEUE_RECORDS_AT + 8]
            .try_into()
            .expect("a record count is eight bytes"),
    )
}

fn set_queue_records(bytes: &mut [u8], records: u64) {
    bytes[QUEUE_RECORDS_AT..QUEUE_RECORDS_AT + 8].copy_from_slice(&records.to_be_bytes());
}

fn queue_record(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag];
    bytes.extend_from_slice(
        &u32::try_from(body.len())
            .expect("a record this case writes fits a u32")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(body);
    bytes
}

fn queued_record(id: &[u8; 16], count: u64, at: Timestamp, body: &[u8]) -> Vec<u8> {
    let mut queued = Vec::with_capacity(40 + body.len());
    queued.extend_from_slice(id);
    queued.extend_from_slice(&count.to_be_bytes());
    queued.extend_from_slice(&at.unix_seconds().to_be_bytes());
    queued.extend_from_slice(&at.unix_seconds().to_be_bytes());
    queued.extend_from_slice(body);
    queue_record(0x01, &queued)
}

fn taken_record(id: &[u8; 16], count: u64, at: Timestamp) -> Vec<u8> {
    let mut body = Vec::with_capacity(32);
    body.extend_from_slice(id);
    body.extend_from_slice(&count.to_be_bytes());
    body.extend_from_slice(&at.unix_seconds().to_be_bytes());
    queue_record(0x02, &body)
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
        let stored = laptop.storage().read_message(&peer).map_err(io_error)?;
        for n in [1, 2] {
            let expected = document_text(n, body);
            if !holds_bytes(&stored, expected.as_bytes()) {
                return Err(format!(
                    "the queue file does not hold the exact document {expected}: the JSON shape \
                     changed or was rendered"
                ));
            }
        }
        if !holds_bytes(&stored, "caf\u{e9}".as_bytes()) {
            return Err("the queue file does not hold the content as UTF-8 text".to_owned());
        }
        if holds_bytes(&stored, b"\\u00e9") {
            return Err("the queue file escaped the content's UTF-8 text".to_owned());
        }
        if holds_bytes(&stored, b"\"attachments\"") {
            return Err("a message with no attachments carries an attachments key".to_owned());
        }

        // An empty attachment list is the same as none: no attachments key.
        messages::send(
            &messaging.messages,
            &peer,
            draft(3, "empty list").attachments(Vec::<PathBuf>::new()),
        )
        .str_err()?;
        let stored = laptop.storage().read_message(&peer).map_err(io_error)?;
        if !holds_bytes(&stored, document_text(3, "empty list").as_bytes())
            || holds_bytes(&stored, b"\"attachments\"")
        {
            return Err("an empty attachment list added an attachments key".to_owned());
        }

        // Empty content is a document with an empty string, not an absent field.
        messages::send(&messaging.messages, &peer, draft(8, "")).str_err()?;
        let stored = laptop.storage().read_message(&peer).map_err(io_error)?;
        let empty_document = format!(
            "{{\"id\":{},\"content\":\"\"}}",
            serde_json::to_string(&uuid_text(8)).expect("UUID text is JSON")
        );
        if !holds_bytes(&stored, empty_document.as_bytes()) {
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
        let stored = laptop.storage().read_message(&peer).map_err(io_error)?;
        let attachment_document = format!(
            "{{\"id\":{},\"content\":{},\"attachments\":[{{\"path\":{},\"name\":\"note.txt\",\"size\":5}}]}}",
            serde_json::to_string(&uuid_text(4)).expect("UUID text is JSON"),
            serde_json::to_string("see file").expect("content is JSON"),
            serde_json::to_string(&note_text).expect("path is JSON")
        );
        if !holds_bytes(&stored, attachment_document.as_bytes()) {
            return Err(format!(
                "the queue file does not hold the attachment document {attachment_document}"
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
        let stored = laptop.storage().read_message(&peer).map_err(io_error)?;
        let trimmed = extra.trim();
        let inner = &trimmed[1..trimmed.len() - 1];
        let extra_document = format!(
            "{{\"id\":{},\"content\":{},{inner}}}",
            serde_json::to_string(&uuid_text(5)).expect("UUID text is JSON"),
            serde_json::to_string("with extra").expect("content is JSON")
        );
        if !holds_bytes(&stored, extra_document.as_bytes()) {
            return Err(format!(
                "the queue file reformatted or reordered the extra fields: expected \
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
        let stored = laptop.storage().read_message(&peer).map_err(io_error)?;
        let upper_document = format!("{{\"id\":\"{upper}\",\"content\":\"upper\"}}");
        if !holds_bytes(&stored, upper_document.as_bytes()) {
            return Err(format!(
                "the queue file did not preserve the given UUID text: expected {upper_document}"
            ));
        }

        // A duplicate queued identifier and an invalid one are refused before anything is written.
        let before = laptop.storage().read_message(&peer).map_err(io_error)?;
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
            || laptop.storage().read_message(&peer).map_err(io_error)? != before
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
        let before = laptop.storage().read_message(&peer).map_err(io_error)?;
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
        let after = laptop.storage().read_message(&peer).map_err(io_error)?;
        if after != before {
            return Err("a refused body changed the queue file".to_owned());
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
        let header = queue_head(1, 0, 0).len() as u64;
        let queued =
            queued_record(&[0u8; 16], 1, NOW, b"").len() as u64 + MAX_DOCUMENT_BYTES as u64;
        let taken = queue_record(0x02, &[0u8; 32]).len() as u64;
        let cut = queue_record(0x05, &[0u8; 8]).len() as u64;
        let full_of_largest = header + MAX_QUEUE as u64 * queued + MAX_TAKEN as u64 * taken + cut;
        if full_of_largest != MAX_MESSAGES_BYTES {
            return Err(format!(
                "a full queue of largest bodies needs {full_of_largest} bytes, not the \
                 {MAX_MESSAGES_BYTES} cap"
            ));
        }
        let mut planted = queue_head(MAX_QUEUE as u64 + 1, 0, MAX_QUEUE as u64);
        for index in 0..MAX_QUEUE {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(index as u64).to_be_bytes());
            planted.extend_from_slice(&queued_record_valid(&id, index as u64 + 1, NOW, "x"));
        }
        laptop
            .storage()
            .write_message(&main.fingerprint(), &planted)
            .map_err(io_error)?;
        match messages::send(
            &messaging.messages,
            &main.fingerprint(),
            draft(1, "one too many"),
        ) {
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
        let pending = messaging.messages.pending(&main.fingerprint()).str_err()?;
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
        let stored = laptop
            .storage()
            .read_message(&main.fingerprint())
            .map_err(io_error)?;
        for (index, body) in bodies.iter().enumerate() {
            if !holds_bytes(&stored, document_text(index as u64 + 1, body).as_bytes()) {
                return Err("a reopened queue lost a document".to_owned());
            }
        }
        Ok(())
    })
}

/// The ceiling is derived from the body cap, and a file over it is refused from its length
/// without being read whole or rewritten.
pub(crate) fn a_queue_that_cannot_grow_is_refused() -> Result<(), String> {
    block_on(async {
        let (_sim, main, laptop, messaging) = messaging_pair()?;
        let peer = main.fingerprint();
        let path = mahbot_peers::peer::paths::message_queue(laptop.root.path(), &peer);
        let ceiling = 200u64;
        messages::set_limits(&messaging.messages, ceiling, ceiling, u64::MAX);
        let oversized = ceiling + 1;
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&path)
            .map_err(io_error)?;
        file.set_len(oversized).map_err(io_error)?;
        drop(file);
        laptop
            .storage()
            .set_message_mode(&peer, 0o600)
            .map_err(io_error)?;
        match messaging.messages.pending(&peer) {
            Err(MessageError::Malformed {
                reason: MessageMalformed::TooLarge { bytes },
                ..
            }) if bytes == oversized => {}
            Err(error) => {
                return Err(format!(
                    "a queue past the ceiling refused with `{error}`, not `too large` at \
                     {oversized}"
                ));
            }
            Ok(pending) => {
                return Err(format!(
                    "a queue past the ceiling was read as {} envelopes",
                    pending.len()
                ));
            }
        }
        if std::fs::metadata(&path).map_err(io_error)?.len() != oversized {
            return Err("the refusal rewrote the oversized queue".to_owned());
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
        let pruned = messaging
            .messages
            .prune(&peer, Duration::from_secs(5))
            .str_err()?;
        if pruned != 1 || messaging.messages.pending(&peer).str_err()? != vec![second] {
            return Err(format!(
                "pruning messages older than five seconds dropped {pruned}, not only the ten-second-old first"
            ));
        }
        messaging
            .messages
            .drop_message(&peer, &second.id())
            .str_err()?;
        if !messaging.messages.pending(&peer).str_err()?.is_empty() {
            return Err("dropping one queued message left it queued".to_owned());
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
        let mut planted = queue_head(MAX_QUEUE as u64 + 1, 0, MAX_QUEUE as u64);
        for index in 0..MAX_QUEUE {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(index as u64).to_be_bytes());
            let count = index as u64 + 1;
            planted.extend_from_slice(&queued_record_valid(&id, count, NOW, "x"));
        }
        laptop
            .storage()
            .write_message(&main.fingerprint(), &planted)
            .map_err(io_error)?;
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
        let queue = connected
            .laptop
            .storage()
            .read_message(&connected.main.fingerprint())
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
        connected
            .wait_laptop_empty(&sim, Duration::from_secs(120))
            .await?;
        connected
            .laptop
            .storage()
            .write_message(&connected.main.fingerprint(), &queue)
            .map_err(io_error)?;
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
        let journal = mahbot_peers::peer::paths::message_queue(connected.laptop.root.path(), &peer);
        let lock = mahbot_peers::peer::paths::message_lock(connected.laptop.root.path(), &peer);
        connected
            .laptop
            .storage()
            .remove_message(&peer)
            .map_err(io_error)?;
        let open_refusal = match Messaging::open(&sim, &connected.laptop, Arc::new(NoFloor)) {
            Err(error) => error,
            Ok(_) => {
                return Err(
                    "a missing message journal beside its lock opened as an empty queue".to_owned(),
                );
            }
        };
        let journal_name = journal.display().to_string();
        let lock_name = lock.display().to_string();
        if !open_refusal.contains(&journal_name)
            || !open_refusal.contains(&lock_name)
            || !open_refusal.contains("delete")
        {
            return Err(format!(
                "the open refusal for a missing message journal does not name the store and the \
                 repair: `{open_refusal}`"
            ));
        }
        let send_refusal = match messages::send(
            &connected.laptop_messages.messages,
            &peer,
            draft(2, "the second"),
        ) {
            Err(error) => error.to_string(),
            Ok(_) => {
                return Err(
                    "a missing message journal was read as an empty queue on send".to_owned(),
                );
            }
        };
        if !send_refusal.contains(&journal_name)
            || !send_refusal.contains(&lock_name)
            || !send_refusal.contains("delete")
        {
            return Err(format!(
                "the send refusal for a missing message journal does not name the store and the \
                 repair: `{send_refusal}`"
            ));
        }
        std::fs::remove_file(&lock).map_err(io_error)?;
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
    let laptop_peer = connected.laptop.fingerprint();
    let busy_file = sender_files.path().join("busy.bin");
    let busy_bytes = b"busy accept bytes";
    std::fs::write(&busy_file, busy_bytes).map_err(io_error)?;
    // Create the receiver's queue lock file before the delivery hook holds it.
    let lock_path =
        mahbot_peers::peer::paths::message_lock(connected.main.root.path(), &laptop_peer);
    connected
        .main
        .storage()
        .lock_message(&laptop_peer)
        .map_err(io_error)?
        .unlock()
        .map_err(io_error)?;
    let held: Arc<Mutex<Option<std::fs::File>>> = Arc::new(Mutex::new(None));
    let held_hook = Arc::clone(&held);
    let lock_hook = lock_path.clone();
    connected
        .main_messages
        .collected
        .during_next_delivery(move || {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&lock_hook)
                .expect("the receiver's queue lock opens");
            file.lock().expect("the receiver's queue lock locks");
            *held_hook.lock().expect("the held lock is not poisoned") = Some(file);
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
        if held
            .lock()
            .expect("the held lock is not poisoned")
            .is_some()
            && connected.main_messages.collected.len() > baseline
        {
            break;
        }
        if waited >= Duration::from_secs(60) {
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
    let lock = held
        .lock()
        .expect("the held lock is not poisoned")
        .take()
        .ok_or("the hook held no queue lock")?;
    lock.unlock().map_err(io_error)?;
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

/// Another writer holds the queue before the offer claims the message: the offer is left
/// unanswered and nothing is published or delivered.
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
    let begin_lock = connected
        .main
        .storage()
        .lock_message(&laptop_peer)
        .map_err(io_error)?;
    let (mut send, mut recv) = connection.open_bi().await.str_err()?;
    send.write_all(&begin_message.encode().str_err()?)
        .await
        .str_err()?;
    send.finish().str_err()?;
    let begin_answer = read_wire_frame(&mut recv, ANSWER_MAGIC, ANSWER_BYTES).await;
    begin_lock.unlock().map_err(io_error)?;
    if begin_answer.is_ok()
        || connected.main_messages.collected.len() != begin_baseline
        || main_attachments.path().join("begin.bin").exists()
    {
        return Err(
            "a begin-busy attachment offer was answered, delivered or published".to_owned(),
        );
    }
    Ok(connection)
}

/// Another writer holds the queue while the files are published: the product is not called,
/// the file this attempt published is removed and the verified partial stays for the next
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
    let partial_lock = connected
        .main
        .storage()
        .lock_message(&laptop_peer)
        .map_err(io_error)?;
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
            partial_lock.unlock().map_err(io_error)?;
            return Err("a pre-delivery busy attempt did not keep its partial".to_owned());
        }
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        sim.clock().advance(Duration::from_millis(100)).await;
        waited += Duration::from_millis(100);
    }
    partial_lock.unlock().map_err(io_error)?;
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

/// The product refuses a message while another writer holds the receiver's queue: no answer is
/// sent, the file this attempt published is removed, and the verified partial stays so the next
/// offer resumes from its end; once the lock is gone the refusal is answered and the hidden files
/// are removed.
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
    let lock_path =
        mahbot_peers::peer::paths::message_lock(connected.main.root.path(), &laptop_peer);
    connected
        .main
        .storage()
        .lock_message(&laptop_peer)
        .map_err(io_error)?
        .unlock()
        .map_err(io_error)?;
    let held: Arc<Mutex<Option<std::fs::File>>> = Arc::new(Mutex::new(None));
    let held_hook = Arc::clone(&held);
    let lock_hook = lock_path.clone();
    connected
        .main_messages
        .collected
        .during_next_delivery(move || {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&lock_hook)
                .expect("the receiver's queue lock opens");
            file.lock().expect("the receiver's queue lock locks");
            *held_hook.lock().expect("the held lock is not poisoned") = Some(file);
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
        if written == bytes.len() as u64
            && !published.exists()
            && held
                .lock()
                .expect("the held lock is not poisoned")
                .is_some()
        {
            break;
        }
        if waited >= Duration::from_secs(60) {
            if let Some(lock) = held.lock().expect("the held lock is not poisoned").take() {
                lock.unlock().map_err(io_error)?;
            }
            return Err("a refused-busy attempt did not keep its partial".to_owned());
        }
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        sim.clock().advance(Duration::from_millis(100)).await;
        waited += Duration::from_millis(100);
    }
    let lock = held
        .lock()
        .expect("the held lock is not poisoned")
        .take()
        .ok_or("the refused-busy hook held no queue lock")?;
    lock.unlock().map_err(io_error)?;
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

pub(crate) fn a_queue_that_cannot_be_read_ends_the_service() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            draft(1, "a message the queue can no longer hold"),
        )
        .str_err()?;
        let connection = wait_live(
            &sim,
            &connected.laptop_managed.connections,
            &connected.main.fingerprint(),
        )
        .await?;

        let receiver_name = connected
            .main
            .storage()
            .message_name(&connected.laptop.fingerprint())
            .map_err(io_error)?;
        connected
            .main
            .storage()
            .write_message(&connected.laptop.fingerprint(), b"not a queue")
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
            document_text(1, "a message the queue can no longer hold"),
        )
        .str_err()?;
        let offered = within(
            &sim,
            Duration::from_secs(30),
            offer_raw(&connection, &message),
        )
        .await;
        let ending = single_ending(&sim, &connected.main_messages, LONG).await?;
        let Err(text) = ending else {
            return Err(format!(
                "an offer the receiver could not record ended its service cleanly \
                 (the offer answered `{offered:?}`)"
            ));
        };
        if !text.contains("is not a message queue") || !text.contains(&receiver_name) {
            return Err(format!(
                "the receiver's ending does not name {receiver_name}: `{text}`"
            ));
        }
        if !connected.main_messages.collected.is_empty() {
            return Err(format!(
                "a queue that cannot be read still delivered {} messages",
                connected.main_messages.collected.len()
            ));
        }

        let sender_name = connected
            .laptop
            .storage()
            .message_name(&connected.main.fingerprint())
            .map_err(io_error)?;
        connected
            .laptop
            .storage()
            .write_message(&connected.main.fingerprint(), b"not a queue")
            .map_err(io_error)?;
        connected.serve_laptop();
        let ending = single_ending(&sim, &connected.laptop_messages, LONG).await?;
        let Err(text) = ending else {
            return Err(
                "a queue that cannot be read ended the sender's service cleanly".to_owned(),
            );
        };
        if !text.contains("is not a message queue") || !text.contains(&sender_name) {
            return Err(format!(
                "the sender's ending does not name {sender_name}: `{text}`"
            ));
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

pub(crate) fn a_held_queue_does_not_stop_the_service() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        connected.serve_laptop();
        connected.serve_main();
        messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            draft(1, "held by another writer"),
        )
        .str_err()?;
        let held = connected
            .laptop
            .storage()
            .lock_message(&connected.main.fingerprint())
            .map_err(io_error)?;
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
                "a queue another writer held kept {} messages, not the one it could not remove",
                pending.len()
            ));
        }
        sim.clock().advance(Duration::from_secs(3)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        held.unlock().map_err(io_error)?;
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
        let held = connected
            .laptop
            .storage()
            .lock_message(&connected.main.fingerprint())
            .map_err(io_error)?;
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
                "a queue another writer held was refused {refusals} times in ten seconds: the \
                 service is spinning through its queue files"
            ));
        }
        held.unlock().map_err(io_error)?;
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
        // An append needs a writable queue file, so a read-only queue cannot lose a message it
        // has taken.
        connected
            .laptop
            .storage()
            .set_message_mode(&connected.main.fingerprint(), 0o400)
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
            .set_message_mode(&connected.main.fingerprint(), 0o600)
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
    let mut overflow_queue = queue_head(2, 0, 1);
    overflow_queue.extend_from_slice(&queued_record(
        &id_bytes(4),
        1,
        NOW,
        overflow_document.as_bytes(),
    ));
    overflow_pair
        .laptop
        .storage()
        .write_message(&overflow_peer, &overflow_queue)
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
        let mode = laptop.storage().message_dir_mode().map_err(io_error)?;
        if mode != 0o700 {
            return Err(format!(
                "the messages directory the layer creates is {mode:o}, not 0700"
            ));
        }
        messages::send(&opened.messages, &main.fingerprint(), draft(1, "private")).str_err()?;
        drop(opened);
        laptop
            .storage()
            .set_message_dir_mode(0o777)
            .map_err(io_error)?;
        match Messaging::open(&sim, &laptop, Arc::new(NoFloor)) {
            Err(error) if error.contains("not private") => {}
            Err(error) => {
                return Err(format!(
                    "a messages directory another account can write reads `{error}`"
                ));
            }
            Ok(_) => {
                return Err(
                    "a messages directory another account can write was accepted".to_owned(),
                );
            }
        }
        laptop
            .storage()
            .set_message_dir_mode(0o700)
            .map_err(io_error)?;
        let reopened = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        laptop
            .storage()
            .set_message_mode(&main.fingerprint(), 0o644)
            .map_err(io_error)?;
        match reopened.messages.pending(&main.fingerprint()) {
            Err(MessageError::Insecure { .. }) => {}
            Err(error) => {
                return Err(format!("an insecure queue reads `{error}`"));
            }
            Ok(pending) => {
                return Err(format!(
                    "a queue another account can read was read as {} envelopes",
                    pending.len()
                ));
            }
        }
        match reopened.messages.state(&main.fingerprint()) {
            Err(MessageError::Insecure { .. }) => {}
            Err(error) => return Err(format!("the insecure queue's state reads `{error}`")),
            Ok(state) => {
                return Err(format!(
                    "a queue another account can read reported `{state:?}`"
                ));
            }
        }
        laptop
            .storage()
            .set_message_mode(&main.fingerprint(), 0o600)
            .map_err(io_error)?;
        let pending = reopened.messages.pending(&main.fingerprint()).str_err()?;
        if pending.len() != 1 {
            return Err(format!(
                "the repaired queue holds {} messages, not one",
                pending.len()
            ));
        }
        laptop
            .storage()
            .replace_message_dir_with_a_link()
            .map_err(io_error)?;
        match Messaging::open(&sim, &laptop, Arc::new(NoFloor)) {
            Err(error) if error.contains("not private") => Ok(()),
            Err(error) => Err(format!("a linked messages directory reads `{error}`")),
            Ok(_) => Err("a linked messages directory was accepted".to_owned()),
        }
    })
}

/// A queue writes placeholder one, another placeholder byte is read and delivered normally, and
/// a queue this build cannot read is a person's to clear or repair, never rewritten.
pub(crate) fn a_message_file_writes_version_one_and_damage_is_refused() -> Result<(), String> {
    block_on(async {
        let (_sim, main, laptop, messaging) = messaging_pair()?;
        let peer = main.fingerprint();
        messages::send(&messaging.messages, &peer, draft(1, "the first")).str_err()?;
        let bytes = laptop.storage().read_message(&peer).map_err(io_error)?;
        if bytes.get(QUEUE_MAGIC.len()) != Some(&1) {
            return Err(format!(
                "the queue wrote placeholder {:?}, not 1",
                bytes.get(QUEUE_MAGIC.len())
            ));
        }
        let path = mahbot_peers::peer::paths::message_queue(laptop.root.path(), &peer);
        let mut other = bytes.clone();
        other[QUEUE_MAGIC.len()] = 4;
        laptop
            .storage()
            .write_message(&peer, &other)
            .map_err(io_error)?;
        let pending = messaging.messages.pending(&peer).str_err()?;
        if pending.len() != 1 {
            return Err(format!(
                "a queue with placeholder 4 was read as {} envelopes, not one",
                pending.len()
            ));
        }
        messages::send(&messaging.messages, &peer, draft(2, "the second")).str_err()?;
        let pending = messaging.messages.pending(&peer).str_err()?;
        if pending.len() != 2 {
            return Err(format!(
                "a queue with placeholder 4 delivered {} envelopes, not two",
                pending.len()
            ));
        }
        let bytes = laptop.storage().read_message(&peer).map_err(io_error)?;
        let top = queue_record(0x7f, b"unknown-record");
        let mut with_top = bytes.clone();
        with_top.extend_from_slice(&top);
        set_queue_records(&mut with_top, queue_records(&bytes) + 1);
        let refused = refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &with_top,
            "its field 0x7f is not a record this build reads",
            &path,
        )?;
        if !refused.person_can_help() {
            return Err("a damaged queue is not a person's to mend".to_owned());
        }
        let mut wrong_length = bytes.clone();
        wrong_length.extend_from_slice(&queue_record(0x02, &[0u8; 31]));
        set_queue_records(&mut wrong_length, queue_records(&bytes) + 1);
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &wrong_length,
            "its field 0x02 is not 32 bytes",
            &path,
        )?;
        let mut too_many = queue_head(MAX_QUEUE as u64 + 2, 0, MAX_QUEUE as u64 + 1);
        for index in 0..=MAX_QUEUE {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(index as u64).to_be_bytes());
            too_many.extend_from_slice(&queued_record_valid(&id, index as u64 + 1, NOW, "x"));
        }
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &too_many,
            "its field 0x01 the queue is longer than its cap",
            &path,
        )?;
        // A queue missing the header's next count.
        let mut short_header = QUEUE_MAGIC.to_vec();
        short_header.push(1);
        short_header.extend_from_slice(&1u64.to_be_bytes());
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &short_header,
            "it stops before the byte that follows the magic",
            &path,
        )?;
        let zero_next = queue_head(0, 0, 0);
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &zero_next,
            "its field 0x00 the next count is zero",
            &path,
        )?;
        let huge_records = queue_head(1, 0, u64::MAX);
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &huge_records,
            "its field 0x00 the record count is larger than the queue allows",
            &path,
        )?;
        let empty = queued_record(&[0u8; 16], 1, NOW, b"").len();
        let mut too_long = queue_head(1, 0, 0);
        too_long.resize(too_long.len() + empty + MAX_DOCUMENT_BYTES + 1, 0);
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &too_long,
            "the file is longer than its record count allows",
            &path,
        )?;
        // A queued record whose body is not a message document is damaged, not offered, and left
        // for a person to delete.
        let damaged_id = id_bytes(9);
        let mut damaged = queue_head(2, 0, 1);
        damaged.extend_from_slice(&queued_record(
            &damaged_id,
            1,
            NOW,
            b"old-build message bytes",
        ));
        laptop
            .storage()
            .write_message(&peer, &damaged)
            .map_err(io_error)?;
        match messages::head(&messaging.messages, &peer) {
            Err(MessageError::Malformed {
                path: refused,
                reason: MessageMalformed::Document { detail },
            }) if refused == path && !detail.is_empty() => {}
            Err(error) => {
                return Err(format!(
                    "a damaged document body was refused as `{error}`, not as a damaged document"
                ));
            }
            Ok(Some(message)) => {
                return Err(format!(
                    "a damaged document body was offered as message {}",
                    message.envelope().id()
                ));
            }
            Ok(None) => return Err("a damaged document body left no message to repair".to_owned()),
        }
        if laptop.storage().read_message(&peer).map_err(io_error)? != damaged {
            return Err("a damaged document body rewrote the queue".to_owned());
        }
        // A body changed in place after the queue was scanned is damage when the head is read
        // again, never offered.
        let scan_id = id_bytes(31);
        let mut scanned = queue_head(2, 0, 1);
        scanned.extend_from_slice(&queued_record_valid(&scan_id, 1, NOW, "post scan"));
        laptop
            .storage()
            .write_message(&peer, &scanned)
            .map_err(io_error)?;
        if messages::head(&messaging.messages, &peer)
            .str_err()?
            .is_none()
        {
            return Err("a valid scanned queue offered no head".to_owned());
        }
        let mut changed_body = laptop.storage().read_message(&peer).map_err(io_error)?;
        let body = queued_document(&scan_id, "post scan");
        let at = changed_body
            .windows(body.len())
            .position(|window| window == body.as_slice())
            .ok_or("the scanned queue holds no document body to damage")?;
        changed_body[at] = b'X';
        laptop
            .storage()
            .write_message(&peer, &changed_body)
            .map_err(io_error)?;
        match messages::head(&messaging.messages, &peer) {
            Err(MessageError::Malformed {
                reason: MessageMalformed::Document { .. },
                ..
            }) => {}
            Err(error) => {
                return Err(format!(
                    "a body changed after the scan was refused as `{error}`, not as a damaged \
                     document"
                ));
            }
            Ok(other) => {
                return Err(format!(
                    "a body changed after the scan was offered as {:?}",
                    other.map(|message| message.envelope().id())
                ));
            }
        }
        // A record whose identifier changed in place after the scan is damage too, not a busy
        // queue.
        let scan_id = id_bytes(32);
        let mut scanned = queue_head(2, 0, 1);
        scanned.extend_from_slice(&queued_record_valid(&scan_id, 1, NOW, "post scan again"));
        laptop
            .storage()
            .write_message(&peer, &scanned)
            .map_err(io_error)?;
        if messages::head(&messaging.messages, &peer)
            .str_err()?
            .is_none()
        {
            return Err("a valid scanned queue offered no second head".to_owned());
        }
        let mut changed_id = laptop.storage().read_message(&peer).map_err(io_error)?;
        let id_at = changed_id
            .windows(scan_id.len())
            .position(|window| window == scan_id)
            .ok_or("the scanned queue holds no identifier to damage")?;
        changed_id[id_at] ^= 0xff;
        laptop
            .storage()
            .write_message(&peer, &changed_id)
            .map_err(io_error)?;
        match messages::head(&messaging.messages, &peer) {
            Err(MessageError::Malformed { .. }) => {}
            Err(error) => {
                return Err(format!(
                    "an identifier changed after the scan was refused as `{error}`, not as damage"
                ));
            }
            Ok(other) => {
                return Err(format!(
                    "an identifier changed after the scan was offered as {:?}",
                    other.map(|message| message.envelope().id())
                ));
            }
        }
        laptop
            .storage()
            .write_message(&peer, b"not a queue")
            .map_err(io_error)?;
        match messaging.messages.pending(&peer) {
            Err(MessageError::Malformed { .. }) => Ok(()),
            Err(error) => Err(format!(
                "bytes that are not a queue were refused as `{error}`"
            )),
            Ok(pending) => Err(format!(
                "bytes that are not a queue were read as {} envelopes",
                pending.len()
            )),
        }
    })
}

/// A crafted journal within the record bound alternating enqueued and removed records keeps only
/// the messages still live after its removals.
pub(crate) fn an_alternating_journal_keeps_only_live_messages() -> Result<(), String> {
    block_on(async {
        let (_sim, main, laptop, messaging) = messaging_pair()?;
        let peer = main.fingerprint();
        let pairs = 2048u64;
        let mut alternating = queue_head(pairs + 2, 0, pairs * 2);
        for index in 0..pairs {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(index + 1).to_be_bytes());
            alternating.extend_from_slice(&queued_record_valid(&id, index + 1, NOW, "x"));
            alternating.extend_from_slice(&queue_record(0x04, &id));
        }
        laptop
            .storage()
            .write_message(&peer, &alternating)
            .map_err(io_error)?;
        let after =
            messages::send(&messaging.messages, &peer, draft(1, "after alternating")).str_err()?;
        let pending = messaging.messages.pending(&peer).str_err()?;
        if pending.len() != 1 || pending[0].id() != after.id() {
            return Err(format!(
                "an alternating enqueued/removed journal left {} live messages, not the one enqueued after it",
                pending.len()
            ));
        }
        Ok(())
    })
}

fn refused_and_kept(
    laptop: &Machine,
    messaging: &Messaging,
    peer: &Fingerprint,
    planted: &[u8],
    named: &str,
    path: &std::path::Path,
) -> Result<MessageMalformed, String> {
    laptop
        .storage()
        .write_message(peer, planted)
        .map_err(io_error)?;
    match messages::send(&messaging.messages, peer, draft(1, "one more")) {
        Err(MessageError::Malformed {
            path: refused,
            reason,
        }) => {
            if refused != path {
                return Err(format!(
                    "a damaged queue was refused naming {}, not {}",
                    refused.display(),
                    path.display()
                ));
            }
            let said = reason.to_string();
            if !said.contains(named) {
                return Err(format!(
                    "a damaged queue was refused as `{said}`, not `{named}`"
                ));
            }
            if laptop.storage().read_message(peer).map_err(io_error)? != planted {
                return Err("the refusal rewrote the queue".to_owned());
            }
            Ok(reason)
        }
        Err(error) => Err(format!(
            "a damaged queue was refused as `{error}`, not as its fields"
        )),
        Ok(envelope) => Err(format!(
            "a damaged queue accepted count {} as well",
            envelope.count()
        )),
    }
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

fn keeps_newest(
    max: usize,
    noun: &str,
    record: impl Fn(&[u8; 16], u64) -> Vec<u8>,
    read: impl Fn(&Messaging, &Fingerprint) -> Result<Vec<[u8; 16]>, String>,
) -> Result<(), String> {
    block_on(async {
        let (_sim, main, laptop, messaging) = messaging_pair()?;
        let peer = main.fingerprint();
        let mut bytes = queue_head(1, 0, max as u64 + 1);
        for index in 0..max as u64 + 1 {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&index.to_be_bytes());
            bytes.extend_from_slice(&record(&id, index));
        }
        laptop
            .storage()
            .write_message(&peer, &bytes)
            .map_err(io_error)?;
        messaging.messages.sweep().str_err()?;
        let kept = read(&messaging, &peer)?;
        if kept.len() != max {
            return Err(format!(
                "a queue holding {} {noun}s kept {} of them, not the newest {max}",
                max + 1,
                kept.len()
            ));
        }
        let mut oldest = [0u8; 16];
        oldest[..8].copy_from_slice(&1u64.to_be_bytes());
        if kept.first() != Some(&oldest) {
            return Err(format!(
                "the count bound did not forget the oldest {noun} first"
            ));
        }
        let mut newest = [0u8; 16];
        newest[..8].copy_from_slice(&(max as u64).to_be_bytes());
        if kept.last() != Some(&newest) {
            return Err(format!("the count bound did not keep the newest {noun}"));
        }
        Ok(())
    })
}

pub(crate) fn a_taken_list_keeps_the_newest_65536() -> Result<(), String> {
    keeps_newest(
        MAX_TAKEN,
        "taken identifier",
        |id, index| taken_record(id, index + 1, NOW),
        |messaging, peer| {
            messages::taken(&messaging.messages, peer)
                .map(|ids| ids.into_iter().map(|id| *id.as_bytes()).collect())
                .str_err()
        },
    )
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

/// One enqueue or take appends one record; it does not rewrite the file, and a torn tail is cut by
/// the next write.
pub(crate) fn the_queue_appends_and_cuts_a_torn_tail() -> Result<(), String> {
    block_on(async {
        let (_sim, main, laptop, messaging) = messaging_pair()?;
        let peer = main.fingerprint();
        let path = mahbot_peers::peer::paths::message_queue(laptop.root.path(), &peer);
        messages::send(&messaging.messages, &peer, draft(1, "first")).str_err()?;
        let before = std::fs::read(&path).map_err(io_error)?;
        #[cfg(unix)]
        let before_ino = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&path).map_err(io_error)?.ino()
        };
        messages::send(&messaging.messages, &peer, draft(2, "second")).str_err()?;
        let after = std::fs::read(&path).map_err(io_error)?;
        let header = queue_head(1, 0, 0).len();
        if !after[header..].starts_with(&before[header..]) || after.len() <= before.len() {
            return Err("a second enqueue rewrote the queue instead of appending to it".to_owned());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if std::fs::metadata(&path).map_err(io_error)?.ino() != before_ino {
                return Err("a second enqueue replaced the queue file".to_owned());
            }
        }
        let torn = [0x01u8, 0, 0];
        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .map_err(io_error)?;
            file.write_all(&torn).map_err(io_error)?;
        }
        let third = messages::send(&messaging.messages, &peer, draft(3, "third")).str_err()?;
        let pending = messaging.messages.pending(&peer).str_err()?;
        if pending.len() != 3 || pending.last().map(Envelope::id) != Some(third.id()) {
            return Err(format!(
                "a queue with a torn tail recovered {} messages, not the three enqueued",
                pending.len()
            ));
        }
        let cut = std::fs::read(&path).map_err(io_error)?;
        let expected = after.len()
            + queued_record(
                third.id().as_bytes(),
                third.count(),
                third.composed_at(),
                document_text(3, "third").as_bytes(),
            )
            .len();
        if cut.len() != expected {
            return Err(format!(
                "the next enqueue left the queue {} bytes, not the {expected} that cut the torn tail",
                cut.len()
            ));
        }

        let (sim2, beacon) = world()?;
        let connected = ready(&sim2, &beacon, false, Arc::new(NoFloor)).await?;
        let taken_peer = connected.main.fingerprint();
        let taken_path =
            mahbot_peers::peer::paths::message_queue(connected.laptop.root.path(), &taken_peer);
        messages::send(
            &connected.laptop_messages.messages,
            &taken_peer,
            draft(1, "taken"),
        )
        .str_err()?;
        let before_take = std::fs::read(&taken_path).map_err(io_error)?;
        #[cfg(unix)]
        let take_ino = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&taken_path).map_err(io_error)?.ino()
        };
        connected.serve_laptop();
        connected.serve_main();
        wait_for(
            &sim2,
            &connected.main_messages.collected,
            1,
            Duration::from_secs(60),
        )
        .await?;
        connected
            .wait_laptop_empty(&sim2, Duration::from_secs(60))
            .await?;
        let after_take = std::fs::read(&taken_path).map_err(io_error)?;
        if !after_take[header..].starts_with(&before_take[header..])
            || after_take.len() <= before_take.len()
        {
            return Err("a take rewrote the queue instead of appending its removal".to_owned());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if std::fs::metadata(&taken_path).map_err(io_error)?.ino() != take_ino {
                return Err("a take replaced the queue file".to_owned());
            }
        }
        Ok(())
    })
}

/// Compaction rewrites the live entries under the next generation, re-basing every body offset so
/// the queue reads the same and later appends continue at the new end.
pub(crate) fn the_queue_compacts_under_the_next_generation() -> Result<(), String> {
    block_on(async {
        let (_sim, main, laptop, messaging) = messaging_pair()?;
        let peer = main.fingerprint();
        let path = mahbot_peers::peer::paths::message_queue(laptop.root.path(), &peer);
        let bodies = ["first", "second", "third"];
        for (index, body) in bodies.iter().enumerate() {
            messages::send(&messaging.messages, &peer, draft(index as u64 + 1, *body)).str_err()?;
        }
        let before = std::fs::read(&path).map_err(io_error)?;
        let at = QUEUE_MAGIC.len() + 1;
        let generation = u64::from_be_bytes(
            before
                .get(at..at + 8)
                .ok_or("the queue header is shorter than its generation")?
                .try_into()
                .expect("a generation is eight bytes"),
        );
        messages::compact(&messaging.messages, &peer).str_err()?;
        let after = std::fs::read(&path).map_err(io_error)?;
        let found = u64::from_be_bytes(
            after
                .get(at..at + 8)
                .ok_or("the rewritten queue has no generation")?
                .try_into()
                .expect("a generation is eight bytes"),
        );
        if found != generation.wrapping_add(1) {
            return Err(format!(
                "compaction left generation {found}, not {}",
                generation.wrapping_add(1)
            ));
        }
        if !after.starts_with(QUEUE_MAGIC) || after.len() != before.len() {
            return Err(format!(
                "compaction rewrote {} bytes over {}, not the same live entries",
                after.len(),
                before.len()
            ));
        }
        let pending = messaging.messages.pending(&peer).str_err()?;
        if pending.len() != 3 {
            return Err(format!(
                "compaction left {} queued messages, not three",
                pending.len()
            ));
        }
        for (index, body) in bodies.iter().enumerate() {
            let document = document_text(index as u64 + 1, body);
            if !after
                .windows(document.len())
                .any(|window| window == document.as_bytes())
            {
                return Err(format!("compaction did not copy the document for {body:?}"));
            }
        }
        let head = messages::head(&messaging.messages, &peer)
            .str_err()?
            .ok_or("compaction left the queue without its head")?;
        if head.document() != document_text(1, "first") {
            return Err(format!(
                "compaction re-based the head document to {:?}, not the first document",
                head.document()
            ));
        }
        messages::send(&messaging.messages, &peer, draft(4, "fourth")).str_err()?;
        let appended = std::fs::read(&path).map_err(io_error)?;
        let header = queue_head(1, 0, 0).len();
        if !appended[header..].starts_with(&after[header..]) || appended.len() <= after.len() {
            return Err("an append after compaction did not continue at its new end".to_owned());
        }
        Ok(())
    })
}

/// A record that would cross the queue ceiling compacts the live entries under the next
/// generation, from either enqueue or a journal commit, without materialising a multi-gigabyte
/// file.
pub(crate) fn the_queue_compacts_at_its_ceiling() -> Result<(), String> {
    block_on(async {
        let ceiling = 280u64;
        let header = queue_head(1, 0, 0).len() as u64;
        let (_sim, main, laptop, messaging) = messaging_pair()?;
        let peer = main.fingerprint();
        let path = mahbot_peers::peer::paths::message_queue(laptop.root.path(), &peer);
        messages::set_limits(&messaging.messages, ceiling, ceiling, u64::MAX);
        let first = messages::send(&messaging.messages, &peer, draft(1, "one")).str_err()?;
        messaging
            .messages
            .drop_message(&peer, &first.id())
            .str_err()?;
        let second = messages::send(&messaging.messages, &peer, draft(2, "two")).str_err()?;
        let after = std::fs::read(&path).map_err(io_error)?;
        let at = QUEUE_MAGIC.len() + 1;
        let generation = u64::from_be_bytes(
            after
                .get(at..at + 8)
                .ok_or("the compacted queue has no generation")?
                .try_into()
                .expect("a generation is eight bytes"),
        );
        let expected = header
            + queued_record(
                second.id().as_bytes(),
                second.count(),
                second.composed_at(),
                document_text(2, "two").as_bytes(),
            )
            .len() as u64;
        if generation != 2 || after.len() as u64 != expected {
            return Err(format!(
                "the ceiling enqueue left generation {generation} and {} bytes, not generation 2 and the one compacted record ({expected} bytes)",
                after.len()
            ));
        }
        let head = messages::head(&messaging.messages, &peer)
            .str_err()?
            .ok_or("the ceiling enqueue left no head")?;
        if head.document() != document_text(2, "two") {
            return Err("the ceiling enqueue did not keep the new document".to_owned());
        }

        let (_sim2, main2, laptop2, messaging2) = messaging_pair()?;
        let peer2 = main2.fingerprint();
        let path2 = mahbot_peers::peer::paths::message_queue(laptop2.root.path(), &peer2);
        messages::set_limits(&messaging2.messages, ceiling, ceiling, u64::MAX);
        let first2 = messages::send(&messaging2.messages, &peer2, draft(1, "one")).str_err()?;
        let second2 = messages::send(&messaging2.messages, &peer2, draft(2, "two")).str_err()?;
        messaging2
            .messages
            .drop_message(&peer2, &first2.id())
            .str_err()?;
        let after2 = std::fs::read(&path2).map_err(io_error)?;
        let generation2 = u64::from_be_bytes(
            after2
                .get(at..at + 8)
                .ok_or("the compacted queue has no generation")?
                .try_into()
                .expect("a generation is eight bytes"),
        );
        let expected2 = header
            + queued_record(
                second2.id().as_bytes(),
                second2.count(),
                second2.composed_at(),
                document_text(2, "two").as_bytes(),
            )
            .len() as u64;
        if generation2 != 2 || after2.len() as u64 != expected2 {
            return Err(format!(
                "the ceiling commit left generation {generation2} and {} bytes, not generation 2 and the one compacted record ({expected2} bytes)",
                after2.len()
            ));
        }
        let pending = messaging2.messages.pending(&peer2).str_err()?;
        if pending.len() != 1 || pending[0].id() != second2.id() {
            return Err(format!(
                "the ceiling commit left {} messages, not the one that survived",
                pending.len()
            ));
        }
        Ok(())
    })
}

/// A full queue churns above its live ceiling within the file's churn room without rewriting on
/// every take and enqueue, and compacts once the file bound is crossed.
pub(crate) fn a_full_queue_churns_without_rewriting_every_message() -> Result<(), String> {
    block_on(async {
        let header = queue_head(1, 0, 0).len() as u64;
        let queued = queued_record_valid(&[0u8; 16], 1, NOW, "x").len() as u64;
        let removed = queue_record(0x04, &[0u8; 16]).len() as u64;
        let live_ceiling = header + MAX_QUEUE as u64 * queued;
        let cycles = 5u64;
        let file_ceiling = live_ceiling + cycles * (queued + removed);
        let (_sim, main, laptop, messaging) = messaging_pair()?;
        let peer = main.fingerprint();
        let path = mahbot_peers::peer::paths::message_queue(laptop.root.path(), &peer);
        messages::set_limits(&messaging.messages, live_ceiling, file_ceiling, u64::MAX);
        let mut planted = queue_head(MAX_QUEUE as u64 + 1, 0, MAX_QUEUE as u64);
        for index in 0..MAX_QUEUE {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(index as u64 + 1).to_be_bytes());
            planted.extend_from_slice(&queued_record_valid(&id, index as u64 + 1, NOW, "x"));
        }
        laptop
            .storage()
            .write_message(&peer, &planted)
            .map_err(io_error)?;
        for cycle in 0..cycles {
            let pending = messaging.messages.pending(&peer).str_err()?;
            let id = pending
                .first()
                .ok_or("the planted full queue holds no message")?
                .id();
            messaging.messages.drop_message(&peer, &id).str_err()?;
            messages::send(&messaging.messages, &peer, draft(cycle + 1, "x")).str_err()?;
        }
        let at = QUEUE_MAGIC.len() + 1;
        let after = std::fs::read(&path).map_err(io_error)?;
        let generation = u64::from_be_bytes(
            after
                .get(at..at + 8)
                .ok_or("the churned queue has no generation")?
                .try_into()
                .expect("a generation is eight bytes"),
        );
        if generation != 1 || after.len() as u64 != file_ceiling {
            return Err(format!(
                "full-queue churn left generation {generation} and {} bytes, not generation 1 \
                 and the {file_ceiling}-byte file bound",
                after.len()
            ));
        }
        let pending = messaging.messages.pending(&peer).str_err()?;
        let id = pending
            .first()
            .ok_or("the churned full queue holds no message")?
            .id();
        messaging.messages.drop_message(&peer, &id).str_err()?;
        let after = std::fs::read(&path).map_err(io_error)?;
        let generation = u64::from_be_bytes(
            after
                .get(at..at + 8)
                .ok_or("the compacted churn queue has no generation")?
                .try_into()
                .expect("a generation is eight bytes"),
        );
        let expected = live_ceiling - queued;
        if generation != 2 || after.len() as u64 != expected {
            return Err(format!(
                "churn past the file bound left generation {generation} and {} bytes, not \
                 generation 2 and the {expected} live bytes",
                after.len()
            ));
        }
        Ok(())
    })
}

/// A tombstone tail past the compaction threshold is compacted on the next write, from either
/// enqueue or a journal commit.
pub(crate) fn the_queue_compacts_its_tombstones() -> Result<(), String> {
    block_on(async {
        let header = queue_head(1, 0, 0).len() as u64;
        let (_sim, main, laptop, messaging) = messaging_pair()?;
        let peer = main.fingerprint();
        let path = mahbot_peers::peer::paths::message_queue(laptop.root.path(), &peer);
        messages::set_limits(
            &messaging.messages,
            MAX_MESSAGES_BYTES,
            MAX_MESSAGES_BYTES,
            1,
        );
        let first = messages::send(&messaging.messages, &peer, draft(1, "one")).str_err()?;
        messaging
            .messages
            .drop_message(&peer, &first.id())
            .str_err()?;
        messages::send(&messaging.messages, &peer, draft(2, "two")).str_err()?;
        let after = std::fs::read(&path).map_err(io_error)?;
        let at = QUEUE_MAGIC.len() + 1;
        let generation = u64::from_be_bytes(
            after
                .get(at..at + 8)
                .ok_or("the compacted queue has no generation")?
                .try_into()
                .expect("a generation is eight bytes"),
        );
        if generation != 2 || after.len() as u64 <= header {
            return Err(format!(
                "the tombstone enqueue left generation {generation} and {} bytes, not a compacted \
                 journal with the new message",
                after.len()
            ));
        }

        let (_sim2, main2, laptop2, messaging2) = messaging_pair()?;
        let peer2 = main2.fingerprint();
        let path2 = mahbot_peers::peer::paths::message_queue(laptop2.root.path(), &peer2);
        messages::set_limits(
            &messaging2.messages,
            MAX_MESSAGES_BYTES,
            MAX_MESSAGES_BYTES,
            0,
        );
        let first2 = messages::send(&messaging2.messages, &peer2, draft(1, "one")).str_err()?;
        messaging2
            .messages
            .drop_message(&peer2, &first2.id())
            .str_err()?;
        let after2 = std::fs::read(&path2).map_err(io_error)?;
        let generation2 = u64::from_be_bytes(
            after2
                .get(at..at + 8)
                .ok_or("the compacted queue has no generation")?
                .try_into()
                .expect("a generation is eight bytes"),
        );
        if generation2 != 2 || after2.len() as u64 != header {
            return Err(format!(
                "the tombstone commit left generation {generation2} and {} bytes, not generation \
                 2 and the bare header ({header} bytes)",
                after2.len()
            ));
        }
        Ok(())
    })
}
