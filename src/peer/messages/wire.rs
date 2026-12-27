//! The frames the message layer speaks: one offer, one answer and the attachment exchange's two
//! control frames.
//!
//! A message is `mahbot-peer-message`, one form byte, the body's four-byte length, then `0x01` the
//! identifier (16 bytes), `0x02` the count (8, at least one), `0x03` the composed moment (8,
//! seconds) and `0x04` the JSON document. Fields are `[tag][len u32 big-endian][body]`, wide
//! enough for a maximum-size document; unknown tags are refused. An answer is
//! `mahbot-peer-answer` with the shared framed header: `0x01` the status (1 taken, 2 refused, 3
//! throttled, 4 unreadable, 5 already taken, 6 refused by the product, 7 ready for attachments, 8
//! attachment failed), `0x02` the delay for a throttle, `0x03` the five-byte retry for a refusal,
//! `0x04` the failed attachment's index and `0x05` the refusal's cause (1 rights, 2 not supplied,
//! 3 floor). The attachment exchange carries `mahbot-peer-attachment-plan`
//! (repeated `0x01` fields of digest 32 then size 8) and `mahbot-peer-attachment-resume` (repeated
//! `0x01` fields of an offset 8, or a plan-stage refusal: `0x02` status 1 unreadable or 2
//! attachment failed, with `0x03` the failed index) in the same framed short-field layout.

use crate::peer::MIN_THROTTLE_WAIT;
use crate::peer::file::Digest;
use crate::peer::messages::document::Document;
use crate::peer::messages::{
    Answer, Envelope, EnvelopeId, FramingFault, MAX_ATTACHMENTS_BY_METADATA, MAX_DOCUMENT_BYTES,
    MESSAGE_WINDOW, Message, MessageError, RefusedCause,
};
use crate::peer::record::Timestamp;
use crate::peer::stream::FRAME_HEADER_BYTES;
use crate::peer::tlv;
use crate::retry::Retry;

pub(super) const MESSAGE_MAGIC: &[u8] = b"mahbot-peer-message";

pub(super) const ANSWER_MAGIC: &[u8] = b"mahbot-peer-answer";

pub(super) const PLAN_MAGIC: &[u8] = b"mahbot-peer-attachment-plan";

pub(super) const RESUME_MAGIC: &[u8] = b"mahbot-peer-attachment-resume";

mod message_tag {
    pub const ID: u8 = 0x01;
    pub const COUNT: u8 = 0x02;
    pub const COMPOSED_AT: u8 = 0x03;
    pub const DOCUMENT: u8 = 0x04;
}

mod answer_tag {
    pub const STATUS: u8 = 0x01;
    pub const RETRY_AFTER: u8 = 0x02;
    pub const RETRY: u8 = 0x03;
    pub const INDEX: u8 = 0x04;
    pub const CAUSE: u8 = 0x05;
}

mod answer_status {
    pub const TAKEN: u8 = 1;
    pub const REFUSED: u8 = 2;
    pub const THROTTLED: u8 = 3;
    pub const UNREADABLE: u8 = 4;
    pub const ALREADY_TAKEN: u8 = 5;
    pub const REFUSED_BY_PRODUCT: u8 = 6;
    pub const READY: u8 = 7;
    pub const ATTACHMENT_FAILED: u8 = 8;
}

mod answer_cause {
    pub const RIGHTS: u8 = 1;
    pub const NOT_SUPPLIED: u8 = 2;
    pub const FLOOR: u8 = 3;
}

mod plan_tag {
    pub const ENTRY: u8 = 0x01;
}

mod resume_tag {
    pub const OFFSET: u8 = 0x01;
    pub const STATUS: u8 = 0x02;
    pub const INDEX: u8 = 0x03;
}

mod resume_status {
    pub const UNREADABLE: u8 = 1;
    pub const ATTACHMENT_FAILED: u8 = 2;
}

const PLAN_ENTRY_BYTES: usize = 32 + 8;

const MAX_PLAN_FRAME_BYTES: usize = PLAN_MAGIC.len()
    + FRAME_HEADER_BYTES
    + MAX_ATTACHMENTS_BY_METADATA * (tlv::HEADER_BYTES + PLAN_ENTRY_BYTES);

const MAX_RESUME_FRAME_BYTES: usize =
    RESUME_MAGIC.len() + FRAME_HEADER_BYTES + MAX_ATTACHMENTS_BY_METADATA * (tlv::HEADER_BYTES + 8);

/// The most bytes one attachment control frame may take: enough for every attachment the metadata
/// bound allows.
pub(super) const CONTROL_CAP: usize = if MAX_PLAN_FRAME_BYTES > MAX_RESUME_FRAME_BYTES {
    MAX_PLAN_FRAME_BYTES
} else {
    MAX_RESUME_FRAME_BYTES
};

// An attachment control frame is one stream's frame and must fit one stream window.
const _: () = assert!(
    CONTROL_CAP <= crate::net::MAX_STREAM_BYTES,
    "an attachment control frame does not fit one stream window"
);

const MESSAGE_OVERHEAD: usize =
    MESSAGE_MAGIC.len() + FRAME_HEADER_BYTES + 4 * tlv::WIDE_HEADER_BYTES;

// The magic, the form, the body length and every field around a full document fit the margin over
// the cap the receiver reads.
const _: () =
    assert!(MESSAGE_OVERHEAD + 16 + 8 + 8 <= super::MAX_MESSAGE_BYTES - MAX_DOCUMENT_BYTES);

pub(super) fn encode_message(message: &Message) -> Result<Vec<u8>, MessageError> {
    let document = message.document().as_bytes();
    if document.len() > MAX_DOCUMENT_BYTES {
        return Err(MessageError::Document {
            detail: format!(
                "the document is {} bytes, more than {MAX_DOCUMENT_BYTES}",
                document.len()
            ),
        });
    }
    let envelope = message.envelope();
    let mut bytes = Vec::with_capacity(MESSAGE_OVERHEAD + 16 + 8 + 8 + document.len());
    tlv::open_frame(&mut bytes, MESSAGE_MAGIC);
    tlv::put_wide(&mut bytes, message_tag::ID, envelope.id().as_bytes());
    tlv::put_wide(
        &mut bytes,
        message_tag::COUNT,
        &envelope.count().to_be_bytes(),
    );
    tlv::put_wide(
        &mut bytes,
        message_tag::COMPOSED_AT,
        &envelope.composed_at().unix_seconds().to_be_bytes(),
    );
    tlv::put_wide(&mut bytes, message_tag::DOCUMENT, document);
    tlv::close_frame(&mut bytes, MESSAGE_MAGIC);
    Ok(bytes)
}

pub(super) fn decode_message(bytes: &[u8]) -> Result<(Message, Document), MessageError> {
    let rest = tlv::open_fields(bytes, MESSAGE_MAGIC).map_err(frame)?;
    let mut id = None;
    let mut count = None;
    let mut composed_at = None;
    let mut document = None;
    let mut seen = tlv::Seen::default();
    for field in tlv::Fields::wide(rest) {
        let (tag, field) = field.map_err(field_error)?;
        if !seen.first(tag) {
            return Err(field_fault(tag, "is repeated"));
        }
        match tag {
            message_tag::ID => {
                id = Some(EnvelopeId::from_bytes(
                    tlv::id_of(tag, field).map_err(field_error)?,
                ));
            }
            message_tag::COUNT => {
                let found = tlv::u64_of(tag, field).map_err(field_error)?;
                if found == 0 {
                    return Err(field_fault(tag, "is zero"));
                }
                count = Some(found);
            }
            message_tag::COMPOSED_AT => {
                composed_at = Some(Timestamp::from_unix_seconds(
                    tlv::u64_of(tag, field).map_err(field_error)?,
                ));
            }
            message_tag::DOCUMENT => {
                if field.len() > MAX_DOCUMENT_BYTES {
                    return Err(field_fault(tag, "is longer than the document cap"));
                }
                document = Some(field.to_vec());
            }
            _ => return Err(field_fault(tag, "is not a field this build reads")),
        }
    }
    let document = String::from_utf8(
        document.ok_or_else(|| field_fault(message_tag::DOCUMENT, "is missing"))?,
    )
    .map_err(|_| field_fault(message_tag::DOCUMENT, "is not UTF-8 text"))?;
    let envelope = Envelope {
        id: id.ok_or_else(|| field_fault(message_tag::ID, "is missing"))?,
        count: count.ok_or_else(|| field_fault(message_tag::COUNT, "is missing"))?,
        composed_at: composed_at
            .ok_or_else(|| field_fault(message_tag::COMPOSED_AT, "is missing"))?,
    };
    let parsed = Document::parse(&document).map_err(|error| MessageError::Document {
        detail: error.to_string(),
    })?;
    let message = Message::from_parsed(envelope, document, &parsed)?;
    Ok((message, parsed))
}

pub(super) fn encode_answer(answer: &Answer) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(48);
    tlv::open_frame(&mut bytes, ANSWER_MAGIC);
    let (status, delay, retry, index, cause) = match answer {
        Answer::Taken => (answer_status::TAKEN, None, None, None, None),
        Answer::Refused { retry, cause } => (
            answer_status::REFUSED,
            None,
            Some(retry.wire_bytes()),
            None,
            Some(cause_byte(*cause)),
        ),
        Answer::Throttled { retry_after } => {
            let seconds = u32::try_from(retry_after.as_secs()).unwrap_or(u32::MAX);
            (
                answer_status::THROTTLED,
                Some(seconds.to_be_bytes()),
                None,
                None,
                None,
            )
        }
        Answer::Unreadable => (answer_status::UNREADABLE, None, None, None, None),
        Answer::AlreadyTaken => (answer_status::ALREADY_TAKEN, None, None, None, None),
        Answer::RefusedByProduct => (answer_status::REFUSED_BY_PRODUCT, None, None, None, None),
        Answer::Ready => (answer_status::READY, None, None, None, None),
        Answer::AttachmentFailed { index } => (
            answer_status::ATTACHMENT_FAILED,
            None,
            None,
            Some(index.to_be_bytes()),
            None,
        ),
    };
    tlv::put_short(&mut bytes, answer_tag::STATUS, &[status]);
    if let Some(delay) = delay {
        tlv::put_short(&mut bytes, answer_tag::RETRY_AFTER, &delay);
    }
    if let Some(retry) = retry {
        tlv::put_short(&mut bytes, answer_tag::RETRY, &retry);
    }
    if let Some(index) = index {
        tlv::put_short(&mut bytes, answer_tag::INDEX, &index);
    }
    if let Some(cause) = cause {
        tlv::put_short(&mut bytes, answer_tag::CAUSE, &[cause]);
    }
    tlv::close_frame(&mut bytes, ANSWER_MAGIC);
    bytes
}

pub(super) fn decode_answer(bytes: &[u8]) -> Result<Answer, MessageError> {
    let rest = tlv::open_fields(bytes, ANSWER_MAGIC).map_err(frame)?;
    let mut status = None;
    let mut retry_after = None;
    let mut retry = None;
    let mut index = None;
    let mut cause = None;
    let mut seen = tlv::Seen::default();
    for field in tlv::Fields::new(rest) {
        let (tag, field) = field.map_err(field_error)?;
        if !seen.first(tag) {
            return Err(field_fault(tag, "is repeated"));
        }
        match tag {
            answer_tag::STATUS => {
                status =
                    Some(tlv::one_byte(field).ok_or_else(|| field_fault(tag, "is not one byte"))?);
            }
            answer_tag::RETRY_AFTER => {
                retry_after = Some(tlv::duration_of(tag, field).map_err(field_error)?);
            }
            answer_tag::RETRY => {
                retry = Some(
                    Retry::from_wire(field)
                        .ok_or_else(|| field_fault(tag, "is not a five-byte retry"))?,
                );
            }
            answer_tag::INDEX => {
                index = Some(tlv::u32_of(tag, field).map_err(field_error)?);
            }
            answer_tag::CAUSE => {
                cause =
                    Some(tlv::one_byte(field).ok_or_else(|| field_fault(tag, "is not one byte"))?);
            }
            _ => return Err(field_fault(tag, "is not a field this build reads")),
        }
    }
    match status.ok_or_else(|| field_fault(answer_tag::STATUS, "is missing"))? {
        answer_status::TAKEN => Ok(Answer::Taken),
        answer_status::REFUSED => {
            let retry = retry.ok_or_else(|| field_fault(answer_tag::RETRY, "is missing"))?;
            let byte = cause.ok_or_else(|| field_fault(answer_tag::CAUSE, "is missing"))?;
            let cause = cause_from_byte(byte).ok_or_else(|| {
                field_fault(
                    answer_tag::CAUSE,
                    &format!("is {byte}, which is not one this build knows"),
                )
            })?;
            Ok(Answer::Refused { retry, cause })
        }
        answer_status::THROTTLED => Ok(Answer::Throttled {
            retry_after: retry_after
                .ok_or_else(|| field_fault(answer_tag::RETRY_AFTER, "is missing"))?
                .clamp(MIN_THROTTLE_WAIT, MESSAGE_WINDOW),
        }),
        answer_status::UNREADABLE => Ok(Answer::Unreadable),
        answer_status::ALREADY_TAKEN => Ok(Answer::AlreadyTaken),
        answer_status::REFUSED_BY_PRODUCT => Ok(Answer::RefusedByProduct),
        answer_status::READY => Ok(Answer::Ready),
        answer_status::ATTACHMENT_FAILED => Ok(Answer::AttachmentFailed {
            index: index.ok_or_else(|| field_fault(answer_tag::INDEX, "is missing"))?,
        }),
        other => Err(field_fault(
            answer_tag::STATUS,
            &format!("is {other}, which is not one this build knows"),
        )),
    }
}

fn cause_byte(cause: RefusedCause) -> u8 {
    match cause {
        RefusedCause::Rights => answer_cause::RIGHTS,
        RefusedCause::NotSupplied => answer_cause::NOT_SUPPLIED,
        RefusedCause::Floor => answer_cause::FLOOR,
    }
}

fn cause_from_byte(byte: u8) -> Option<RefusedCause> {
    match byte {
        answer_cause::RIGHTS => Some(RefusedCause::Rights),
        answer_cause::NOT_SUPPLIED => Some(RefusedCause::NotSupplied),
        answer_cause::FLOOR => Some(RefusedCause::Floor),
        _ => None,
    }
}

pub(super) fn encode_plan(entries: &[(Digest, u64)]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(
        PLAN_MAGIC.len()
            + FRAME_HEADER_BYTES
            + entries.len() * (tlv::HEADER_BYTES + PLAN_ENTRY_BYTES),
    );
    tlv::open_frame(&mut bytes, PLAN_MAGIC);
    let mut entry = [0u8; PLAN_ENTRY_BYTES];
    for (digest, size) in entries {
        entry[..32].copy_from_slice(digest.as_bytes());
        entry[32..].copy_from_slice(&size.to_be_bytes());
        tlv::put_short(&mut bytes, plan_tag::ENTRY, &entry);
    }
    tlv::close_frame(&mut bytes, PLAN_MAGIC);
    bytes
}

pub(super) fn decode_plan(bytes: &[u8]) -> Result<Vec<(Digest, u64)>, MessageError> {
    let rest = tlv::open_fields(bytes, PLAN_MAGIC).map_err(frame)?;
    let mut entries = Vec::new();
    for field in tlv::Fields::new(rest) {
        let (tag, field) = field.map_err(field_error)?;
        if tag != plan_tag::ENTRY {
            return Err(field_fault(tag, "is not a field this build reads"));
        }
        if field.len() != PLAN_ENTRY_BYTES {
            return Err(field_fault(tag, "is not a 40-byte plan entry"));
        }
        let digest = Digest::from_slice(&field[..32])
            .ok_or_else(|| field_fault(tag, "has no 32-byte digest"))?;
        let size = u64::from_be_bytes(
            <[u8; 8]>::try_from(&field[32..]).expect("a plan entry holds eight size bytes"),
        );
        entries.push((digest, size));
    }
    Ok(entries)
}

pub(super) fn encode_resume(offsets: &[u64]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(
        RESUME_MAGIC.len() + FRAME_HEADER_BYTES + offsets.len() * (tlv::HEADER_BYTES + 8),
    );
    tlv::open_frame(&mut bytes, RESUME_MAGIC);
    for offset in offsets {
        tlv::put_short(&mut bytes, resume_tag::OFFSET, &offset.to_be_bytes());
    }
    tlv::close_frame(&mut bytes, RESUME_MAGIC);
    bytes
}

/// A refusal at the plan stage answers in the resume slot, where the sender is waiting after it
/// writes the plan: status `0x02` (1 unreadable, 2 attachment failed) with the failed index `0x03`.
pub(super) fn encode_resume_failure(answer: &Answer) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(RESUME_MAGIC.len() + FRAME_HEADER_BYTES + 16);
    tlv::open_frame(&mut bytes, RESUME_MAGIC);
    match answer {
        Answer::AttachmentFailed { index } => {
            tlv::put_short(
                &mut bytes,
                resume_tag::STATUS,
                &[resume_status::ATTACHMENT_FAILED],
            );
            tlv::put_short(&mut bytes, resume_tag::INDEX, &index.to_be_bytes());
        }
        _ => tlv::put_short(&mut bytes, resume_tag::STATUS, &[resume_status::UNREADABLE]),
    }
    tlv::close_frame(&mut bytes, RESUME_MAGIC);
    bytes
}

pub(super) enum ResumeReply {
    Offsets(Vec<u64>),
    Answer(Answer),
}

pub(super) fn decode_resume(bytes: &[u8]) -> Result<ResumeReply, MessageError> {
    let rest = tlv::open_fields(bytes, RESUME_MAGIC).map_err(frame)?;
    let mut offsets = Vec::new();
    let mut status = None;
    let mut index = None;
    let mut seen = tlv::Seen::default();
    for field in tlv::Fields::new(rest) {
        let (tag, field) = field.map_err(field_error)?;
        match tag {
            resume_tag::OFFSET => offsets.push(tlv::u64_of(tag, field).map_err(field_error)?),
            resume_tag::STATUS => {
                if !seen.first(tag) {
                    return Err(field_fault(tag, "is repeated"));
                }
                status =
                    Some(tlv::one_byte(field).ok_or_else(|| field_fault(tag, "is not one byte"))?);
            }
            resume_tag::INDEX => {
                if !seen.first(tag) {
                    return Err(field_fault(tag, "is repeated"));
                }
                index = Some(tlv::u32_of(tag, field).map_err(field_error)?);
            }
            _ => return Err(field_fault(tag, "is not a field this build reads")),
        }
    }
    match status {
        None => Ok(ResumeReply::Offsets(offsets)),
        Some(resume_status::UNREADABLE) => Ok(ResumeReply::Answer(Answer::Unreadable)),
        Some(resume_status::ATTACHMENT_FAILED) => {
            Ok(ResumeReply::Answer(Answer::AttachmentFailed {
                index: index.ok_or_else(|| field_fault(resume_tag::INDEX, "is missing"))?,
            }))
        }
        Some(other) => Err(field_fault(
            resume_tag::STATUS,
            &format!("is {other}, which is not one this build knows"),
        )),
    }
}

fn frame(reason: FramingFault) -> MessageError {
    MessageError::Frame { reason }
}

fn field_fault(tag: u8, detail: &str) -> MessageError {
    frame(FramingFault::field(tag, detail))
}

fn field_error(error: tlv::FieldError) -> MessageError {
    field_fault(error.tag, error.detail)
}
