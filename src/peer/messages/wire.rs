//! The two frames the message layer speaks: one offer and one answer.
//!
//! A message is `mahbot-peer-message`, one form byte, the body's four-byte length, then `0x01` the
//! identifier (16 bytes), `0x02` the count (8, at least one), `0x03` the composed moment (8,
//! seconds) and `0x04` the body. Fields are `[tag][len u32 big-endian][body]`, wide enough for a
//! four-mebibyte body; unknown tags are refused. An answer is `mahbot-peer-answer`: `0x01` the
//! status (1 taken, 2 refused, 3 throttled, 4 unreadable, 5 already taken, 6 refused by the
//! product), `0x02` the delay for a throttle and `0x03` the five-byte retry for a refusal, in the
//! shared short field framing.

use crate::peer::FORM;
use crate::peer::MIN_THROTTLE_WAIT;
use crate::peer::messages::{
    Answer, Envelope, EnvelopeId, FramingFault, MAX_BODY_BYTES, MESSAGE_WINDOW, Message,
    MessageError,
};
use crate::peer::record::Timestamp;
use crate::peer::stream::FRAME_HEADER_BYTES;
use crate::peer::tlv;
use crate::retry::Retry;

pub(super) const MESSAGE_MAGIC: &[u8] = b"mahbot-peer-message";

const ANSWER_MAGIC: &[u8] = b"mahbot-peer-answer";

mod message_tag {
    pub const ID: u8 = 0x01;
    pub const COUNT: u8 = 0x02;
    pub const COMPOSED_AT: u8 = 0x03;
    pub const BODY: u8 = 0x04;
}

mod answer_tag {
    pub const STATUS: u8 = 0x01;
    pub const RETRY_AFTER: u8 = 0x02;
    pub const RETRY: u8 = 0x03;
}

const MESSAGE_OVERHEAD: usize =
    MESSAGE_MAGIC.len() + FRAME_HEADER_BYTES + 4 * tlv::WIDE_HEADER_BYTES;

// The magic, the form, the body length and every field around a full body fit the margin over the
// cap the receiver reads.
const _: () = assert!(MESSAGE_OVERHEAD + 16 + 8 + 8 <= super::MAX_MESSAGE_BYTES - MAX_BODY_BYTES);

pub(super) fn encode_message(message: &Message) -> Result<Vec<u8>, MessageError> {
    let body = message.body();
    super::checked_body_len(body.len())?;
    let envelope = message.envelope();
    let mut bytes = Vec::with_capacity(MESSAGE_OVERHEAD + 16 + 8 + 8 + body.len());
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
    tlv::put_wide(&mut bytes, message_tag::BODY, body);
    tlv::close_frame(&mut bytes, MESSAGE_MAGIC);
    Ok(bytes)
}

pub(super) fn decode_message(bytes: &[u8]) -> Result<Message, MessageError> {
    let rest = tlv::open_fields(bytes, MESSAGE_MAGIC).map_err(frame)?;
    let mut id = None;
    let mut count = None;
    let mut composed_at = None;
    let mut body = None;
    for field in tlv::Fields::wide(rest) {
        let (tag, field) = field.map_err(field_error)?;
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
            message_tag::BODY => {
                if field.len() > MAX_BODY_BYTES {
                    return Err(field_fault(tag, "is longer than the body cap"));
                }
                body = Some(field.to_vec());
            }
            _ => return Err(field_fault(tag, "is not a field this build reads")),
        }
    }
    Ok(Message {
        envelope: Envelope {
            id: id.ok_or_else(|| field_fault(message_tag::ID, "is missing"))?,
            count: count.ok_or_else(|| field_fault(message_tag::COUNT, "is missing"))?,
            composed_at: composed_at
                .ok_or_else(|| field_fault(message_tag::COMPOSED_AT, "is missing"))?,
        },
        body: body.ok_or_else(|| field_fault(message_tag::BODY, "is missing"))?,
    })
}

pub(super) fn encode_answer(answer: &Answer) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(32);
    bytes.extend_from_slice(ANSWER_MAGIC);
    bytes.push(FORM);
    let (status, delay, retry) = match answer {
        Answer::Taken => (1, None, None),
        Answer::Refused { retry } => (2, None, Some(retry.wire_bytes())),
        Answer::Throttled { retry_after } => {
            let seconds = u32::try_from(retry_after.as_secs()).unwrap_or(u32::MAX);
            (3, Some(seconds.to_be_bytes()), None)
        }
        Answer::Unreadable => (4, None, None),
        Answer::AlreadyTaken => (5, None, None),
        Answer::RefusedByProduct => (6, None, None),
    };
    tlv::put_short(&mut bytes, answer_tag::STATUS, &[status]);
    if let Some(delay) = delay {
        tlv::put_short(&mut bytes, answer_tag::RETRY_AFTER, &delay);
    }
    if let Some(retry) = retry {
        tlv::put_short(&mut bytes, answer_tag::RETRY, &retry);
    }
    bytes
}

pub(super) fn decode_answer(bytes: &[u8]) -> Result<Answer, MessageError> {
    let rest = tlv::open_form(bytes, ANSWER_MAGIC).map_err(frame)?;
    let mut status = None;
    let mut retry_after = None;
    let mut retry = None;
    for field in tlv::Fields::new(rest) {
        let (tag, field) = field.map_err(field_error)?;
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
            _ => return Err(field_fault(tag, "is not a field this build reads")),
        }
    }
    match status.ok_or_else(|| field_fault(answer_tag::STATUS, "is missing"))? {
        1 => Ok(Answer::Taken),
        2 => Ok(Answer::Refused {
            retry: retry.ok_or_else(|| field_fault(answer_tag::RETRY, "is missing"))?,
        }),
        3 => Ok(Answer::Throttled {
            retry_after: retry_after
                .ok_or_else(|| field_fault(answer_tag::RETRY_AFTER, "is missing"))?
                .clamp(MIN_THROTTLE_WAIT, MESSAGE_WINDOW),
        }),
        4 => Ok(Answer::Unreadable),
        5 => Ok(Answer::AlreadyTaken),
        6 => Ok(Answer::RefusedByProduct),
        other => Err(field_fault(
            answer_tag::STATUS,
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
