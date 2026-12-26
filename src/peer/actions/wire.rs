//! The two frames the action layer speaks: one request and one answer.
//!
//! An action is `mahbot-peer-action`, one form byte, the body's four-byte length, then `0x01` the
//! identifier (16 bytes) and `0x03` the body; tags `0x02` (kind) and `0x04` (tool name) are
//! retired. An answer is `mahbot-peer-action-answer` with the same header: `0x01` the status
//! (1-6, 8-13; statuses 7 and 14 are retired), `0x02` the step, `0x03` the result, `0x04` the delay
//! in seconds and `0x05` the five-byte retry (a refusal or an unrecorded answer carries it). Fields
//! are `[tag][len u32 big-endian][body]`, wide enough for a four-mebibyte body or result; unknown
//! tags refused. Elsewhere on the peer wire, fields keep the short `u16` framing.

use crate::peer::FramingFault;
use crate::peer::MIN_THROTTLE_WAIT;
use crate::peer::actions::{
    ACTION_ID_BYTES, ACTION_WINDOW, Action, ActionAnswer, ActionError, ActionId,
    MAX_ACTION_BODY_BYTES, MAX_RESULT_BYTES,
};
use crate::peer::rights::Step;
use crate::peer::stream::FRAME_HEADER_BYTES;
use crate::peer::tlv::{self, FieldError};
use crate::retry::Retry;

pub(super) const ACTION_MAGIC: &[u8] = b"mahbot-peer-action";

pub(super) const ANSWER_MAGIC: &[u8] = b"mahbot-peer-action-answer";

mod action_tag {
    pub const ID: u8 = 0x01;
    pub const BODY: u8 = 0x03;
}

mod answer_tag {
    pub const STATUS: u8 = 0x01;
    pub const STEP: u8 = 0x02;
    pub const RESULT: u8 = 0x03;
    pub const RETRY_AFTER: u8 = 0x04;
    pub const RETRY: u8 = 0x05;
}

const ACTION_OVERHEAD: usize = ACTION_MAGIC.len() + FRAME_HEADER_BYTES + 2 * tlv::WIDE_HEADER_BYTES;

const ANSWER_OVERHEAD: usize = ANSWER_MAGIC.len() + FRAME_HEADER_BYTES + 5 * tlv::WIDE_HEADER_BYTES;

// The magic, the form and every field around a full body or result fit the margin over the cap.
const _: () = assert!(
    ACTION_OVERHEAD + ACTION_ID_BYTES
        <= super::MAX_ACTION_FRAME_BYTES - super::MAX_ACTION_BODY_BYTES
);
const _: () =
    assert!(ANSWER_OVERHEAD + 1 + 1 + 5 <= super::ACTION_ANSWER_BYTES - super::MAX_RESULT_BYTES);

pub(super) fn encode_action(action: &Action) -> Vec<u8> {
    let body = action.body();
    let capacity = ACTION_OVERHEAD + ACTION_ID_BYTES + body.len();
    let mut bytes = Vec::with_capacity(capacity);
    tlv::open_frame(&mut bytes, ACTION_MAGIC);
    tlv::put_wide(&mut bytes, action_tag::ID, action.id().as_bytes());
    tlv::put_wide(&mut bytes, action_tag::BODY, body);
    tlv::close_frame(&mut bytes, ACTION_MAGIC);
    bytes
}

pub(super) fn decode_action(bytes: &[u8]) -> Result<Action, ActionError> {
    let rest = tlv::open_fields(bytes, ACTION_MAGIC).map_err(frame)?;
    let mut id = None;
    let mut body = None;
    for field in tlv::Fields::wide(rest) {
        let (tag, field) = field.map_err(field_error)?;
        match tag {
            action_tag::ID => {
                id = Some(ActionId::from_bytes(
                    tlv::id_of(tag, field).map_err(field_error)?,
                ));
            }
            action_tag::BODY => {
                if field.len() > MAX_ACTION_BODY_BYTES {
                    return Err(field_fault(tag, "is longer than the body cap"));
                }
                body = Some(field.to_vec());
            }
            _ => return Err(field_fault(tag, "is not a field this build reads")),
        }
    }
    let id = id.ok_or_else(|| field_fault(action_tag::ID, "is missing"))?;
    let body = body.ok_or_else(|| field_fault(action_tag::BODY, "is missing"))?;
    Ok(Action { id, body })
}

pub(super) fn encode_answer(answer: &ActionAnswer) -> Vec<u8> {
    let (status, step, result, delay, retry) = match answer {
        ActionAnswer::Ran { result } => (1, None, Some(result.as_slice()), None, None),
        ActionAnswer::RanNotCarried => (2, None, None, None, None),
        ActionAnswer::AlreadyExecuted => (3, None, None, None, None),
        ActionAnswer::NotRun => (4, None, None, None, None),
        ActionAnswer::Refused { step, retry } => (
            5,
            Some(step.as_byte()),
            None,
            None,
            Some(retry.wire_bytes()),
        ),
        ActionAnswer::NotReady => (6, None, None, None, None),
        ActionAnswer::Unknown => (8, None, None, None, None),
        ActionAnswer::SlowDown { retry_after } => {
            let seconds = u32::try_from(retry_after.as_secs()).unwrap_or(u32::MAX);
            (9, None, None, Some(seconds.to_be_bytes()), None)
        }
        ActionAnswer::MemoryFull => (10, None, None, None, None),
        ActionAnswer::NotRecorded { retry } => (11, None, None, None, Some(retry.wire_bytes())),
        ActionAnswer::Busy => (12, None, None, None, None),
        ActionAnswer::Unreadable => (13, None, None, None, None),
    };
    let mut bytes = Vec::with_capacity(ANSWER_OVERHEAD + result.map_or(0, <[u8]>::len) + 1 + 1 + 5);
    tlv::open_frame(&mut bytes, ANSWER_MAGIC);
    tlv::put_wide(&mut bytes, answer_tag::STATUS, &[status]);
    if let Some(step) = step {
        tlv::put_wide(&mut bytes, answer_tag::STEP, &[step]);
    }
    if let Some(result) = result {
        tlv::put_wide(&mut bytes, answer_tag::RESULT, result);
    }
    if let Some(delay) = delay {
        tlv::put_wide(&mut bytes, answer_tag::RETRY_AFTER, &delay);
    }
    if let Some(retry) = retry {
        tlv::put_wide(&mut bytes, answer_tag::RETRY, &retry);
    }
    tlv::close_frame(&mut bytes, ANSWER_MAGIC);
    bytes
}

pub(super) fn decode_answer(bytes: &[u8]) -> Result<ActionAnswer, ActionError> {
    let rest = tlv::open_fields(bytes, ANSWER_MAGIC).map_err(frame)?;
    let mut status = None;
    let mut step = None;
    let mut result = None;
    let mut retry_after = None;
    let mut retry = None;
    for field in tlv::Fields::wide(rest) {
        let (tag, field) = field.map_err(field_error)?;
        match tag {
            answer_tag::STATUS => {
                status =
                    Some(tlv::one_byte(field).ok_or_else(|| field_fault(tag, "is not one byte"))?);
            }
            answer_tag::STEP => {
                step = Some(
                    Step::from_byte(
                        tlv::one_byte(field).ok_or_else(|| field_fault(tag, "is not one byte"))?,
                    )
                    .ok_or_else(|| field_fault(tag, "names no step this build knows"))?,
                );
            }
            answer_tag::RESULT => {
                if field.len() > MAX_RESULT_BYTES {
                    return Err(field_fault(tag, "is longer than the result cap"));
                }
                result = Some(field.to_vec());
            }
            answer_tag::RETRY_AFTER => {
                retry_after = Some(tlv::duration_of(tag, field).map_err(field_error)?);
            }
            answer_tag::RETRY => {
                retry = Some(
                    Retry::from_wire(field)
                        .ok_or_else(|| field_fault(tag, "is not a retry this build reads"))?,
                );
            }
            _ => return Err(field_fault(tag, "is not a field this build reads")),
        }
    }
    match status.ok_or_else(|| field_fault(answer_tag::STATUS, "is missing"))? {
        1 => Ok(ActionAnswer::Ran {
            result: result.ok_or_else(|| field_fault(answer_tag::RESULT, "is missing"))?,
        }),
        2 => Ok(ActionAnswer::RanNotCarried),
        3 => Ok(ActionAnswer::AlreadyExecuted),
        4 => Ok(ActionAnswer::NotRun),
        5 => Ok(ActionAnswer::Refused {
            step: step.ok_or_else(|| field_fault(answer_tag::STEP, "is missing"))?,
            retry: retry.ok_or_else(|| field_fault(answer_tag::RETRY, "is missing"))?,
        }),
        6 => Ok(ActionAnswer::NotReady),
        8 => Ok(ActionAnswer::Unknown),
        9 => Ok(ActionAnswer::SlowDown {
            retry_after: retry_after
                .ok_or_else(|| field_fault(answer_tag::RETRY_AFTER, "is missing"))?
                .clamp(MIN_THROTTLE_WAIT, ACTION_WINDOW),
        }),
        10 => Ok(ActionAnswer::MemoryFull),
        11 => Ok(ActionAnswer::NotRecorded {
            retry: retry.ok_or_else(|| field_fault(answer_tag::RETRY, "is missing"))?,
        }),
        12 => Ok(ActionAnswer::Busy),
        13 => Ok(ActionAnswer::Unreadable),
        other => Err(field_fault(
            answer_tag::STATUS,
            &format!("is {other}, which is not one this build knows"),
        )),
    }
}

fn frame(reason: FramingFault) -> ActionError {
    ActionError::Frame { reason }
}

fn field_error(error: FieldError) -> ActionError {
    frame(FramingFault::field(error.tag, error.detail))
}

fn field_fault(tag: u8, detail: &str) -> ActionError {
    frame(FramingFault::field(tag, detail))
}
