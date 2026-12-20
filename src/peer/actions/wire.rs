//! The two frames the action layer speaks: one request and one answer.
//!
//! An action is `mahbot-peer-action`, one form byte, the body's four-byte length, then `0x01` the
//! identifier (16 bytes), `0x02` the kind (1 command, 2 tool call), `0x03` the body and `0x04` the
//! tool's name. An answer is `mahbot-peer-action-answer` with the same header: `0x01` the status
//! (1-14), `0x02` the step, `0x03` the result and `0x04` the delay in seconds. Fields are
//! `[tag][len u32 big-endian][body]`, wide enough for a four-mebibyte body or result; unknown tags
//! refused. The shared durable TLV stays a `u16`.

use std::time::Duration;

use crate::peer::FORM;
use crate::peer::FramingFault;
use crate::peer::MIN_THROTTLE_WAIT;
use crate::peer::actions::{
    ACTION_ID_BYTES, ACTION_WINDOW, Action, ActionAnswer, ActionError, ActionId, ActionKind,
    MAX_ACTION_BODY_BYTES, MAX_RESULT_BYTES,
};
use crate::peer::rights::Step;
use crate::peer::stream::FRAME_HEADER_BYTES;
use crate::peer::tlv::{self, FieldError};
use crate::peer::tools::{MAX_TOOL_NAME_BYTES, check_name};

pub(super) const ACTION_MAGIC: &[u8] = b"mahbot-peer-action";

const ANSWER_MAGIC: &[u8] = b"mahbot-peer-action-answer";

/// One field's header: its tag and a four-byte length.
const FIELD_HEADER_BYTES: usize = 1 + 4;

mod action_tag {
    pub const ID: u8 = 0x01;
    pub const KIND: u8 = 0x02;
    pub const BODY: u8 = 0x03;
    pub const TOOL: u8 = 0x04;
}

mod answer_tag {
    pub const STATUS: u8 = 0x01;
    pub const STEP: u8 = 0x02;
    pub const RESULT: u8 = 0x03;
    pub const RETRY_AFTER: u8 = 0x04;
}

fn put_field(bytes: &mut Vec<u8>, tag: u8, body: &[u8]) {
    let length = u32::try_from(body.len()).expect("an action field fits a u32");
    bytes.push(tag);
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(body);
}

// The magic, the form and every field around a full body or result fit the margin over the cap.
const _: () = assert!(
    ACTION_MAGIC.len()
        + FRAME_HEADER_BYTES
        + (4 * FIELD_HEADER_BYTES)
        + ACTION_ID_BYTES
        + 1
        + MAX_TOOL_NAME_BYTES
        <= super::MAX_ACTION_FRAME_BYTES - super::MAX_ACTION_BODY_BYTES
);
const _: () = assert!(
    ANSWER_MAGIC.len() + FRAME_HEADER_BYTES + (4 * FIELD_HEADER_BYTES) + 1 + 1 + 4
        <= super::ACTION_ANSWER_BYTES - super::MAX_RESULT_BYTES
);

/// Begin a frame with its magic, form and a placeholder body length.
fn open_frame(bytes: &mut Vec<u8>, magic: &[u8]) {
    bytes.extend_from_slice(magic);
    bytes.push(FORM);
    bytes.extend_from_slice(&[0u8; 4]);
}

/// Fill in the body length once the fields are written.
fn close_frame(bytes: &mut [u8], magic: &[u8]) {
    let body = bytes.len() - (magic.len() + FRAME_HEADER_BYTES);
    let length = u32::try_from(body).expect("an action frame fits a u32");
    let at = magic.len() + 1;
    bytes[at..at + 4].copy_from_slice(&length.to_be_bytes());
}

/// The frame's fields after its magic, form and body length, which must name exactly the rest.
fn open_fields<'a>(bytes: &'a [u8], magic: &[u8]) -> Result<&'a [u8], ActionError> {
    let rest = bytes
        .strip_prefix(magic)
        .ok_or_else(|| frame(FramingFault::Magic))?;
    let (&form, rest) = rest
        .split_first()
        .ok_or_else(|| frame(FramingFault::Truncated))?;
    if form != FORM {
        return Err(frame(FramingFault::Magic));
    }
    let Some((length, rest)) = rest.split_first_chunk::<4>() else {
        return Err(frame(FramingFault::Truncated));
    };
    let length = usize::try_from(u32::from_be_bytes(*length)).unwrap_or(usize::MAX);
    if rest.len() != length {
        return Err(frame(FramingFault::Truncated));
    }
    Ok(rest)
}

pub(super) fn encode_action(action: &Action) -> Vec<u8> {
    let body = action.body();
    let tool = action.tool_name();
    let capacity = ACTION_MAGIC.len()
        + FRAME_HEADER_BYTES
        + (3 * FIELD_HEADER_BYTES)
        + ACTION_ID_BYTES
        + 1
        + body.len()
        + tool.map_or(0, |name| FIELD_HEADER_BYTES + name.len());
    let mut bytes = Vec::with_capacity(capacity);
    open_frame(&mut bytes, ACTION_MAGIC);
    put_field(&mut bytes, action_tag::ID, action.id().as_bytes());
    put_field(&mut bytes, action_tag::KIND, &[action.kind().as_byte()]);
    put_field(&mut bytes, action_tag::BODY, body);
    if let Some(name) = tool {
        put_field(&mut bytes, action_tag::TOOL, name.as_bytes());
    }
    close_frame(&mut bytes, ACTION_MAGIC);
    bytes
}

pub(super) fn decode_action(bytes: &[u8]) -> Result<Action, ActionError> {
    let rest = open_fields(bytes, ACTION_MAGIC)?;
    let mut id = None;
    let mut kind = None;
    let mut body = None;
    let mut tool = None;
    for field in tlv::Fields::wide(rest) {
        let (tag, field) = field.map_err(field_error)?;
        match tag {
            action_tag::ID => {
                id = Some(ActionId::from_bytes(
                    tlv::id_of(tag, field).map_err(field_error)?,
                ));
            }
            action_tag::KIND => {
                let [byte] = field else {
                    return Err(field_fault(tag, "is not one byte"));
                };
                kind = Some(ActionKind::from_raw(*byte));
            }
            action_tag::BODY => {
                if field.len() > MAX_ACTION_BODY_BYTES {
                    return Err(field_fault(tag, "is longer than the body cap"));
                }
                body = Some(field.to_vec());
            }
            action_tag::TOOL => {
                if field.len() > MAX_TOOL_NAME_BYTES {
                    return Err(field_fault(tag, "is longer than the tool name cap"));
                }
                tool = Some(field.to_vec());
            }
            _ => return Err(field_fault(tag, "is not a field this build reads")),
        }
    }
    let id = id.ok_or_else(|| field_fault(action_tag::ID, "is missing"))?;
    let kind = kind.ok_or_else(|| field_fault(action_tag::KIND, "is missing"))?;
    let body = body.ok_or_else(|| field_fault(action_tag::BODY, "is missing"))?;
    let tool = match (kind, tool) {
        (ActionKind::TOOL, Some(raw)) => {
            let name = std::str::from_utf8(&raw)
                .map_err(|_| field_fault(action_tag::TOOL, "is not UTF-8"))?;
            check_name(name).map_err(|error| field_fault(action_tag::TOOL, &error.to_string()))?;
            Some(name.to_owned())
        }
        (ActionKind::TOOL, None) => {
            return Err(field_fault(action_tag::TOOL, "is missing from a tool call"));
        }
        (ActionKind::COMMAND, Some(_)) => {
            return Err(field_fault(action_tag::TOOL, "is not a command's field"));
        }
        // An unknown kind is answered `Unsupported`, so a name beside it is read past.
        _ => None,
    };
    Ok(Action {
        id,
        kind,
        body,
        tool,
    })
}

pub(super) fn encode_answer(answer: &ActionAnswer) -> Vec<u8> {
    let (status, step, result, delay) = match answer {
        ActionAnswer::Ran { result } => (1, None, Some(result.as_slice()), None),
        ActionAnswer::RanNotCarried => (2, None, None, None),
        ActionAnswer::AlreadyExecuted => (3, None, None, None),
        ActionAnswer::NotRun => (4, None, None, None),
        ActionAnswer::Refused { step } => (5, Some(step.as_byte()), None, None),
        ActionAnswer::NotReady => (6, None, None, None),
        ActionAnswer::Unsupported => (7, None, None, None),
        ActionAnswer::Unknown => (8, None, None, None),
        ActionAnswer::SlowDown { retry_after } => {
            let seconds = u32::try_from(retry_after.as_secs()).unwrap_or(u32::MAX);
            (9, None, None, Some(seconds.to_be_bytes()))
        }
        ActionAnswer::MemoryFull => (10, None, None, None),
        ActionAnswer::NotRecorded => (11, None, None, None),
        ActionAnswer::Busy => (12, None, None, None),
        ActionAnswer::Unreadable => (13, None, None, None),
        ActionAnswer::NoSuchTool => (14, None, None, None),
    };
    let mut bytes = Vec::with_capacity(
        ANSWER_MAGIC.len()
            + FRAME_HEADER_BYTES
            + (4 * FIELD_HEADER_BYTES)
            + result.map_or(0, <[u8]>::len)
            + 1
            + 1
            + 4,
    );
    open_frame(&mut bytes, ANSWER_MAGIC);
    put_field(&mut bytes, answer_tag::STATUS, &[status]);
    if let Some(step) = step {
        put_field(&mut bytes, answer_tag::STEP, &[step]);
    }
    if let Some(result) = result {
        put_field(&mut bytes, answer_tag::RESULT, result);
    }
    if let Some(delay) = delay {
        put_field(&mut bytes, answer_tag::RETRY_AFTER, &delay);
    }
    close_frame(&mut bytes, ANSWER_MAGIC);
    bytes
}

pub(super) fn decode_answer(bytes: &[u8]) -> Result<ActionAnswer, ActionError> {
    let rest = open_fields(bytes, ANSWER_MAGIC)?;
    let mut status = None;
    let mut step = None;
    let mut result = None;
    let mut retry_after = None;
    for field in tlv::Fields::wide(rest) {
        let (tag, field) = field.map_err(field_error)?;
        match tag {
            answer_tag::STATUS => {
                let [byte] = field else {
                    return Err(field_fault(tag, "is not one byte"));
                };
                status = Some(*byte);
            }
            answer_tag::STEP => {
                let [byte] = field else {
                    return Err(field_fault(tag, "is not one byte"));
                };
                step = Some(
                    Step::from_byte(*byte)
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
                let seconds: [u8; 4] = field
                    .try_into()
                    .map_err(|_| field_fault(tag, "is not four bytes"))?;
                retry_after = Some(Duration::from_secs(u64::from(u32::from_be_bytes(seconds))));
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
        }),
        6 => Ok(ActionAnswer::NotReady),
        7 => Ok(ActionAnswer::Unsupported),
        8 => Ok(ActionAnswer::Unknown),
        9 => Ok(ActionAnswer::SlowDown {
            retry_after: retry_after
                .ok_or_else(|| field_fault(answer_tag::RETRY_AFTER, "is missing"))?
                .clamp(MIN_THROTTLE_WAIT, ACTION_WINDOW),
        }),
        10 => Ok(ActionAnswer::MemoryFull),
        11 => Ok(ActionAnswer::NotRecorded),
        12 => Ok(ActionAnswer::Busy),
        13 => Ok(ActionAnswer::Unreadable),
        14 => Ok(ActionAnswer::NoSuchTool),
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
    frame(FramingFault::Field {
        tag: error.tag,
        detail: error.detail.to_owned(),
    })
}

fn field_fault(tag: u8, detail: &str) -> ActionError {
    frame(FramingFault::Field {
        tag,
        detail: detail.to_owned(),
    })
}
