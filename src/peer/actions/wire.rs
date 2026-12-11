//! The two frames the action layer speaks: one request and one answer.
//!
//! An action is `mahbot-peer-action`, one form byte, then `0x01` the identifier (16 bytes), `0x02`
//! the kind (1 command, 2 tool call), `0x03` the body and `0x04` the tool's name. An answer is
//! `mahbot-peer-action-answer`: `0x01` the status (1-14), `0x02` the step, `0x03` the result and
//! `0x04` the delay in seconds. Fields are `[tag][len u16 big-endian][body]`, unknown tags refused.

use std::time::Duration;

use crate::peer::FORM;
use crate::peer::FramingFault;
use crate::peer::MIN_THROTTLE_WAIT;
use crate::peer::actions::{
    ACTION_WINDOW, Action, ActionAnswer, ActionError, ActionId, ActionKind, MAX_ACTION_BODY_BYTES,
    MAX_RESULT_BYTES,
};
use crate::peer::rights::Step;
use crate::peer::tlv;
use crate::peer::tools::check_name;

pub(super) const ACTION_MAGIC: &[u8] = b"mahbot-peer-action";

const ANSWER_MAGIC: &[u8] = b"mahbot-peer-action-answer";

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

pub(super) fn encode_action(action: &Action) -> Vec<u8> {
    let body = action.body();
    let mut bytes = Vec::with_capacity(32 + body.len());
    bytes.extend_from_slice(ACTION_MAGIC);
    bytes.push(FORM);
    tlv::put_short(&mut bytes, action_tag::ID, action.id().as_bytes());
    tlv::put_short(&mut bytes, action_tag::KIND, &[action.kind().as_byte()]);
    tlv::put_short(&mut bytes, action_tag::BODY, body);
    if let Some(name) = action.tool_name() {
        tlv::put_short(&mut bytes, action_tag::TOOL, name.as_bytes());
    }
    bytes
}

pub(super) fn decode_action(bytes: &[u8]) -> Result<Action, ActionError> {
    let rest = bytes
        .strip_prefix(ACTION_MAGIC)
        .ok_or_else(|| frame(FramingFault::Magic))?;
    let (&form, rest) = rest
        .split_first()
        .ok_or_else(|| frame(FramingFault::Truncated))?;
    if form != FORM {
        return Err(frame(FramingFault::Magic));
    }
    let mut id = None;
    let mut kind = None;
    let mut body = None;
    let mut tool = None;
    for field in tlv::Fields::new(rest) {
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
            action_tag::TOOL => tool = Some(field.to_vec()),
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
    let mut bytes = Vec::with_capacity(32);
    bytes.extend_from_slice(ANSWER_MAGIC);
    bytes.push(FORM);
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
    tlv::put_short(&mut bytes, answer_tag::STATUS, &[status]);
    if let Some(step) = step {
        tlv::put_short(&mut bytes, answer_tag::STEP, &[step]);
    }
    if let Some(result) = result {
        tlv::put_short(&mut bytes, answer_tag::RESULT, result);
    }
    if let Some(delay) = delay {
        tlv::put_short(&mut bytes, answer_tag::RETRY_AFTER, &delay);
    }
    bytes
}

pub(super) fn decode_answer(bytes: &[u8]) -> Result<ActionAnswer, ActionError> {
    let rest = bytes
        .strip_prefix(ANSWER_MAGIC)
        .ok_or_else(|| frame(FramingFault::Magic))?;
    let (&form, rest) = rest
        .split_first()
        .ok_or_else(|| frame(FramingFault::Truncated))?;
    if form != FORM {
        return Err(frame(FramingFault::Magic));
    }
    let mut status = None;
    let mut step = None;
    let mut result = None;
    let mut retry_after = None;
    for field in tlv::Fields::new(rest) {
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

fn field_error(error: tlv::FieldError) -> ActionError {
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
