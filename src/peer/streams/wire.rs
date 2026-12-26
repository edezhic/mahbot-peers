//! Request `mahbot-peer-byte-stream`, answer `mahbot-peer-stream-answer`.
//! Layout: magic, one form byte, body length u32 big-endian, then `[tag][len u16][body]`.
//! Request tag `0x01` right name (`[len u16][bytes]`); answer tags `0x01` status (1 allowed,
//! 2 refused, 3 slow down, 4 malformed, 5 unauthorised, 6 refused by the product, 7 too many live
//! streams), `0x02` step, `0x03` retry seconds, `0x04` retry (a refusal carries both `0x02` step
//! and `0x04` retry, and an unauthorised answer carries `0x04`).
//! Only the request opens a stream; a tag or status this build does not write is refused.

use std::time::Duration;

use crate::peer::MIN_THROTTLE_WAIT;
use crate::peer::access::{MAX_RIGHT_NAME_BYTES, RightName};
use crate::peer::refusal::Step;
use crate::peer::tlv;
use crate::retry::Retry;

use super::STREAM_THROTTLE_CAP;

/// What the inbox tells a byte stream from a message, an action or a folder request.
pub(crate) const REQUEST_MAGIC: &[u8] = b"mahbot-peer-byte-stream";

/// The answer's magic is distinct from the request's; the requester reads it on its own stream,
/// while the inbox dispatches only on request magics.
pub(super) const ANSWER_MAGIC: &[u8] = b"mahbot-peer-stream-answer";

/// The most bytes one request or answer frame may have: a handful of small fields and tags.
pub(super) const FRAME_CAP: usize = 128;

/// The most bytes a whole request may occupy: its magic and header, the field, and one bounded
/// right name.
pub(super) const REQUEST_CAP: usize = REQUEST_MAGIC.len()
    + crate::peer::stream::FRAME_HEADER_BYTES
    + tlv::HEADER_BYTES
    + 2
    + MAX_RIGHT_NAME_BYTES;

const _: () = assert!(REQUEST_MAGIC.len() < crate::peer::stream::PREFIX_BYTES);
const _: () = assert!(ANSWER_MAGIC.len() < crate::peer::stream::PREFIX_BYTES);
const _: () = assert!(
    REQUEST_CAP - REQUEST_MAGIC.len() - crate::peer::stream::FRAME_HEADER_BYTES <= FRAME_CAP
);
// A request is at least as long as the prefix the inbox reads, so the inbox never waits for the
// stream to end to decide whose frame it is.
const _: () = assert!(
    REQUEST_MAGIC.len() + crate::peer::stream::FRAME_HEADER_BYTES + tlv::HEADER_BYTES + 2 + 1
        >= crate::peer::stream::PREFIX_BYTES
);

mod request_tag {
    pub const RIGHT: u8 = 0x01;
}

mod answer_tag {
    pub const STATUS: u8 = 0x01;
    pub const STEP: u8 = 0x02;
    pub const RETRY_AFTER: u8 = 0x03;
    pub const RETRY: u8 = 0x04;
}

/// Closed set: a status this build does not write is refused, never guessed.
mod status {
    pub const ALLOWED: u8 = 1;
    pub const REFUSED: u8 = 2;
    pub const SLOW_DOWN: u8 = 3;
    pub const MALFORMED: u8 = 4;
    pub const UNAUTHORISED: u8 = 5;
    pub const PRODUCT_REFUSED: u8 = 6;
    pub const TOO_MANY_STREAMS: u8 = 7;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Answer {
    Allowed,
    Refused { step: Step, retry: Retry },
    SlowDown { retry_after: Duration },
    Malformed,
    Unauthorised { retry: Retry },
    RefusedByProduct,
    TooManyStreams,
}

pub(super) fn encode_request(right: &RightName) -> Vec<u8> {
    let mut name = Vec::new();
    right.encode_into(&mut name);
    let mut body = Vec::new();
    tlv::put_short(&mut body, request_tag::RIGHT, &name);
    tlv::framed(REQUEST_MAGIC, &body)
}

/// One request from the whole frame bytes, or `None` when the frame is not one this build reads.
pub(super) fn decode_request(bytes: &[u8]) -> Option<RightName> {
    let body = frame_body(bytes, REQUEST_MAGIC)?;
    let mut right = None;
    let mut seen = tlv::Seen::default();
    for field in tlv::Fields::new(body) {
        let (tag, value) = field.ok()?;
        seen.once(tag)?;
        match tag {
            request_tag::RIGHT => {
                let (name, rest) = RightName::decode_from(value).ok()?;
                if !rest.is_empty() {
                    return None;
                }
                right = Some(name);
            }
            _ => return None,
        }
    }
    right
}

pub(super) fn encode_answer(answer: &Answer) -> Vec<u8> {
    let mut body = Vec::new();
    let status = match answer {
        Answer::Allowed => status::ALLOWED,
        Answer::Refused { step, retry } => {
            tlv::put_short(&mut body, answer_tag::STEP, &[step.as_byte()]);
            tlv::put_short(&mut body, answer_tag::RETRY, &retry.wire_bytes());
            status::REFUSED
        }
        Answer::SlowDown { retry_after } => {
            let seconds = u32::try_from(retry_after.as_secs()).unwrap_or(u32::MAX);
            tlv::put_short(&mut body, answer_tag::RETRY_AFTER, &seconds.to_be_bytes());
            status::SLOW_DOWN
        }
        Answer::Malformed => status::MALFORMED,
        Answer::Unauthorised { retry } => {
            tlv::put_short(&mut body, answer_tag::RETRY, &retry.wire_bytes());
            status::UNAUTHORISED
        }
        Answer::RefusedByProduct => status::PRODUCT_REFUSED,
        Answer::TooManyStreams => status::TOO_MANY_STREAMS,
    };
    tlv::put_short(&mut body, answer_tag::STATUS, &[status]);
    tlv::framed(ANSWER_MAGIC, &body)
}

/// One answer from the whole frame bytes, or `None` when the frame is not one this build reads.
pub(super) fn decode_answer(bytes: &[u8]) -> Option<Answer> {
    let body = frame_body(bytes, ANSWER_MAGIC)?;
    let mut status = None;
    let mut step = None;
    let mut retry = None;
    let mut retry_kind = None;
    let mut seen = tlv::Seen::default();
    for field in tlv::Fields::new(body) {
        let (tag, value) = field.ok()?;
        seen.once(tag)?;
        match tag {
            answer_tag::STATUS => status = tlv::one_byte(value),
            answer_tag::STEP => step = Some(Step::from_byte(tlv::one_byte(value)?)?),
            answer_tag::RETRY_AFTER => retry = Some(tlv::duration_of(tag, value).ok()?),
            answer_tag::RETRY => retry_kind = Some(Retry::from_wire(value)?),
            _ => return None,
        }
    }
    Some(match status? {
        status::ALLOWED => Answer::Allowed,
        status::REFUSED => Answer::Refused {
            step: step?,
            retry: retry_kind?,
        },
        status::SLOW_DOWN => Answer::SlowDown {
            retry_after: retry?.clamp(MIN_THROTTLE_WAIT, STREAM_THROTTLE_CAP),
        },
        status::MALFORMED => Answer::Malformed,
        status::UNAUTHORISED => Answer::Unauthorised { retry: retry_kind? },
        status::PRODUCT_REFUSED => Answer::RefusedByProduct,
        status::TOO_MANY_STREAMS => Answer::TooManyStreams,
        _ => return None,
    })
}

fn frame_body<'a>(bytes: &'a [u8], magic: &[u8]) -> Option<&'a [u8]> {
    let body = tlv::open_fields(bytes, magic).ok()?;
    (body.len() <= FRAME_CAP).then_some(body)
}
