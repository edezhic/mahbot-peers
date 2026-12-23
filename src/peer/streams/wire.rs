//! Request `mahbot-peer-byte-stream`, answer `mahbot-peer-stream-answer`.
//! Layout: magic, one form byte, body length u32 big-endian, then `[tag][len u16][body]`.
//! Request tag `0x01` capability (one byte); answer tags `0x01` status (1 allowed, 2 refused,
//! 3 slow down, 4 malformed, 5 unauthorised, 6 refused by the product), `0x02` step, `0x03`
//! retry seconds.
//! Only the request opens a stream; a tag or status this build does not write is refused.

use std::time::Duration;

use crate::peer::MIN_THROTTLE_WAIT;
use crate::peer::access::Capability;
use crate::peer::refusal::Step;
use crate::peer::tlv;

use super::STREAM_THROTTLE_CAP;

/// What the inbox tells a byte stream from a message, an action, a listing, a transfer or a view.
pub(crate) const REQUEST_MAGIC: &[u8] = b"mahbot-peer-byte-stream";

/// The answer's magic extends the request's on purpose, so the inbox never mistakes one for the
/// other.
pub(super) const ANSWER_MAGIC: &[u8] = b"mahbot-peer-stream-answer";

/// The most bytes one request or answer frame may have: a handful of small fields and tags.
pub(super) const FRAME_CAP: usize = 128;

// A request's magic and an answer's must fit whole in the `stream::PREFIX_BYTES` prefix the inbox
// reads.
const _: () = assert!(REQUEST_MAGIC.len() < crate::peer::stream::PREFIX_BYTES);
const _: () = assert!(ANSWER_MAGIC.len() < crate::peer::stream::PREFIX_BYTES);
// A whole request with one capability is exactly the prefix the inbox reads, so the inbox never
// waits for the stream to end to decide whose frame it is.
const _: () = assert!(
    REQUEST_MAGIC.len() + crate::peer::stream::FRAME_HEADER_BYTES + tlv::HEADER_BYTES + 1
        == crate::peer::stream::PREFIX_BYTES
);

mod request_tag {
    pub const CAPABILITY: u8 = 0x01;
}

mod answer_tag {
    pub const STATUS: u8 = 0x01;
    pub const STEP: u8 = 0x02;
    pub const RETRY_AFTER: u8 = 0x03;
}

/// Closed set: a status this build does not write is refused, never guessed.
mod status {
    pub const ALLOWED: u8 = 1;
    pub const REFUSED: u8 = 2;
    pub const SLOW_DOWN: u8 = 3;
    pub const MALFORMED: u8 = 4;
    pub const UNAUTHORISED: u8 = 5;
    pub const PRODUCT_REFUSED: u8 = 6;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Answer {
    Allowed,
    Refused { step: Step },
    SlowDown { retry_after: Duration },
    Malformed,
    Unauthorised,
    RefusedByProduct,
}

pub(super) fn encode_request(capability: Capability) -> Vec<u8> {
    let mut body = Vec::new();
    tlv::put_short(&mut body, request_tag::CAPABILITY, &[capability.as_byte()]);
    tlv::framed(REQUEST_MAGIC, &body)
}

/// One request from the whole frame bytes, or `None` when the frame is not one this build reads.
pub(super) fn decode_request(bytes: &[u8]) -> Option<Capability> {
    let body = frame_body(bytes, REQUEST_MAGIC)?;
    let mut capability = None;
    let mut seen = tlv::Seen::default();
    for field in tlv::Fields::new(body) {
        let (tag, value) = field.ok()?;
        if !seen.first(tag) {
            return None;
        }
        match tag {
            request_tag::CAPABILITY => {
                let [byte] = value else {
                    return None;
                };
                capability = Some(Capability::from_byte(*byte)?);
            }
            _ => return None,
        }
    }
    capability
}

pub(super) fn encode_answer(answer: &Answer) -> Vec<u8> {
    let mut body = Vec::new();
    let status = match answer {
        Answer::Allowed => status::ALLOWED,
        Answer::Refused { step } => {
            tlv::put_short(&mut body, answer_tag::STEP, &[step.as_byte()]);
            status::REFUSED
        }
        Answer::SlowDown { retry_after } => {
            let retry_after = (*retry_after).clamp(MIN_THROTTLE_WAIT, STREAM_THROTTLE_CAP);
            let seconds = u32::try_from(retry_after.as_secs()).unwrap_or(u32::MAX);
            tlv::put_short(&mut body, answer_tag::RETRY_AFTER, &seconds.to_be_bytes());
            status::SLOW_DOWN
        }
        Answer::Malformed => status::MALFORMED,
        Answer::Unauthorised => status::UNAUTHORISED,
        Answer::RefusedByProduct => status::PRODUCT_REFUSED,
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
    let mut seen = tlv::Seen::default();
    for field in tlv::Fields::new(body) {
        let (tag, value) = field.ok()?;
        if !seen.first(tag) {
            return None;
        }
        match tag {
            answer_tag::STATUS => status = tlv::one_byte(value),
            answer_tag::STEP => step = Some(Step::from_byte(tlv::one_byte(value)?)?),
            answer_tag::RETRY_AFTER => {
                let seconds = u32::from_be_bytes(<[u8; 4]>::try_from(value).ok()?);
                retry = Some(Duration::from_secs(u64::from(seconds)));
            }
            _ => return None,
        }
    }
    Some(match status? {
        status::ALLOWED => Answer::Allowed,
        status::REFUSED => Answer::Refused { step: step? },
        status::SLOW_DOWN => Answer::SlowDown {
            retry_after: retry?.clamp(MIN_THROTTLE_WAIT, STREAM_THROTTLE_CAP),
        },
        status::MALFORMED => Answer::Malformed,
        status::UNAUTHORISED => Answer::Unauthorised,
        status::PRODUCT_REFUSED => Answer::RefusedByProduct,
        _ => return None,
    })
}

fn frame_body<'a>(bytes: &'a [u8], magic: &[u8]) -> Option<&'a [u8]> {
    let body = tlv::open_fields(bytes, magic).ok()?;
    (body.len() <= FRAME_CAP).then_some(body)
}
