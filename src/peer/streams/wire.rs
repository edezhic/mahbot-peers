//! Request `mahbot-peer-byte-stream`, answer `mahbot-peer-stream-answer`.
//! Layout: magic, one form byte, body length u32 big-endian, then `[tag][len u16][body]`.
//! Request tag `0x01` capability (one byte); answer tags `0x01` status (1 allowed, 2 refused,
//! 3 slow down, 4 malformed, 5 unauthorised, 6 refused by the product), `0x02` step, `0x03`
//! retry seconds.
//! Only the request opens a stream; a tag or status this build does not write is refused.

use std::time::Duration;

use crate::peer::FORM;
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

/// The form byte and the body's length, after the magic.
pub(super) const HEADER_BYTES: usize = 1 + 4;

// A request's magic and an answer's must fit whole in the `stream::PREFIX_BYTES` prefix the inbox
// reads.
const _: () = assert!(REQUEST_MAGIC.len() < crate::peer::stream::PREFIX_BYTES);
const _: () = assert!(ANSWER_MAGIC.len() < crate::peer::stream::PREFIX_BYTES);
// A whole request with one capability is exactly the prefix the inbox reads, so the inbox never
// waits for the stream to end to decide whose frame it is.
const _: () = assert!(
    REQUEST_MAGIC.len() + HEADER_BYTES + tlv::HEADER_BYTES + 1 == crate::peer::stream::PREFIX_BYTES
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
    frame(REQUEST_MAGIC, &body)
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
    frame(ANSWER_MAGIC, &body)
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
            answer_tag::STATUS => status = one_byte(value),
            answer_tag::STEP => step = Some(Step::from_byte(one_byte(value)?)?),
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
    let rest = bytes.strip_prefix(magic)?;
    let (&form, rest) = rest.split_first()?;
    if form != FORM {
        return None;
    }
    let length = u32::from_be_bytes(<[u8; 4]>::try_from(rest.get(..4)?).ok()?);
    let length = usize::try_from(length).ok()?;
    if length > FRAME_CAP {
        return None;
    }
    let body = rest.get(4..)?;
    (body.len() == length).then_some(body)
}

fn frame(magic: &[u8], body: &[u8]) -> Vec<u8> {
    let mut bytes = header(magic, body.len());
    bytes.extend_from_slice(body);
    bytes
}

fn header(magic: &[u8], length: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(magic.len() + HEADER_BYTES);
    bytes.extend_from_slice(magic);
    bytes.push(FORM);
    bytes.extend_from_slice(
        &u32::try_from(length)
            .expect("a stream frame's body is shorter than a u32")
            .to_be_bytes(),
    );
    bytes
}

fn one_byte(body: &[u8]) -> Option<u8> {
    let [byte] = body else {
        return None;
    };
    Some(*byte)
}
