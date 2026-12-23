//! Request `mahbot-peer-screen`, answer `mahbot-peer-screen-answer`, picture `mahbot-peer-frame`,
//! end `mahbot-peer-screen-end`.
//! Layout: magic, one form byte, body length u32 big-endian, then `[tag][len u16][body]`; a
//! picture's body is the capture's bytes, which nothing here reads.
//! Request tags `0x01` bytes, `0x02` every ms; answer `0x01` status, `0x02`/`0x03` size and
//! interval, `0x04` retry ms, `0x05` step, `0x06` view id; end `0x01` reason, `0x02` moment in
//! whole seconds.
//! Status 13 is refused by the product; only the request opens a stream; a tag, status or reason
//! this build does not write is refused.

use std::time::Duration;

use crate::peer::FORM;
use crate::peer::record::Timestamp;
use crate::peer::{MIN_THROTTLE_WAIT, Step, tlv};

use super::{SCREEN_START_WINDOW, ViewId, Want};

/// What the inbox tells a view from a message, an action, a tool listing or a transfer.
pub(crate) const REQUEST_MAGIC: &[u8] = b"mahbot-peer-screen";

pub(super) const ANSWER_MAGIC: &[u8] = b"mahbot-peer-screen-answer";

pub(super) const FRAME_MAGIC: &[u8] = b"mahbot-peer-frame";

pub(super) const END_MAGIC: &[u8] = b"mahbot-peer-screen-end";

/// The most bytes one request, answer or end frame may have: a handful of small fields and tags.
pub(super) const FRAME_CAP: usize = 128;

/// The longest magic a viewer reads before it knows which frame it has; the end's fills it exactly.
pub(super) const MAGIC_BYTES: usize = END_MAGIC.len();

pub(super) const HEADER_BYTES: usize = 1 + 4;

const MAX_BODY: usize = super::MAX_FRAME_BYTES;

// A request's magic must fit whole in the `stream::PREFIX_BYTES` prefix the inbox reads.
const _: () = assert!(REQUEST_MAGIC.len() < crate::peer::stream::PREFIX_BYTES);

// A picture's magic plus header must fit `MAGIC_BYTES`, the prefix a reader takes to tell frames.
const _: () = assert!(FRAME_MAGIC.len() + HEADER_BYTES <= MAGIC_BYTES);

mod request_tag {
    pub const BYTES: u8 = 0x01;
    pub const EVERY: u8 = 0x02;
}

mod answer_tag {
    pub const STATUS: u8 = 0x01;
    pub const BYTES: u8 = 0x02;
    pub const EVERY: u8 = 0x03;
    pub const RETRY: u8 = 0x04;
    pub const STEP: u8 = 0x05;
    pub const VIEW: u8 = 0x06;
}

mod end_tag {
    pub const REASON: u8 = 0x01;
    pub const AT: u8 = 0x02;
}

/// Closed set. 3 is retired — a machine with no capture answers `NO_SCREEN` — and 7 is retired
/// with the removed already-running answer; neither may be reused: a number's meaning never
/// changes inside this format.
mod status {
    pub const ALLOWED: u8 = 1;
    pub const REFUSED: u8 = 2;
    pub const NO_SCREEN: u8 = 4;
    pub const LOCKED: u8 = 5;
    pub const NOT_PERMITTED: u8 = 6;
    pub const TOO_MANY_STARTS: u8 = 8;
    pub const UNAUTHORISED: u8 = 9;
    pub const UNREADABLE: u8 = 10;
    pub const FAILED: u8 = 11;
    pub const TOO_MANY_VIEWS: u8 = 12;
    pub const PRODUCT_REFUSED: u8 = 13;
}

/// Closed, for the reason the statuses are.
mod reason {
    pub const STOPPED_BY_WATCH: u8 = 1;
    pub const CAPTURE_FAILED: u8 = 2;
    pub const NO_PICTURE: u8 = 3;
    pub const RIGHT_WITHDRAWN: u8 = 4;
    pub const RIGHT_ENDED: u8 = 5;
    pub const REBOUND: u8 = 6;
    pub const PAIR_GONE: u8 = 7;
    pub const LOCKED: u8 = 8;
    pub const NO_SCREEN: u8 = 9;
    pub const NOT_PERMITTED: u8 = 10;
    pub const UNAUTHORISED: u8 = 11;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Answer {
    Allowed {
        want: Want,
        view: ViewId,
    },
    Refused {
        step: Step,
    },
    RefusedByProduct,
    NoScreen,
    Locked,
    NotPermitted,
    TooManyStarts {
        retry_after: Duration,
    },
    TooManyViews,
    /// The entry the view must write first could not be made, or the record is not decidable.
    Unauthorised,
    Unreadable,
    /// The screen supply panicked instead of answering; the machine itself is not at fault.
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum End {
    StoppedByWatch,
    CaptureFailed,
    /// No picture this viewer would take was carried for the stall bound.
    NoPicture,
    RightWithdrawn {
        at: Timestamp,
    },
    RightEnded {
        at: Timestamp,
    },
    Rebound,
    /// The record no longer supports the view.
    PairGone,
    Locked,
    NoScreen,
    NotPermitted,
    Unauthorised,
}

/// The size and the interval are the clamped values; the watched machine lowers them no further.
pub(super) fn request(want: Want) -> Vec<u8> {
    let mut body = Vec::new();
    put_u32(&mut body, request_tag::BYTES, size(want.bytes()));
    put_u32(&mut body, request_tag::EVERY, millis(want.every()));
    frame(REQUEST_MAGIC, &body)
}

pub(super) fn decode_request(body: &[u8]) -> Option<Want> {
    let mut bytes_asked = None;
    let mut every = None;
    for field in tlv::Fields::new(body) {
        let (tag, value) = field.ok()?;
        match tag {
            request_tag::BYTES => bytes_asked = u32_of(value),
            request_tag::EVERY => every = u32_of(value),
            _ => return None,
        }
    }
    Some(Want::new(
        usize::try_from(bytes_asked?).ok()?,
        Duration::from_millis(u64::from(every?)),
    ))
}

pub(super) fn answer(answer: &Answer) -> Vec<u8> {
    let mut body = Vec::new();
    let status = match answer {
        Answer::Allowed { want, view } => {
            put_u32(&mut body, answer_tag::BYTES, size(want.bytes()));
            put_u32(&mut body, answer_tag::EVERY, millis(want.every()));
            tlv::put_short(&mut body, answer_tag::VIEW, &view.as_bytes()[..]);
            status::ALLOWED
        }
        Answer::Refused { step } => {
            tlv::put_short(&mut body, answer_tag::STEP, &[step.as_byte()]);
            status::REFUSED
        }
        Answer::NoScreen => status::NO_SCREEN,
        Answer::Locked => status::LOCKED,
        Answer::NotPermitted => status::NOT_PERMITTED,
        Answer::TooManyStarts { retry_after } => {
            put_u32(&mut body, answer_tag::RETRY, millis(*retry_after));
            status::TOO_MANY_STARTS
        }
        Answer::TooManyViews => status::TOO_MANY_VIEWS,
        Answer::RefusedByProduct => status::PRODUCT_REFUSED,
        Answer::Unauthorised => status::UNAUTHORISED,
        Answer::Unreadable => status::UNREADABLE,
        Answer::Failed => status::FAILED,
    };
    tlv::put_short(&mut body, answer_tag::STATUS, &[status]);
    frame(ANSWER_MAGIC, &body)
}

pub(super) fn decode_answer(body: &[u8]) -> Option<Answer> {
    let mut status = None;
    let mut bytes_allowed = None;
    let mut every = None;
    let mut retry = None;
    let mut step = None;
    let mut view = None;
    for field in tlv::Fields::new(body) {
        let (tag, value) = field.ok()?;
        match tag {
            answer_tag::STATUS => status = one_byte(value),
            answer_tag::BYTES => bytes_allowed = u32_of(value),
            answer_tag::EVERY => every = u32_of(value),
            answer_tag::RETRY => retry = u32_of(value),
            answer_tag::STEP => step = Step::from_byte(one_byte(value)?),
            answer_tag::VIEW => view = Some(ViewId(value.try_into().ok()?)),
            _ => return None,
        }
    }
    Some(match status? {
        status::ALLOWED => Answer::Allowed {
            want: Want::new(
                usize::try_from(bytes_allowed?).ok()?,
                Duration::from_millis(u64::from(every?)),
            ),
            view: view?,
        },
        status::REFUSED => Answer::Refused { step: step? },
        status::NO_SCREEN => Answer::NoScreen,
        status::LOCKED => Answer::Locked,
        status::NOT_PERMITTED => Answer::NotPermitted,
        status::TOO_MANY_STARTS => Answer::TooManyStarts {
            retry_after: Duration::from_millis(u64::from(retry?))
                .clamp(MIN_THROTTLE_WAIT, SCREEN_START_WINDOW),
        },
        status::TOO_MANY_VIEWS => Answer::TooManyViews,
        status::PRODUCT_REFUSED => Answer::RefusedByProduct,
        status::UNAUTHORISED => Answer::Unauthorised,
        status::UNREADABLE => Answer::Unreadable,
        status::FAILED => Answer::Failed,
        _ => return None,
    })
}

pub(super) fn end(end: &End) -> Vec<u8> {
    let mut body = Vec::new();
    let (code, at) = match end {
        End::StoppedByWatch => (reason::STOPPED_BY_WATCH, None),
        End::CaptureFailed => (reason::CAPTURE_FAILED, None),
        End::NoPicture => (reason::NO_PICTURE, None),
        End::RightWithdrawn { at } => (reason::RIGHT_WITHDRAWN, Some(*at)),
        End::RightEnded { at } => (reason::RIGHT_ENDED, Some(*at)),
        End::Rebound => (reason::REBOUND, None),
        End::PairGone => (reason::PAIR_GONE, None),
        End::Locked => (reason::LOCKED, None),
        End::NoScreen => (reason::NO_SCREEN, None),
        End::NotPermitted => (reason::NOT_PERMITTED, None),
        End::Unauthorised => (reason::UNAUTHORISED, None),
    };
    tlv::put_short(&mut body, end_tag::REASON, &[code]);
    if let Some(at) = at {
        tlv::put_short(&mut body, end_tag::AT, &at.unix_seconds().to_be_bytes());
    }
    frame(END_MAGIC, &body)
}

pub(super) fn decode_end(body: &[u8]) -> Option<End> {
    let mut reason = None;
    let mut at = None;
    for field in tlv::Fields::new(body) {
        let (tag, value) = field.ok()?;
        match tag {
            end_tag::REASON => reason = one_byte(value),
            end_tag::AT => at = Some(Timestamp::from_unix_seconds(tlv::u64_of(tag, value).ok()?)),
            _ => return None,
        }
    }
    Some(match reason? {
        reason::STOPPED_BY_WATCH => End::StoppedByWatch,
        reason::CAPTURE_FAILED => End::CaptureFailed,
        reason::NO_PICTURE => End::NoPicture,
        reason::RIGHT_WITHDRAWN => End::RightWithdrawn { at: at? },
        reason::RIGHT_ENDED => End::RightEnded { at: at? },
        reason::REBOUND => End::Rebound,
        reason::PAIR_GONE => End::PairGone,
        reason::LOCKED => End::Locked,
        reason::NO_SCREEN => End::NoScreen,
        reason::NOT_PERMITTED => End::NotPermitted,
        reason::UNAUTHORISED => End::Unauthorised,
        _ => return None,
    })
}

pub(super) fn frame_header(length: usize) -> Vec<u8> {
    header(FRAME_MAGIC, length)
}

/// `header` must open with `magic` and hold its five header bytes; the body may follow them.
pub(super) fn body_length(header: &[u8], magic: &[u8]) -> Option<usize> {
    if !header.starts_with(magic) {
        return None;
    }
    let rest = header.get(magic.len()..)?;
    let (&form, length) = rest.split_first()?;
    if form != FORM {
        return None;
    }
    let length = u32::from_be_bytes(<[u8; 4]>::try_from(length.get(..4)?).ok()?);
    let length = usize::try_from(length).ok()?;
    (length <= MAX_BODY).then_some(length)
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
            .expect("a frame's body is shorter than a u32")
            .to_be_bytes(),
    );
    bytes
}

fn put_u32(body: &mut Vec<u8>, tag: u8, value: u32) {
    tlv::put_short(body, tag, &value.to_be_bytes());
}

fn u32_of(body: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(<[u8; 4]>::try_from(body).ok()?))
}

fn one_byte(body: &[u8]) -> Option<u8> {
    match body {
        [only] => Some(*only),
        _ => None,
    }
}

fn size(bytes: usize) -> u32 {
    u32::try_from(bytes).expect("a view's size is bounded by the frame cap")
}

fn millis(every: Duration) -> u32 {
    u32::try_from(every.as_millis()).expect("a view's interval is bounded by the longest one")
}
