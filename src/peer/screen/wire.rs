//! The four frames a screen view speaks, and the closed sets they carry.
//!
//! # The bytes
//!
//! Every frame is `magic`, one version byte, then a four-byte big-endian body length, then a body
//! of `[tag][len u16 big-endian][body]` fields — the framing a transfer's offer and answer use, and
//! for the same reason: a frame of picture follows the answer on the same stream, so a reader must
//! know where a frame ends. The one body that is not fields is a frame of picture: it is the
//! product's bytes, exactly as its capture produced them.
//!
//! A request is `mahbot-peer-screen`: `0x01` the largest frame the viewer will take, in bytes,
//! and `0x02` how often it wants one, in milliseconds. Both are required, and both are the
//! viewer's ask rather than the view's pace: the watched machine clamps them and says what it
//! applied in its answer.
//!
//! An answer is `mahbot-peer-screen-answer`: `0x01` the status (one byte), and the fields that
//! status needs — `0x02` and `0x03` the clamped size and interval with `allowed`, `0x04` the
//! delay in milliseconds with `too many starts`, `0x05` the step with `refused`. A refusal
//! carries no text: the class travels, and the watched machine's own words stay on it.
//!
//! One frame of picture is `mahbot-peer-frame`: the body is the product's bytes, exactly as its
//! capture produced them, and nothing here reads them.
//!
//! The word that ends a view is `mahbot-peer-screen-end`: `0x01` the reason (one byte), and
//! `0x02` the moment a withdrawal or an ending happened, in whole seconds. The viewer's own
//! stop is not a frame: it resets the stream, because a frame already begun is finished and a
//! reader cannot tell a frame from a frame in the middle of one.
//!
//! # Which direction each frame travels
//!
//! The request and the stop are the viewer's; the answer, every frame of picture and the end
//! are the watched machine's. Both directions are on one bidirectional stream, so the stream's
//! two halves never carry the same frame.
//!
//! Only the request opens a stream. The answer, the frames of picture and the end travel on the
//! stream the request opened, so a stream that began with one of those magics is not a stream this
//! build has anything to say on. The answer's magic and the end's begin with the request's, so the
//! request reader reads them as a request and refuses them on the version byte that follows; a
//! frame's opening does not share the request's and reaches the message layer, which answers as
//! much. What keeps that safe is not the magics but the side of the view that reads them: a reader
//! reads the magics its own side receives and treats everything else as unreadable, so the magic
//! alone never decides.
//!
//! # What a version means
//!
//! Version 1 is what this build writes, and the only one it reads: a header of any other version
//! is not a frame, so the stream is one this build does not speak. There is no older peer to
//! read — the crate is unreleased and its owner ruled compatibility out — and reading a version
//! this build does not know as if it were its own would guess at a layout nobody promised.
//! Within version 1 a field this build does not know is ignored, so a later field is added
//! without a new version. A missing required field is a frame this build cannot read, and so is
//! a body longer than the frame's cap, and so is a stream that ends before the body its header
//! states. A status or a reason this build does not know is not a guess: the viewer reports the
//! frame as unreadable, and the watched machine answers a request it cannot read as unreadable.

use std::time::Duration;

use crate::peer::record::Timestamp;
use crate::peer::{Step, tlv};

use super::Want;

/// The bytes a request opens with: what the inbox tells a view from a message, an action or a
/// transfer.
pub(crate) const REQUEST_MAGIC: &[u8] = b"mahbot-peer-screen";

/// The bytes an answer opens with.
pub(super) const ANSWER_MAGIC: &[u8] = b"mahbot-peer-screen-answer";

/// The bytes one frame of picture opens with.
pub(super) const FRAME_MAGIC: &[u8] = b"mahbot-peer-frame";

/// The bytes the word that ends a view opens with.
pub(super) const END_MAGIC: &[u8] = b"mahbot-peer-screen-end";

/// The most bytes one request, answer or end frame may have: a handful of small fields, with
/// room for the tags around them.
pub(super) const FRAME_CAP: usize = 128;

/// The longest magic a viewer reads before it knows which frame the watched machine sent.
///
/// A frame of picture states its version and length inside them, and the end's magic fills them
/// exactly.
pub(super) const MAGIC_BYTES: usize = END_MAGIC.len();

/// The bytes a header adds to its magic: one version byte and the body's length.
pub(super) const HEADER_BYTES: usize = 1 + 4;

/// The most bytes a frame's body may have, as the wire can state it.
const MAX_BODY: usize = super::MAX_FRAME_BYTES;

// The inbox recognises a request on a prefix of `stream::PREFIX_BYTES`; a magic the prefix
// cannot hold whole would make every request read as a message, and a viewer would learn
// "unreadable" for the whole vocabulary.
const _: () = assert!(REQUEST_MAGIC.len() < crate::peer::stream::PREFIX_BYTES);

// A reader of a view's stream reads `MAGIC_BYTES` before it knows which frame it has, so a frame
// of picture must state its version and length inside them: a longer magic would make every frame
// read as a stream this build does not speak.
const _: () = assert!(FRAME_MAGIC.len() + HEADER_BYTES <= MAGIC_BYTES);

/// The version this build writes.
const VERSION: u8 = 1;

/// The request's field tags.
mod request_tag {
    pub const BYTES: u8 = 0x01;
    pub const EVERY: u8 = 0x02;
}

/// The answer's field tags.
mod answer_tag {
    pub const STATUS: u8 = 0x01;
    pub const BYTES: u8 = 0x02;
    pub const EVERY: u8 = 0x03;
    pub const RETRY: u8 = 0x04;
    pub const STEP: u8 = 0x05;
}

/// The end's field tags.
mod end_tag {
    pub const REASON: u8 = 0x01;
    pub const AT: u8 = 0x02;
}

/// The answer's status bytes. The set is closed, and a byte this build does not know is
/// [`None`] rather than a guess.
mod status {
    pub const ALLOWED: u8 = 1;
    pub const REFUSED: u8 = 2;
    pub const NOT_SERVED: u8 = 3;
    pub const NO_SCREEN: u8 = 4;
    pub const LOCKED: u8 = 5;
    pub const NOT_PERMITTED: u8 = 6;
    pub const ALREADY_RUNNING: u8 = 7;
    pub const TOO_MANY_STARTS: u8 = 8;
    pub const UNAUTHORISED: u8 = 9;
    pub const UNREADABLE: u8 = 10;
    pub const FAILED: u8 = 11;
}

/// The end's reason bytes, closed for the reason the statuses are.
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

/// The watched machine's answer to a request, as the wire carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Answer {
    /// The view runs, at the size and interval the watched machine applied.
    Allowed { want: Want },
    /// The rights decision refused, at this step.
    Refused { step: Step },
    /// The machine has no capture supply.
    NotServed,
    /// The machine has no screen to capture.
    NoScreen,
    /// The screen is locked.
    Locked,
    /// The platform has refused capture.
    NotPermitted,
    /// A view is already running for this pair in this direction.
    AlreadyRunning,
    /// The pair started too many views in one window.
    TooManyStarts { retry_after: Duration },
    /// The view could not be authorised: the entry it must write first could not be made, or the
    /// record is not one this machine may decide from.
    Unauthorised,
    /// The request this machine received is not one it can read, so there is nothing to decide.
    Unreadable,
    /// This machine's screen supply panicked instead of answering whether it can capture, so there
    /// is no answer to give. The machine itself is not at fault.
    Failed,
}

/// Why the watched machine ended a view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum End {
    /// The watched machine's person stopped it.
    StoppedByWatch,
    /// The capture supply could not produce a frame, or panicked instead of answering.
    CaptureFailed,
    /// No picture this viewer would take was carried for the stall bound; `serve` is where the
    /// causes are decided.
    NoPicture,
    /// The right was withdrawn, at this moment.
    RightWithdrawn { at: Timestamp },
    /// The right's term passed, at this moment.
    RightEnded { at: Timestamp },
    /// The pair is bound to another assistant than the one the view was allowed under.
    Rebound,
    /// The record no longer supports the view; `screen_standing` is where the cases are decided.
    PairGone,
    /// The screen locked while the view ran.
    Locked,
    /// The screen went away while the view ran.
    NoScreen,
    /// The platform withdrew its permission while the view ran.
    NotPermitted,
    /// The record that authorises the view is not one this build may decide from.
    Unauthorised,
}

/// A request frame for `want`.
///
/// The size and the interval are the clamped values: a request states what the viewer will
/// take, and the watched machine lowers them no further than its own ceiling.
pub(super) fn request(want: Want) -> Vec<u8> {
    let mut body = Vec::new();
    put_u32(&mut body, request_tag::BYTES, size(want.bytes));
    put_u32(&mut body, request_tag::EVERY, millis(want.every));
    frame(REQUEST_MAGIC, &body)
}

/// The ask a request's body carries, or `None` when this build cannot read it.
pub(super) fn decode_request(body: &[u8]) -> Option<Want> {
    let mut bytes_asked = None;
    let mut every = None;
    for field in tlv::Fields::new(body) {
        let (tag, value) = field.ok()?;
        match tag {
            request_tag::BYTES => bytes_asked = u32_of(value),
            request_tag::EVERY => every = u32_of(value),
            _ => {}
        }
    }
    Some(Want {
        bytes: usize::try_from(bytes_asked?).ok()?,
        every: Duration::from_millis(u64::from(every?)),
    })
}

/// An answer frame for `answer`.
pub(super) fn answer(answer: &Answer) -> Vec<u8> {
    let mut body = Vec::new();
    let status = match answer {
        Answer::Allowed { want } => {
            put_u32(&mut body, answer_tag::BYTES, size(want.bytes));
            put_u32(&mut body, answer_tag::EVERY, millis(want.every));
            status::ALLOWED
        }
        Answer::Refused { step } => {
            tlv::put(&mut body, answer_tag::STEP, &[step_byte(*step)]).expect("a step is one byte");
            status::REFUSED
        }
        Answer::NotServed => status::NOT_SERVED,
        Answer::NoScreen => status::NO_SCREEN,
        Answer::Locked => status::LOCKED,
        Answer::NotPermitted => status::NOT_PERMITTED,
        Answer::AlreadyRunning => status::ALREADY_RUNNING,
        Answer::TooManyStarts { retry_after } => {
            put_u32(&mut body, answer_tag::RETRY, millis(*retry_after));
            status::TOO_MANY_STARTS
        }
        Answer::Unauthorised => status::UNAUTHORISED,
        Answer::Unreadable => status::UNREADABLE,
        Answer::Failed => status::FAILED,
    };
    tlv::put(&mut body, answer_tag::STATUS, &[status]).expect("a status is one byte");
    frame(ANSWER_MAGIC, &body)
}

/// The answer an answer frame's body carries, or `None` when this build cannot read it.
pub(super) fn decode_answer(body: &[u8]) -> Option<Answer> {
    let mut status = None;
    let mut bytes_allowed = None;
    let mut every = None;
    let mut retry = None;
    let mut step = None;
    for field in tlv::Fields::new(body) {
        let (tag, value) = field.ok()?;
        match tag {
            answer_tag::STATUS => status = one_byte(value),
            answer_tag::BYTES => bytes_allowed = u32_of(value),
            answer_tag::EVERY => every = u32_of(value),
            answer_tag::RETRY => retry = u32_of(value),
            answer_tag::STEP => step = step_of(one_byte(value)?),
            _ => {}
        }
    }
    Some(match status? {
        status::ALLOWED => Answer::Allowed {
            want: Want {
                bytes: usize::try_from(bytes_allowed?).ok()?,
                every: Duration::from_millis(u64::from(every?)),
            },
        },
        status::REFUSED => Answer::Refused { step: step? },
        status::NOT_SERVED => Answer::NotServed,
        status::NO_SCREEN => Answer::NoScreen,
        status::LOCKED => Answer::Locked,
        status::NOT_PERMITTED => Answer::NotPermitted,
        status::ALREADY_RUNNING => Answer::AlreadyRunning,
        status::TOO_MANY_STARTS => Answer::TooManyStarts {
            retry_after: Duration::from_millis(u64::from(retry?)),
        },
        status::UNAUTHORISED => Answer::Unauthorised,
        status::UNREADABLE => Answer::Unreadable,
        status::FAILED => Answer::Failed,
        _ => return None,
    })
}

/// An end frame for `end`.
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
    tlv::put(&mut body, end_tag::REASON, &[code]).expect("a reason is one byte");
    if let Some(at) = at {
        tlv::put(&mut body, end_tag::AT, &at.unix_seconds().to_be_bytes())
            .expect("a moment is eight bytes");
    }
    frame(END_MAGIC, &body)
}

/// The reason an end frame's body carries, or `None` when this build cannot read it.
pub(super) fn decode_end(body: &[u8]) -> Option<End> {
    let mut reason = None;
    let mut at = None;
    for field in tlv::Fields::new(body) {
        let (tag, value) = field.ok()?;
        match tag {
            end_tag::REASON => reason = one_byte(value),
            end_tag::AT => at = Some(Timestamp::from_unix_seconds(tlv::u64_of(tag, value).ok()?)),
            _ => {}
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

/// The header of one frame of picture, stating `length` body bytes follow it.
pub(super) fn frame_header(length: usize) -> Vec<u8> {
    header(FRAME_MAGIC, length)
}

/// The body length a header of `magic` states, or `None` when the bytes are not that header.
///
/// `header` must open with the magic and hold its five header bytes; it may carry the body after
/// them, which a decoder that read a whole frame hands it.
pub(super) fn body_length(header: &[u8], magic: &[u8]) -> Option<usize> {
    if !header.starts_with(magic) {
        return None;
    }
    let rest = header.get(magic.len()..)?;
    let (&version, length) = rest.split_first()?;
    if version != VERSION {
        return None;
    }
    let length = u32::from_be_bytes(<[u8; 4]>::try_from(length.get(..4)?).ok()?);
    let length = usize::try_from(length).ok()?;
    (length <= MAX_BODY).then_some(length)
}

/// One whole frame: `magic`, the version and the body's length, then `body`.
fn frame(magic: &[u8], body: &[u8]) -> Vec<u8> {
    let mut bytes = header(magic, body.len());
    bytes.extend_from_slice(body);
    bytes
}

/// The bytes that open a frame of `magic` and state that `length` bytes follow.
fn header(magic: &[u8], length: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(magic.len() + HEADER_BYTES);
    bytes.extend_from_slice(magic);
    bytes.push(VERSION);
    bytes.extend_from_slice(
        &u32::try_from(length)
            .expect("a frame's body is shorter than a u32")
            .to_be_bytes(),
    );
    bytes
}

/// One `u32` field.
fn put_u32(body: &mut Vec<u8>, tag: u8, value: u32) {
    tlv::put(body, tag, &value.to_be_bytes()).expect("a number is four bytes");
}

/// One `u32` field's value, or `None` when it is not four bytes.
fn u32_of(body: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(<[u8; 4]>::try_from(body).ok()?))
}

/// One one-byte field's value, or `None` when it is not one byte.
fn one_byte(body: &[u8]) -> Option<u8> {
    match body {
        [only] => Some(*only),
        _ => None,
    }
}

/// A clamped size as the wire states it.
fn size(bytes: usize) -> u32 {
    u32::try_from(bytes).expect("a view's size is bounded by the frame cap")
}

/// A clamped interval as the wire states it.
fn millis(every: Duration) -> u32 {
    u32::try_from(every.as_millis()).expect("a view's interval is bounded by the longest one")
}

/// The byte a step travels as.
fn step_byte(step: Step) -> u8 {
    match step {
        Step::Authenticate => 1,
        Step::Right => 2,
        Step::Floor => 3,
    }
}

/// The step a byte names, or `None` when this build does not know it.
fn step_of(byte: u8) -> Option<Step> {
    Some(match byte {
        1 => Step::Authenticate,
        2 => Step::Right,
        3 => Step::Floor,
        _ => return None,
    })
}
