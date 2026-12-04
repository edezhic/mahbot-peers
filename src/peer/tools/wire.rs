//! The two frames the tools layer speaks: one request for the catalogue, one answer.
//!
//! # The bytes
//!
//! A request is `mahbot-peer-tools`: the magic and one version byte, and nothing else this build
//! writes. An answer is `mahbot-peer-tools-answer`:
//! `0x01` the status (one byte), `0x02` the catalogue (only with a catalogue: its tools in
//! declaration order, each a `0x01` name field and its `0x02` description field, exactly as
//! [`Catalogue::encode`](crate::peer::tools::Catalogue) writes them), `0x03` the delay in whole
//! seconds (4, big-endian, only with a slow-down, read as clamped between
//! [`MIN_THROTTLE_WAIT`](crate::peer::MIN_THROTTLE_WAIT) and
//! [`LISTING_WINDOW`](crate::peer::LISTING_WINDOW)) and `0x04` the step that refused (one byte,
//! only with a refusal). A refusal carries no text: the step is the answer, and the receiver's
//! words stay on the receiver. The catalogue is the one text that crosses, and it crosses because
//! it is the answer.
//!
//! A [`Listing::NotReached`](crate::peer::tools::Listing::NotReached) is the caller's own answer
//! and has no wire form: this build writes no status for it. A request this build cannot read is
//! answered nothing — the receiver ends the stream, and the caller's own read answers "not
//! reached".
//!
//! The framing is the crate's: magic, one version byte, then `[tag][len u16 big-endian][body]`
//! fields. Version 1 is what this build writes; zero is not a frame and is refused; a version
//! above this build's is read as this version's prefix, and its unknown tags are ignored. A
//! known field with the wrong shape is a refusal, and an answer is read whole or not at all. A
//! known field of the answer that appears twice is read with the last occurrence winning, as the
//! binding's fact is; inside a catalogue's own body a name opens a tool and a second one is a
//! refusal, because a tool is one name and its description.
//!
//! What a frame's fault was is not reported: a request this build cannot read is answered
//! nothing, and an answer it cannot read is [`Listing::NotReached`], so no caller can see a
//! detail — the decoders answer whether they read the frame, and nothing more.

use std::time::Duration;

use crate::peer::MIN_THROTTLE_WAIT;
use crate::peer::refusal::Step;
use crate::peer::tlv;
use crate::peer::tools::{Catalogue, LISTING_WINDOW, Listing};

/// The bytes a listing request opens with, so the inbox can tell it from every other frame.
pub(crate) const LISTING_MAGIC: &[u8] = b"mahbot-peer-tools";

/// The bytes an answer opens with.
const ANSWER_MAGIC: &[u8] = b"mahbot-peer-tools-answer";

// The inbox recognises a request on a prefix of `stream::PREFIX_BYTES`; a magic the prefix cannot
// hold whole would make every request read as a message, and a listing would be answered as one.
const _: () = assert!(LISTING_MAGIC.len() < crate::peer::stream::PREFIX_BYTES);
const _: () = assert!(ANSWER_MAGIC.len() < crate::peer::stream::PREFIX_BYTES);

/// The answer's own bytes around a catalogue: its magic, its version, its status field and the
/// catalogue field's header.
const ANSWER_FRAMING_BYTES: usize = ANSWER_MAGIC.len() + 1 + 2 * tlv::HEADER_BYTES + 1;
// A catalogue at the bound is still returned whole, so its framing must fit the room the answer
// cap leaves above that bound.
const _: () = assert!(
    ANSWER_FRAMING_BYTES
        <= crate::peer::tools::LISTING_ANSWER_BYTES - crate::peer::tools::MAX_CATALOGUE_BYTES
);

/// The frame version this build writes. A higher version is read as this version's prefix.
const VERSION: u8 = 1;

/// An answer's field tags. Unknown tags are ignored.
mod answer_tag {
    pub const STATUS: u8 = 0x01;
    pub const CATALOGUE: u8 = 0x02;
    pub const RETRY_AFTER: u8 = 0x03;
    pub const STEP: u8 = 0x04;
}

/// The statuses an answer carries.
mod status {
    pub const CATALOGUE: u8 = 1;
    pub const NOT_READY: u8 = 2;
    pub const SLOW_DOWN: u8 = 3;
    pub const REFUSED: u8 = 4;
}

/// A request's bytes: the magic and the version, and nothing else this build writes.
pub(super) fn request() -> Vec<u8> {
    let mut bytes = Vec::with_capacity(LISTING_MAGIC.len() + 1);
    bytes.extend_from_slice(LISTING_MAGIC);
    bytes.push(VERSION);
    bytes
}

/// Whether one request's bytes are a frame this build reads. This build writes no field, so a
/// field after the version is read past.
pub(super) fn decodes_request(bytes: &[u8]) -> bool {
    let Some(rest) = strip(bytes, LISTING_MAGIC) else {
        return false;
    };
    tlv::Fields::new(rest).all(|field| field.is_ok())
}

/// The answer that carries `catalogue`, in declaration order.
pub(super) fn catalogue(catalogue: &Catalogue) -> Vec<u8> {
    let mut bytes = answer(status::CATALOGUE);
    tlv::put_short(&mut bytes, answer_tag::CATALOGUE, &catalogue.encode());
    bytes
}

/// The answer that says the pair has no name yet: neither this machine's binding nor the far
/// side's claim has arrived.
pub(super) fn not_ready() -> Vec<u8> {
    answer(status::NOT_READY)
}

/// The answer that asks the sender to wait `retry_after` before asking again.
pub(super) fn slow_down(retry_after: Duration) -> Vec<u8> {
    let mut bytes = answer(status::SLOW_DOWN);
    let seconds = u32::try_from(retry_after.as_secs()).unwrap_or(u32::MAX);
    tlv::put_short(&mut bytes, answer_tag::RETRY_AFTER, &seconds.to_be_bytes());
    bytes
}

/// The answer that refuses at `step`, and nothing else: the receiver's words stay there.
pub(super) fn refused(step: Step) -> Vec<u8> {
    let mut bytes = answer(status::REFUSED);
    tlv::put_short(&mut bytes, answer_tag::STEP, &[step.as_byte()]);
    bytes
}

/// One answer, from its bytes; `None` when they are not an answer this build reads.
pub(super) fn decode_listing(bytes: &[u8]) -> Option<Listing> {
    let mut status = None;
    let mut catalogue = None;
    let mut retry_after = None;
    let mut step = None;
    for field in tlv::Fields::new(strip(bytes, ANSWER_MAGIC)?) {
        let (tag, body) = field.ok()?;
        match tag {
            answer_tag::STATUS => {
                let [byte] = body else {
                    return None;
                };
                status = Some(*byte);
            }
            answer_tag::CATALOGUE => catalogue = Some(body),
            answer_tag::RETRY_AFTER => {
                let seconds: [u8; 4] = body.try_into().ok()?;
                retry_after = Some(u32::from_be_bytes(seconds));
            }
            answer_tag::STEP => {
                let [byte] = body else {
                    return None;
                };
                step = Some(Step::from_byte(*byte)?);
            }
            _ => {}
        }
    }
    Some(match status? {
        status::CATALOGUE => Listing::Catalogue(Catalogue::decode(catalogue?)?),
        status::NOT_READY => Listing::NotReady,
        status::SLOW_DOWN => Listing::SlowDown {
            retry_after: Duration::from_secs(u64::from(retry_after?))
                .clamp(MIN_THROTTLE_WAIT, LISTING_WINDOW),
        },
        status::REFUSED => Listing::Refused { step: step? },
        _ => return None,
    })
}

/// The bytes of one answer: the magic, the version and its status, with its fields to follow.
fn answer(status: u8) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(ANSWER_MAGIC.len() + 8);
    bytes.extend_from_slice(ANSWER_MAGIC);
    bytes.push(VERSION);
    tlv::put_short(&mut bytes, answer_tag::STATUS, &[status]);
    bytes
}

/// The bytes after `magic` and its version byte; `None` when the bytes do not open with both, or
/// open with version zero, which is not a frame.
fn strip<'a>(bytes: &'a [u8], magic: &[u8]) -> Option<&'a [u8]> {
    let rest = bytes.strip_prefix(magic)?;
    let (&version, rest) = rest.split_first()?;
    (version != 0).then_some(rest)
}
