//! The two frames the tools layer speaks: one request for the catalogue, one answer.
//!
//! A request is `mahbot-peer-tools` and one form byte, nothing more. An answer is
//! `mahbot-peer-tools-answer`: `0x01` status (1 catalogue, 2 not ready, 3 slow-down, 4 refused,
//! 5 refused by the product, 6 unauthorised),
//! `0x02` the catalogue (each tool `0x01` name and `0x02` description, in declaration order),
//! `0x03` the delay in seconds, `0x04` the step and `0x05` the five-byte retry (a refusal or an
//! unauthorised answer carries it). Fields
//! are `[tag][len u16 big-endian][body]`; unknown tags are refused, at the answer's fields and
//! inside the catalogue's tool fields.

use std::time::Duration;

use crate::peer::FORM;
use crate::peer::MIN_THROTTLE_WAIT;
use crate::peer::refusal::Step;
use crate::peer::tlv;
use crate::peer::tools::{Catalogue, LISTING_WINDOW, Listing};
use crate::retry::Retry;

/// The bytes a listing request opens with, so the inbox can tell it from every other frame.
pub(crate) const LISTING_MAGIC: &[u8] = b"mahbot-peer-tools";

const ANSWER_MAGIC: &[u8] = b"mahbot-peer-tools-answer";

// The inbox recognises a request on a prefix of `stream::PREFIX_BYTES`, so the magic must fit it.
const _: () = assert!(LISTING_MAGIC.len() < crate::peer::stream::PREFIX_BYTES);
const _: () = assert!(ANSWER_MAGIC.len() < crate::peer::stream::PREFIX_BYTES);

// The magic, the form and the status, step and retry fields of a refusal, the largest non-catalogue
// answer.
const ANSWER_FRAMING_BYTES: usize = ANSWER_MAGIC.len() + 1 + 3 * tlv::HEADER_BYTES + 7;
const _: () = assert!(
    ANSWER_FRAMING_BYTES
        <= crate::peer::tools::LISTING_ANSWER_BYTES - crate::peer::tools::MAX_CATALOGUE_BYTES
);

mod answer_tag {
    pub const STATUS: u8 = 0x01;
    pub const CATALOGUE: u8 = 0x02;
    pub const RETRY_AFTER: u8 = 0x03;
    pub const STEP: u8 = 0x04;
    pub const RETRY: u8 = 0x05;
}

mod status {
    pub const CATALOGUE: u8 = 1;
    pub const NOT_READY: u8 = 2;
    pub const SLOW_DOWN: u8 = 3;
    pub const REFUSED: u8 = 4;
    pub const PRODUCT_REFUSED: u8 = 5;
    pub const UNAUTHORISED: u8 = 6;
}

pub(super) fn encode_request() -> Vec<u8> {
    let mut bytes = Vec::with_capacity(LISTING_MAGIC.len() + 1);
    bytes.extend_from_slice(LISTING_MAGIC);
    bytes.push(FORM);
    bytes
}

pub(super) fn is_request(bytes: &[u8]) -> bool {
    matches!(tlv::open_form(bytes, LISTING_MAGIC), Ok([]))
}

pub(super) fn catalogue(catalogue: &Catalogue) -> Vec<u8> {
    let mut bytes = answer(status::CATALOGUE);
    tlv::put_short(&mut bytes, answer_tag::CATALOGUE, &catalogue.encode());
    bytes
}

pub(super) fn not_ready() -> Vec<u8> {
    answer(status::NOT_READY)
}

pub(super) fn slow_down(retry_after: Duration) -> Vec<u8> {
    let mut bytes = answer(status::SLOW_DOWN);
    let seconds = u32::try_from(retry_after.as_secs()).unwrap_or(u32::MAX);
    tlv::put_short(&mut bytes, answer_tag::RETRY_AFTER, &seconds.to_be_bytes());
    bytes
}

pub(super) fn refused(step: Step, retry: Retry) -> Vec<u8> {
    let mut bytes = answer(status::REFUSED);
    tlv::put_short(&mut bytes, answer_tag::STEP, &[step.as_byte()]);
    tlv::put_short(&mut bytes, answer_tag::RETRY, &retry.wire_bytes());
    bytes
}

pub(super) fn product_refused() -> Vec<u8> {
    answer(status::PRODUCT_REFUSED)
}

pub(super) fn unauthorised(retry: Retry) -> Vec<u8> {
    let mut bytes = answer(status::UNAUTHORISED);
    tlv::put_short(&mut bytes, answer_tag::RETRY, &retry.wire_bytes());
    bytes
}

pub(super) fn decode_listing(bytes: &[u8]) -> Option<Listing> {
    let mut status = None;
    let mut catalogue = None;
    let mut retry_after = None;
    let mut step = None;
    let mut retry = None;
    for field in tlv::Fields::new(tlv::open_form(bytes, ANSWER_MAGIC).ok()?) {
        let (tag, body) = field.ok()?;
        match tag {
            answer_tag::STATUS => status = Some(tlv::one_byte(body)?),
            answer_tag::CATALOGUE => catalogue = Some(body),
            answer_tag::RETRY_AFTER => retry_after = Some(tlv::duration_of(tag, body).ok()?),
            answer_tag::STEP => step = Some(Step::from_byte(tlv::one_byte(body)?)?),
            answer_tag::RETRY => retry = Some(Retry::from_wire(body)?),
            _ => return None,
        }
    }
    Some(match status? {
        status::CATALOGUE => Listing::Catalogue(Catalogue::decode(catalogue?)?),
        status::NOT_READY => Listing::NotReady,
        status::SLOW_DOWN => Listing::SlowDown {
            retry_after: retry_after?.clamp(MIN_THROTTLE_WAIT, LISTING_WINDOW),
        },
        status::REFUSED => Listing::Refused {
            step: step?,
            retry: retry?,
        },
        status::PRODUCT_REFUSED => Listing::RefusedByProduct,
        status::UNAUTHORISED => Listing::Unauthorised { retry: retry? },
        _ => return None,
    })
}

fn answer(status: u8) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(ANSWER_MAGIC.len() + 8);
    bytes.extend_from_slice(ANSWER_MAGIC);
    bytes.push(FORM);
    tlv::put_short(&mut bytes, answer_tag::STATUS, &[status]);
    bytes
}
