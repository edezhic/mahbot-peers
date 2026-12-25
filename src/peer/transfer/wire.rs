//! Offer `mahbot-peer-transfer`, answer `mahbot-peer-transfer-answer`.
//! Layout: magic, one form byte, body length u32 big-endian, then `[tag][len u16][body]` fields.
//! Offer tags: `0x01` name, `0x02` length, `0x03` SHA-256 digest, all three required.
//! Answer tags: `0x01` status, `0x02` offset, `0x03` delay in whole seconds, `0x04` the `Step`
//! byte for a refusal or which limit for a `limit` status, `0x05` retry (a refusal carries both
//! `0x04` step and `0x05` retry, and an unrecorded answer carries `0x05`); status 14 is refused by
//! the product.
//! A status or tag this build does not write is refused, never guessed.
//! A `running` answer is the first frame on a stream, or one that follows a `resume`.

use crate::peer::refusal::Step;
use crate::peer::stream::FRAME_HEADER_BYTES;
use crate::peer::tlv;
use crate::peer::transfer::{Digest, TransferAnswer, TransferLimit, TransferName};
use crate::retry::Retry;

/// The most bytes one offer frame may have: a name at its bound, a length, a digest, their tags.
pub(super) const OFFER_CAP: usize = 512;

/// The most bytes one answer frame may have.
pub(super) const ANSWER_CAP: usize = 256;

/// What the inbox tells a transfer from a message.
pub(crate) const OFFER_MAGIC: &[u8] = b"mahbot-peer-transfer";

pub(super) const ANSWER_MAGIC: &[u8] = b"mahbot-peer-transfer-answer";

// An answer's magic must fit whole in the `stream::PREFIX_BYTES` prefix the inbox reads.
const _: () = assert!(ANSWER_MAGIC.len() < crate::peer::stream::PREFIX_BYTES);

pub(super) const HEADER_BYTES: usize = OFFER_MAGIC.len() + FRAME_HEADER_BYTES;

pub(super) const ANSWER_HEADER_BYTES: usize = ANSWER_MAGIC.len() + FRAME_HEADER_BYTES;

mod offer_tag {
    pub const NAME: u8 = 0x01;
    pub const LENGTH: u8 = 0x02;
    pub const DIGEST: u8 = 0x03;
}

mod answer_tag {
    pub const STATUS: u8 = 0x01;
    pub const OFFSET: u8 = 0x02;
    pub const RETRY_AFTER: u8 = 0x03;
    pub const WHICH: u8 = 0x04;
    pub const RETRY: u8 = 0x05;
}

/// The status bytes this build writes and reads; a byte outside this list is not an answer.
mod status {
    pub const ALREADY_COMPLETE: u8 = 1;
    pub const RUNNING: u8 = 2;
    pub const REFUSED: u8 = 3;
    pub const NOT_RECORDED: u8 = 4;
    pub const LIMIT: u8 = 5;
    pub const CONFLICT: u8 = 6;
    pub const DIGEST_MISMATCH: u8 = 7;
    pub const STORE_FAILED: u8 = 8;
    pub const STOPPED: u8 = 9;
    pub const RESUME: u8 = 10;
    pub const COMPLETE: u8 = 11;
    pub const MALFORMED: u8 = 12;
    pub const TOO_LARGE: u8 = 13;
    pub const PRODUCT_REFUSED: u8 = 14;
}

pub(super) struct Offer {
    pub name: TransferName,
    pub length: u64,
    pub digest: Digest,
}

pub(super) fn encode_offer(name: &TransferName, length: u64, digest: &Digest) -> Vec<u8> {
    let mut body = Vec::with_capacity(64);
    tlv::put_short(&mut body, offer_tag::NAME, name.as_bytes());
    tlv::put_short(&mut body, offer_tag::LENGTH, &length.to_be_bytes());
    tlv::put_short(&mut body, offer_tag::DIGEST, digest.as_bytes());
    tlv::framed(OFFER_MAGIC, &body)
}

/// The name goes through [`TransferName::new`] first, so a separator, a drive designator, a
/// control character, `.` or `..` is `malformed` before the name is used.
pub(super) fn decode_offer(bytes: &[u8]) -> Option<Offer> {
    let body = tlv::open_fields(bytes, OFFER_MAGIC).ok()?;
    let mut name = None;
    let mut length = None;
    let mut digest = None;
    for field in tlv::Fields::new(body) {
        let (tag, body) = field.ok()?;
        match tag {
            offer_tag::NAME => {
                name = Some(TransferName::new(std::str::from_utf8(body).ok()?).ok()?);
            }
            offer_tag::LENGTH => length = Some(tlv::u64_of(tag, body).ok()?),
            offer_tag::DIGEST => digest = Some(Digest::from_slice(body)?),
            _ => return None,
        }
    }
    Some(Offer {
        name: name?,
        length: length?,
        digest: digest?,
    })
}

pub(super) fn encode_answer(answer: &TransferAnswer) -> Vec<u8> {
    let mut body = Vec::with_capacity(24);
    let (status, offset, retry_after, which, retry) = match answer {
        TransferAnswer::AlreadyComplete => (status::ALREADY_COMPLETE, None, None, None, None),
        TransferAnswer::Running { have } => (status::RUNNING, Some(*have), None, None, None),
        TransferAnswer::Refused { step, retry } => (
            status::REFUSED,
            None,
            None,
            Some(step.as_byte()),
            Some(*retry),
        ),
        TransferAnswer::NotRecorded { retry } => {
            (status::NOT_RECORDED, None, None, None, Some(*retry))
        }
        TransferAnswer::Limit { which, retry_after } => (
            status::LIMIT,
            None,
            retry_after.map(|after| after.as_secs()),
            Some(limit_byte(*which)),
            None,
        ),
        TransferAnswer::Conflict => (status::CONFLICT, None, None, None, None),
        TransferAnswer::DigestMismatch => (status::DIGEST_MISMATCH, None, None, None, None),
        TransferAnswer::StoreFailed => (status::STORE_FAILED, None, None, None, None),
        TransferAnswer::Stopped => (status::STOPPED, None, None, None, None),
        TransferAnswer::Resume { have } => (status::RESUME, Some(*have), None, None, None),
        TransferAnswer::Complete => (status::COMPLETE, None, None, None, None),
        TransferAnswer::Malformed => (status::MALFORMED, None, None, None, None),
        TransferAnswer::TooLarge => (status::TOO_LARGE, None, None, None, None),
        TransferAnswer::RefusedByProduct => (status::PRODUCT_REFUSED, None, None, None, None),
    };
    tlv::put_short(&mut body, answer_tag::STATUS, &[status]);
    if let Some(offset) = offset {
        tlv::put_short(&mut body, answer_tag::OFFSET, &offset.to_be_bytes());
    }
    if let Some(which) = which {
        tlv::put_short(&mut body, answer_tag::WHICH, &[which]);
    }
    if let Some(after) = retry_after {
        let seconds = u32::try_from(after).unwrap_or(u32::MAX);
        tlv::put_short(&mut body, answer_tag::RETRY_AFTER, &seconds.to_be_bytes());
    }
    if let Some(retry) = retry {
        tlv::put_short(&mut body, answer_tag::RETRY, &retry.wire_bytes());
    }
    tlv::framed(ANSWER_MAGIC, &body)
}

pub(super) fn decode_answer(bytes: &[u8]) -> Option<TransferAnswer> {
    let body = tlv::open_fields(bytes, ANSWER_MAGIC).ok()?;
    let mut status = None;
    let mut offset = None;
    let mut retry_after = None;
    let mut which = None;
    let mut retry = None;
    for field in tlv::Fields::new(body) {
        let (tag, body) = field.ok()?;
        match tag {
            answer_tag::STATUS => status = Some(tlv::one_byte(body)?),
            answer_tag::OFFSET => offset = Some(tlv::u64_of(tag, body).ok()?),
            answer_tag::RETRY_AFTER => retry_after = Some(tlv::duration_of(tag, body).ok()?),
            answer_tag::WHICH => which = Some(tlv::one_byte(body)?),
            answer_tag::RETRY => retry = Some(Retry::from_wire(body)?),
            _ => return None,
        }
    }
    Some(match status? {
        status::ALREADY_COMPLETE => TransferAnswer::AlreadyComplete,
        status::RUNNING => TransferAnswer::Running { have: offset? },
        status::REFUSED => TransferAnswer::Refused {
            step: Step::from_byte(which?)?,
            retry: retry?,
        },
        status::NOT_RECORDED => TransferAnswer::NotRecorded { retry: retry? },
        status::LIMIT => {
            let which = limit_of(which?)?;
            // Only the two rates carry a delay; a count or a full place is terminal and drops it.
            TransferAnswer::Limit {
                which,
                retry_after: if which.throttles() { retry_after } else { None },
            }
        }
        status::CONFLICT => TransferAnswer::Conflict,
        status::DIGEST_MISMATCH => TransferAnswer::DigestMismatch,
        status::STORE_FAILED => TransferAnswer::StoreFailed,
        status::STOPPED => TransferAnswer::Stopped,
        status::RESUME => TransferAnswer::Resume { have: offset? },
        status::COMPLETE => TransferAnswer::Complete,
        status::MALFORMED => TransferAnswer::Malformed,
        status::TOO_LARGE => TransferAnswer::TooLarge,
        status::PRODUCT_REFUSED => TransferAnswer::RefusedByProduct,
        _ => return None,
    })
}

const fn limit_byte(which: TransferLimit) -> u8 {
    match which {
        TransferLimit::Transfers => 1,
        TransferLimit::Starts => 2,
        TransferLimit::Resumes => 3,
        TransferLimit::Unfinished => 4,
    }
}

fn limit_of(byte: u8) -> Option<TransferLimit> {
    match byte {
        1 => Some(TransferLimit::Transfers),
        2 => Some(TransferLimit::Starts),
        3 => Some(TransferLimit::Resumes),
        4 => Some(TransferLimit::Unfinished),
        _ => None,
    }
}
