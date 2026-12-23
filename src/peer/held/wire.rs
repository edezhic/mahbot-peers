//! The projection's bytes and the push frame that carries it.
//!
//! A projection is `[seq u64][count u8]` then one entry per granted capability:
//! `[capability u8][status u8][remaining secs u64][assistant label]`, where a remaining of zero is
//! no remaining wait and a label is `[len u16][bytes]`. The exchange appends the projection after
//! the version and the binding fact; a push wraps it in `mahbot-peer-rights`, one form byte, the
//! four-byte body length and the projection.

use std::time::Duration;

use crate::peer::access::{Capability, Label};
use crate::peer::held::{HeldRight, HeldStatus, Projection};
use crate::peer::stream::{FRAME_HEADER_BYTES, PREFIX_BYTES};
use crate::peer::tlv;

/// The bytes a push opens with, so the inbox can tell it from every other frame.
pub(crate) const PUSH_MAGIC: &[u8] = b"mahbot-peer-rights";

const _: () = assert!(PUSH_MAGIC.len() < PREFIX_BYTES);

/// The most bytes one push frame may occupy.
pub(crate) const PUSH_FRAME_BYTES: usize =
    PUSH_MAGIC.len() + FRAME_HEADER_BYTES + crate::peer::held::MAX_PROJECTION_BYTES;

impl Projection {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&self.seq.to_be_bytes());
        bytes.push(u8::try_from(self.entries.len()).expect("five capabilities at most"));
        for entry in &self.entries {
            bytes.push(entry.capability.as_byte());
            bytes.push(entry.status.as_byte());
            let remaining = entry.remaining.map_or(0, |remaining| remaining.as_secs());
            bytes.extend_from_slice(&remaining.to_be_bytes());
            entry.assistant.encode_into(&mut bytes);
        }
        bytes
    }

    /// Refuses a body that does not name exactly one projection, so a frame's shape is fixed.
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let (seq, rest) = bytes.split_first_chunk::<8>()?;
        let seq = u64::from_be_bytes(*seq);
        let (&count, mut rest) = rest.split_first()?;
        let count = usize::from(count);
        if count > Capability::ALL.len() {
            return None;
        }
        let mut entries: Vec<HeldRight> = Vec::with_capacity(count);
        for _ in 0..count {
            let (&capability, after) = rest.split_first()?;
            let capability = Capability::from_byte(capability)?;
            if entries.iter().any(|entry| entry.capability == capability) {
                return None;
            }
            let (&status, after) = after.split_first()?;
            let status = HeldStatus::from_byte(status)?;
            let (remaining, after) = after.split_first_chunk::<8>()?;
            let seconds = u64::from_be_bytes(*remaining);
            let remaining = match status {
                HeldStatus::Live if seconds == 0 => None,
                HeldStatus::Live => Some(Duration::from_secs(seconds)),
                _ if seconds == 0 => None,
                _ => return None,
            };
            let (assistant, after) = Label::decode_from(after).ok()?;
            entries.push(HeldRight {
                assistant,
                capability,
                status,
                remaining,
            });
            rest = after;
        }
        if !rest.is_empty() {
            return None;
        }
        Some(Self {
            seq,
            entries,
            at: None,
        })
    }
}

pub(crate) fn encode_push(projection: &Projection) -> Vec<u8> {
    let mut bytes = Vec::new();
    tlv::open_frame(&mut bytes, PUSH_MAGIC);
    bytes.extend_from_slice(&projection.encode());
    tlv::close_frame(&mut bytes, PUSH_MAGIC);
    bytes
}

pub(crate) fn decode_push(bytes: &[u8]) -> Option<Projection> {
    let body = tlv::open_fields(bytes, PUSH_MAGIC).ok()?;
    Projection::decode(body)
}
