//! The keys under which the library keeps its durable records, and the encoding that makes
//! lexicographic key order the numeric order of the fields inside it.
//!
//! Keys are short printable ASCII built only here; a host store treats them as opaque text. Every
//! binary field is encoded with a fixed-width base64 whose alphabet is in ASCII order, so sorting
//! the keys of a prefix orders the fixed-width fields they carry (a queue by its count, an
//! identifier's bucket) without reading any value.

#![allow(
    clippy::must_use_candidate,
    reason = "internal key builders; callers always use their spellings"
)]

use crate::hex;
use crate::identity::PeerId;

/// The longest key this module builds, for the file-backed store's key bound:
/// `message/<peer token>/q/<count>-<composed>-<queued>-<id>`.
pub(crate) const LONGEST_KEY_BYTES: usize =
    "message/".len() + encoded_len(32) + "/q/".len() + 3 * encoded_len(8) + 3 + encoded_len(16);

/// The identity record's key.
pub const IDENTITY: &str = "identity";

/// How many buckets a per-id family splits into: `id[0] & 0x3f`.
pub const BUCKETS: u8 = 64;

/// ASCII-ordered base64 alphabet: `-` < `0`..`9` < `A`..`Z` < `_` < `a`..`z`.
const ALPHABET: &[u8; 64] = b"-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz";

fn index_of(byte: u8) -> Option<u8> {
    ALPHABET
        .iter()
        .position(|&c| c == byte)
        .and_then(|at| u8::try_from(at).ok())
}

fn low(word: u32, shift: u32) -> u8 {
    u8::try_from((word >> shift) & 0xff).expect("masked to one byte")
}

/// Encode `bytes` in fixed-width ordered base64 without padding.
pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let (chunks, rest) = bytes.as_chunks::<3>();
    for chunk in chunks {
        let word = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        for shift in [18, 12, 6, 0] {
            out.push(char::from(ALPHABET[low(word, shift) as usize & 0x3f]));
        }
    }
    match rest {
        [a] => {
            let word = u32::from(*a) << 16;
            out.push(char::from(ALPHABET[low(word, 18) as usize & 0x3f]));
            out.push(char::from(ALPHABET[low(word, 12) as usize & 0x3f]));
        }
        [a, b] => {
            let word = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            for shift in [18, 12, 6] {
                out.push(char::from(ALPHABET[low(word, shift) as usize & 0x3f]));
            }
        }
        _ => {}
    }
    out
}

/// The number of characters [`encode`] writes for `len` bytes.
pub const fn encoded_len(len: usize) -> usize {
    len.div_ceil(3) * 4
        - match len % 3 {
            1 => 2,
            2 => 1,
            _ => 0,
        }
}

/// Decode exactly `len` bytes from fixed-width ordered base64; `None` on any other width, an
/// unknown character or non-zero padding bits.
pub fn decode(text: &str, len: usize) -> Option<Vec<u8>> {
    if text.len() != encoded_len(len) {
        return None;
    }
    let chars: Vec<u8> = text.bytes().map(index_of).collect::<Option<_>>()?;
    let mut out = Vec::with_capacity(len);
    let (chunks, rest) = chars.as_chunks::<4>();
    for chunk in chunks {
        let word = (u32::from(chunk[0]) << 18)
            | (u32::from(chunk[1]) << 12)
            | (u32::from(chunk[2]) << 6)
            | u32::from(chunk[3]);
        out.push(low(word, 16));
        out.push(low(word, 8));
        out.push(low(word, 0));
    }
    match (rest, len % 3) {
        ([], 0) => {}
        ([a, b], 1) => {
            if *b & 0x0f != 0 {
                return None;
            }
            out.push(u8::try_from(u32::from(*a) << 2 | u32::from(*b) >> 4).ok()?);
        }
        ([a, b, c], 2) => {
            if *c & 0x03 != 0 {
                return None;
            }
            out.push(u8::try_from(u32::from(*a) << 2 | u32::from(*b) >> 4).ok()?);
            out.push(u8::try_from((u32::from(*b) & 0x0f) << 4 | u32::from(*c) >> 2).ok()?);
        }
        _ => return None,
    }
    Some(out)
}

/// One big-endian `u64` in its fixed eleven-character spelling.
pub fn number(value: u64) -> String {
    encode(&value.to_be_bytes())
}

/// The inverse of [`number`].
pub fn parse_number(text: &str) -> Option<u64> {
    let bytes: [u8; 8] = decode(text, 8)?.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

fn token(bytes: &[u8]) -> String {
    encode(bytes)
}

/// `peer/<token>`: one peer's record.
pub fn peer(peer: &PeerId) -> String {
    format!("peer/{}", token(peer.as_bytes()))
}

pub fn peer_prefix() -> &'static str {
    "peer/"
}

pub fn parse_peer(key: &str) -> Option<PeerId> {
    let token = key.strip_prefix(peer_prefix())?;
    let bytes: [u8; 32] = decode(token, 32)?.try_into().ok()?;
    Some(PeerId::from_digest(bytes))
}

pub fn message_prefix() -> &'static str {
    "message/"
}

pub fn message_meta(peer: &PeerId) -> String {
    format!("message/{}/meta", token(peer.as_bytes()))
}

pub fn parse_message_meta(key: &str) -> Option<PeerId> {
    let rest = key.strip_prefix(message_prefix())?;
    let (peer_token, suffix) = rest.split_once('/')?;
    if suffix != "meta" {
        return None;
    }
    let bytes: [u8; 32] = decode(peer_token, 32)?.try_into().ok()?;
    Some(PeerId::from_digest(bytes))
}

/// One queued message: peer, count, composed moment, queued moment and identifier, in a key whose
/// count leads so the keys of a peer's queue sort in the order they were composed.
pub fn message_queue(
    peer: &PeerId,
    count: u64,
    composed_at: u64,
    queued_at: u64,
    id: &[u8; 16],
) -> String {
    format!(
        "message/{}/q/{}-{}-{}-{}",
        token(peer.as_bytes()),
        number(count),
        number(composed_at),
        number(queued_at),
        encode(id),
    )
}

/// The fields a queued message's key carries.
pub fn parse_message_queue(key: &str) -> Option<(PeerId, u64, u64, u64, [u8; 16])> {
    const WIDTH: usize = 11;
    const ID_WIDTH: usize = 22;
    const TAIL: usize = WIDTH * 3 + 3 + ID_WIDTH;
    let rest = key.strip_prefix(message_prefix())?;
    let (peer_token, tail) = rest.split_once("/q/")?;
    let peer: [u8; 32] = decode(peer_token, 32)?.try_into().ok()?;
    // The fields have fixed widths and the separators sit at fixed positions; the payload
    // alphabet itself contains `-`, so the tail is sliced rather than split.
    if tail.len() != TAIL
        || tail.as_bytes()[WIDTH] != b'-'
        || tail.as_bytes()[WIDTH * 2 + 1] != b'-'
        || tail.as_bytes()[WIDTH * 3 + 2] != b'-'
    {
        return None;
    }
    let count = parse_number(&tail[..WIDTH])?;
    let composed_at = parse_number(&tail[WIDTH + 1..=WIDTH * 2])?;
    let queued_at = parse_number(&tail[WIDTH * 2 + 2..WIDTH * 3 + 2])?;
    let id: [u8; 16] = decode(&tail[WIDTH * 3 + 3..], 16)?.try_into().ok()?;
    Some((PeerId::from_digest(peer), count, composed_at, queued_at, id))
}

pub fn message_queue_prefix(peer: &PeerId) -> String {
    format!("message/{}/q/", token(peer.as_bytes()))
}

/// Every message-family key of one peer: its metadata, queue and taken buckets.
pub fn message_peer_prefix(peer: &PeerId) -> String {
    format!("message/{}/", token(peer.as_bytes()))
}

pub fn message_taken(peer: &PeerId, bucket: u8) -> String {
    format!("message/{}/t/{bucket:02x}", token(peer.as_bytes()))
}

pub fn parse_message_taken(key: &str) -> Option<(PeerId, u8)> {
    let rest = key.strip_prefix(message_prefix())?;
    let (peer_token, tail) = rest.split_once("/t/")?;
    let peer: [u8; 32] = decode(peer_token, 32)?.try_into().ok()?;
    let bucket = parse_bucket(tail)?;
    Some((PeerId::from_digest(peer), bucket))
}

/// Exactly two lowercase hex digits for a bucket index below [`BUCKETS`]; no uppercase, no sign.
fn parse_bucket(tail: &str) -> Option<u8> {
    let bytes = tail.as_bytes();
    if bytes.len() != 2 {
        return None;
    }
    let bucket = hex::digit(bytes[0])? << 4 | hex::digit(bytes[1])?;
    (bucket < BUCKETS).then_some(bucket)
}

pub fn message_taken_prefix(peer: &PeerId) -> String {
    format!("message/{}/t/", token(peer.as_bytes()))
}

pub fn action_prefix() -> &'static str {
    "action/"
}

/// One executed-action bucket: `action/<peer>/x/<bucket>`.
pub fn action_executed(peer: &PeerId, bucket: u8) -> String {
    format!("action/{}/x/{bucket:02x}", token(peer.as_bytes()))
}

pub fn parse_action_executed(key: &str) -> Option<(PeerId, u8)> {
    action_bucket(key, 'x')
}

/// One unknown-action bucket: `action/<peer>/u/<bucket>`.
pub fn action_unknown(peer: &PeerId, bucket: u8) -> String {
    format!("action/{}/u/{bucket:02x}", token(peer.as_bytes()))
}

pub fn parse_action_unknown(key: &str) -> Option<(PeerId, u8)> {
    action_bucket(key, 'u')
}

pub fn action_executed_prefix(peer: &PeerId) -> String {
    format!("action/{}/x/", token(peer.as_bytes()))
}

pub fn action_unknown_prefix(peer: &PeerId) -> String {
    format!("action/{}/u/", token(peer.as_bytes()))
}

/// Every action-memory key of one peer: its executed and unknown buckets.
pub fn action_peer_prefix(peer: &PeerId) -> String {
    format!("action/{}/", token(peer.as_bytes()))
}

fn action_bucket(key: &str, kind: char) -> Option<(PeerId, u8)> {
    let rest = key.strip_prefix(action_prefix())?;
    let (peer_token, rest) = rest.split_once('/')?;
    let (found, tail) = rest.split_once('/')?;
    if found.len() != 1 || found.as_bytes()[0] != kind as u8 {
        return None;
    }
    let peer: [u8; 32] = decode(peer_token, 32)?.try_into().ok()?;
    let bucket = parse_bucket(tail)?;
    Some((PeerId::from_digest(peer), bucket))
}

/// Which bucket an identifier's first byte selects.
pub fn bucket(id: &[u8]) -> u8 {
    id[0] & 0x3f
}

/// The peer of a message-family record key, or `None` when the key is not a message record.
pub fn message_peer(key: &str) -> Option<PeerId> {
    parse_message_meta(key)
        .or_else(|| parse_message_queue(key).map(|fields| fields.0))
        .or_else(|| parse_message_taken(key).map(|fields| fields.0))
}

/// The peer of an action-memory record key, or `None` when the key is not an action record.
pub fn action_peer(key: &str) -> Option<PeerId> {
    parse_action_executed(key)
        .map(|fields| fields.0)
        .or_else(|| parse_action_unknown(key).map(|fields| fields.0))
}

/// Which record family a key belongs to; a key this build does not recognise has none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Peer,
    Message,
    Action,
}

/// Classify a record key as its family and the peer it belongs to.
fn classify(key: &str) -> Option<(Kind, PeerId)> {
    if let Some(peer) = parse_peer(key) {
        Some((Kind::Peer, peer))
    } else if let Some(peer) = message_peer(key) {
        Some((Kind::Message, peer))
    } else {
        action_peer(key).map(|peer| (Kind::Action, peer))
    }
}

/// The peer a record key belongs to, for any record family that keeps per-peer records.
pub fn peer_of(key: &str) -> Option<PeerId> {
    classify(key).map(|(_, peer)| peer)
}

/// The peer a record key or a peer-scoped listing prefix belongs to: an exact record key of any
/// family, or a listing prefix such as `message/<peer>/q/` or `action/<peer>/x/`. A family or
/// root listing prefix names no single peer.
pub fn scope_peer(key: &str) -> Option<PeerId> {
    if let Some(peer) = peer_of(key) {
        return Some(peer);
    }
    let (message, rest) = key
        .strip_prefix(message_prefix())
        .map(|rest| (true, rest))
        .or_else(|| key.strip_prefix(action_prefix()).map(|rest| (false, rest)))?;
    let (peer_token, tail) = rest.split_once('/')?;
    let known = if message {
        matches!(tail, "" | "q/" | "t/")
    } else {
        matches!(tail, "" | "x/" | "u/")
    };
    if !known {
        return None;
    }
    let bytes: [u8; 32] = decode(peer_token, 32)?.try_into().ok()?;
    Some(PeerId::from_digest(bytes))
}

/// The record family a recognised key belongs to.
pub(crate) fn kind(key: &str) -> Option<Kind> {
    classify(key).map(|(kind, _)| kind)
}

/// Whether the library recognises the key as one of its own records.
pub fn recognised(key: &str) -> bool {
    key == IDENTITY || kind(key).is_some()
}
