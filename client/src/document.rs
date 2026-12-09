//! The published document: where the beacon is and the key it is pinned to.
//!
//! The host publishes one small JSON object at [`DOCUMENT_URL`]. It is written by the deploy, and
//! only after the deploy proved the beacon came back as that identity: the fingerprint is what a
//! client pins, so a document published from a guess would pin the wrong key. It is served with no
//! caching and answers 404 until the host publishes it, which is why a client that finds no
//! document reports that fact instead of waiting for one.
//!
//! The parser here is serde's, strict about exactly one shape — a JSON object carrying the two
//! string keys and nothing else, with unknown keys denied — because a document this client only
//! partly understands is not one it can pin anything to. It reads no file and opens no connection:
//! fetching is the entry point's.

use std::net::SocketAddr;

use mahbot_peers::identity::Fingerprint;

/// The one constant the client carries: no address and no fingerprint is written into it.
pub const DOCUMENT_URL: &str = "https://mahbot.com/beacon.json";

/// The most this client reads of it: two keys and their values, and a document larger than this is
/// not one it is meant to read. The fetch is bounded in time by its timeout and here in memory.
pub const MAX_BYTES: u64 = 4096;

/// What the host publishes: where the beacon is and the key it is pinned to.
pub struct Published {
    /// The address the beacon answers at.
    pub address: SocketAddr,
    /// The key the beacon presents, which this client pins.
    pub fingerprint: Fingerprint,
}

/// One document as it is written on the site: the two string keys and nothing else.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    address: String,
    fingerprint: String,
}

/// Read the published document.
///
/// The shape is one JSON object with the two keys, in either order, and each value a string: the
/// address as `ADDRESS:port` and the fingerprint as 64 lowercase hex characters. Anything else — a
/// missing or unknown key, a value that is not a string, trailing junk, an address that names the
/// wildcard or port zero, a fingerprint this client cannot read — is refused with the reason.
pub fn parse(text: &str) -> Result<Published, String> {
    let wire: Wire = serde_json::from_str(text).map_err(|error| {
        format!("not one JSON object with `address` and `fingerprint`: {error}")
    })?;
    let address: SocketAddr = wire
        .address
        .parse()
        .map_err(|_| format!("`address` is not an address and a port: {}", wire.address))?;
    if address.ip().is_unspecified() || address.port() == 0 {
        return Err(format!("`address` is not a dial target: {}", wire.address));
    }
    let fingerprint = Fingerprint::from_hex(&wire.fingerprint).ok_or_else(|| {
        format!(
            "`fingerprint` is not 64 lowercase hex characters: {}",
            wire.fingerprint
        )
    })?;
    Ok(Published {
        address,
        fingerprint,
    })
}
