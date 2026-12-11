//! The published document: where the beacon is and the key it is pinned to, at [`DOCUMENT_URL`].
//! The host publishes it only after the deploy proved the beacon came back as that identity, since
//! the fingerprint is what a client pins. The parser is strict about one shape — the two string
//! keys and nothing else — because a document only partly understood pins nothing.

use std::net::SocketAddr;

use mahbot_peers::identity::Fingerprint;

pub const DOCUMENT_URL: &str = "https://mahbot.com/beacon.json";

pub const MAX_BYTES: u64 = 4096;

pub struct Published {
    pub address: SocketAddr,
    pub fingerprint: Fingerprint,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    address: String,
    fingerprint: String,
}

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
