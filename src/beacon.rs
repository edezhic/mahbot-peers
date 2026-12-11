//! The beacon: the one global service, as the protocol and the client see it. It keeps no state on
//! disk and cannot read a tunnelled pair's traffic: it forwards the pair's own end-to-end encrypted
//! QUIC connection. Registration is bound to the key the handshake proved, and a tunnel is paired
//! only while both machines have asked.

// The rig drives the beacon's stages directly, and the beacon library and its server are built on
// them; a default build reaches them through the machine.
#![cfg_attr(not(feature = "internals"), allow(dead_code))]

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use crate::identity::{
    FINGERPRINT_LEN, Fingerprint, Identity, PUBLIC_KEY_LEN, PeerId, PublicKey, SIGNATURE_LEN,
};
use crate::tls::{self, PeerPolicy};

pub(crate) mod client;
mod time;
pub mod wire;

pub use client::{Beacon, Session, Tunnel};
pub use time::{sleep, timeout};
// The rig reads the wire items and the beacon's own server builds them; the library alone reads
// none.
#[cfg_attr(not(feature = "internals"), allow(unused_imports))]
pub use wire::{
    FULL_CODE, FULL_REASON, Frame, MAX_FRAME_BYTES, PROTOCOL_VERSION, Push, Refusal, Request,
    Response, TUNNEL_EXPIRED_CODE, TUNNEL_LIMIT_CODE, TUNNEL_PEER_GONE_CODE,
};

/// The beacon's own ALPN; the version travels in every frame, so a change is a named refusal.
pub const ALPN: &[u8] = b"mahbot-beacon";

/// With raw public keys the pinned key identifies the service, so this is only a DNS name.
pub const SERVER_NAME: &str = "mahbot-beacon";

/// An introduction is a key exchange, not a message channel: a bigger payload is refused.
pub const MAX_PAYLOAD_BYTES: usize = 8 * 1024;

/// A session pings every [`BEACON_KEEP_ALIVE`], so a quiet connection and its NAT binding survive.
pub const BEACON_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub const BEACON_KEEP_ALIVE: Duration = Duration::from_secs(10);

/// More than three times the server's exchange bound, which an introduction applies three times.
pub const BEACON_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Bounds the beacon's per-connection state and the introductions a recipient can leave unread; a
/// push beyond it waits for credit, then answers like an unregistered id.
pub const MAX_CONCURRENT_STREAMS: u32 = 16;

/// The bandwidth-delay product of the 4 MiB/s a tunnel is paced at and 250 ms of round trip.
pub const TUNNEL_STREAM_WINDOW: u64 = 1024 * 1024;

/// [`TUNNEL_STREAM_WINDOW`] plus one [`MAX_FRAME_BYTES`]: a control frame fits beside a full
/// tunnel.
pub const CONNECTION_WINDOW: u64 = TUNNEL_STREAM_WINDOW + MAX_FRAME_BYTES as u64;

/// The domain separator of an introduction's signature.
const INTRODUCTION_DOMAIN: &[u8] = b"mahbot-peers introduction v1";

/// The domain separator of a tunnel request's signature: one machine's consent to one peer.
const TUNNEL_DOMAIN: &[u8] = b"mahbot-peers beacon tunnel v1";

#[must_use]
pub fn tunnel_signature(me: &Identity, to: PeerId) -> [u8; SIGNATURE_LEN] {
    me.sign(&tunnel_transcript(&me.fingerprint(), &to))
}

/// Whether `signature` is `from`'s consent to a tunnel with `to`; `from` is the key the request's
/// own connection presented, so a frame's claimed name cannot stand in for the machine asking.
#[must_use]
pub fn tunnel_consent(from: &PublicKey, to: PeerId, signature: &[u8; SIGNATURE_LEN]) -> bool {
    from.verify(&tunnel_transcript(&from.fingerprint(), &to), signature)
}

/// The key must be here, and the addressee's name stops a relay re-attributing or forwarding one.
fn tunnel_transcript(from: &PeerId, to: &PeerId) -> Vec<u8> {
    let mut message = Vec::with_capacity(TUNNEL_DOMAIN.len() + 2 * FINGERPRINT_LEN);
    message.extend_from_slice(TUNNEL_DOMAIN);
    message.extend_from_slice(from.as_bytes());
    message.extend_from_slice(to.as_bytes());
    message
}

#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum BeaconError {
    Unavailable,
    /// No room: it serves what its share of the host's memory allows and closes the connection.
    Full,
    /// Nothing was stored: no registration for the addressee, or its connection could not take it.
    UnknownPeer(PeerId),
    PayloadTooLarge(usize),
    VersionMismatch {
        /// The version the beacon speaks.
        beacon: u8,
        /// The version this build speaks.
        spoken: u8,
    },
    UnknownMessage(u8),
    Malformed,
    Refused(Refusal),
    /// An introduction arrived under an id whose key did not sign it: the recipient refuses it.
    UnauthenticatedIntroduction {
        from: PeerId,
    },
    /// Authentic, but the beacon relayed it to the wrong recipient. The frame itself is intact.
    NotForThisMachine {
        intended: PeerId,
        me: PeerId,
    },
    /// The beacon answered with a message this request does not expect, named as it arrived.
    Unexpected(&'static str),
    Transport(String),
}

impl fmt::Display for BeaconError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("the beacon is unavailable"),
            Self::Full => f.write_str(
                "the beacon serves as many machines as its share of the host's memory allows",
            ),
            Self::UnknownPeer(id) => write!(f, "the beacon did not hand the payload to {id}"),
            Self::PayloadTooLarge(len) => write!(
                f,
                "an introduction of {len} bytes exceeds {MAX_PAYLOAD_BYTES}"
            ),
            Self::VersionMismatch { beacon, spoken } => {
                f.write_str("the beacon speaks ")?;
                version_disagreement(f, *spoken, *beacon)
            }
            Self::UnknownMessage(kind) => write!(f, "{kind:#04x} is not a beacon message"),
            Self::Malformed => f.write_str("the beacon frame is malformed"),
            Self::Refused(refusal) => write!(f, "the beacon refused the request: {refusal:?}"),
            Self::UnauthenticatedIntroduction { from } => {
                write!(
                    f,
                    "an introduction claiming to be from {from} is not signed by it"
                )
            }
            Self::NotForThisMachine { intended, me } => {
                write!(f, "an introduction is addressed to {intended}, not to {me}")
            }
            Self::Unexpected(answer) => {
                write!(
                    f,
                    "the beacon answered {answer}, which this request does not expect"
                )
            }
            Self::Transport(error) => write!(f, "transport: {error}"),
        }
    }
}

impl std::error::Error for BeaconError {}

/// The remedy is this protocol's, because a person updates the one beacon every machine speaks to.
pub(crate) fn version_disagreement(
    f: &mut fmt::Formatter<'_>,
    spoken: u8,
    theirs: u8,
) -> fmt::Result {
    crate::version::disagreement(
        f,
        "beacon",
        spoken,
        theirs,
        "a person updates the beacon to this build's version",
    )
}

/// The signature proves who sent it and that it was not altered, but not freshness.
#[derive(Clone, PartialEq, Eq)]
pub struct Introduction {
    public: PublicKey,
    to: PeerId,
    signature: [u8; SIGNATURE_LEN],
    payload: Vec<u8>,
}

impl Introduction {
    /// The sender is the key's own digest, so no caller can build one whose name and key disagree.
    pub fn new(
        public: PublicKey,
        to: PeerId,
        signature: &[u8; SIGNATURE_LEN],
        payload: Vec<u8>,
    ) -> Result<Self, BeaconError> {
        check_payload_len(payload.len())?;
        Ok(Self {
            public,
            to,
            signature: *signature,
            payload,
        })
    }

    pub fn signed(signer: &Identity, to: PeerId, payload: Vec<u8>) -> Result<Self, BeaconError> {
        let public = signer.public_key().clone();
        let signature = signer.sign(&transcript(&public, &to, &payload));
        Self::new(public, to, &signature, payload)
    }

    #[must_use]
    pub fn from(&self) -> PeerId {
        self.public.fingerprint()
    }

    #[must_use]
    pub const fn to(&self) -> PeerId {
        self.to
    }

    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.public
    }

    #[must_use]
    pub const fn signature(&self) -> &[u8; SIGNATURE_LEN] {
        &self.signature
    }

    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    #[must_use]
    pub fn is_authentic(&self) -> bool {
        self.public.verify(
            &transcript(&self.public, &self.to, &self.payload),
            &self.signature,
        )
    }
}

impl fmt::Debug for Introduction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Introduction")
            .field("from", &self.from())
            .field("to", &self.to)
            .field("payload_len", &self.payload.len())
            .finish_non_exhaustive()
    }
}

/// The key must be here — a signature that merely travelled beside a key would authenticate nothing
/// about it — and the addressee's name stops a relay re-attributing or forwarding one.
fn transcript(public: &PublicKey, to: &PeerId, payload: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(
        INTRODUCTION_DOMAIN.len() + PUBLIC_KEY_LEN + FINGERPRINT_LEN + 4 + payload.len(),
    );
    message.extend_from_slice(INTRODUCTION_DOMAIN);
    message.extend_from_slice(to.as_bytes());
    message.extend_from_slice(public.as_bytes());
    message.extend_from_slice(
        &u32::try_from(payload.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    message.extend_from_slice(payload);
    message
}

/// The checked constructor and the frame decoder both ask here, so sender and verifier agree.
fn check_payload_len(len: usize) -> Result<(), BeaconError> {
    if len > MAX_PAYLOAD_BYTES {
        Err(BeaconError::PayloadTooLarge(len))
    } else {
        Ok(())
    }
}

pub fn client_config(
    me: &Identity,
    beacon: Fingerprint,
) -> Result<quinn::ClientConfig, BeaconError> {
    let tls = tls::client_config_with_resolver(
        me,
        Arc::new(rustls::client::AlwaysResolvesClientRawPublicKeys::new(
            me.certified_key(),
        )),
        Arc::new(PinnedBeacon(beacon)),
        ALPN,
    )
    .map_err(|error| BeaconError::Transport(error.to_string()))?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls))
        .map_err(|error| BeaconError::Transport(format!("{error:?}")))?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(transport_config()?));
    Ok(config)
}

/// The receive window is not one frame per stream: a tunnel's stream carries the pair's traffic.
pub fn transport_config() -> Result<quinn::TransportConfig, BeaconError> {
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(BEACON_IDLE_TIMEOUT).map_err(|_| {
            BeaconError::Transport("the beacon idle timeout is out of range".into())
        })?,
    ));
    transport.keep_alive_interval(Some(BEACON_KEEP_ALIVE));
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(MAX_CONCURRENT_STREAMS));
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(MAX_CONCURRENT_STREAMS));
    let window = u32::try_from(TUNNEL_STREAM_WINDOW).expect("a window fits a u32");
    transport.stream_receive_window(window.into());
    transport.receive_window(
        quinn::VarInt::from_u64(CONNECTION_WINDOW).expect("a connection window fits a VarInt"),
    );
    // A buffer for a channel the protocol never reads is memory a peer could pin, and `None` stops
    // quinn advertising DATAGRAM support at all.
    transport.datagram_receive_buffer_size(None);
    Ok(transport)
}

#[derive(Debug)]
struct PinnedBeacon(Fingerprint);

impl PeerPolicy for PinnedBeacon {
    fn trusts(&self, peer: &Fingerprint) -> bool {
        *peer == self.0
    }
}
