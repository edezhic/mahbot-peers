//! The beacon: the one global service, as the protocol and the client see it. It keeps no state on
//! disk and cannot read a tunnelled pair's traffic: it forwards the pair's own end-to-end encrypted
//! QUIC connection. Registrations and lookups use one-way handles derived from secrets and ratcheted
//! with time, and every introduction is sealed to its recipient, so the beacon routes without
//! learning who is who or what it carries.

// The rig drives the beacon's stages directly, and the beacon library and its server are built on
// them; a default build reaches them through the machine.
#![cfg_attr(not(feature = "internals"), allow(dead_code))]

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest;
use zeroize::Zeroizing;

use crate::identity::seal::{self, SEAL_OVERHEAD, key_blob_len};
use crate::identity::{
    FINGERPRINT_LEN, Fingerprint, Identity, PUBLIC_KEY_LEN, PeerId, PublicKey, SIGNATURE_LEN,
};
use crate::peer::record::RecordError;
use crate::tls::{self, PeerPolicy};

pub(crate) mod client;
mod time;
pub mod wire;

pub(crate) use client::Closing;
pub use client::{Beacon, Session, Tunnel};
pub use time::{sleep, timeout};
// The rig reads the wire items and the beacon's own server builds them; the library alone reads
// none.
#[cfg_attr(not(feature = "internals"), allow(unused_imports))]
pub use wire::{
    FULL_CODE, FULL_REASON, Found, Frame, MAX_FRAME_BYTES, PROTOCOL_VERSION, Push, Refusal,
    Request, Response, TUNNEL_EXPIRED_CODE, TUNNEL_LIMIT_CODE, TUNNEL_PEER_GONE_CODE,
};

/// The beacon's own ALPN.
pub const ALPN: &[u8] = b"mahbot-beacon";

/// With raw public keys the pinned key identifies the service, so this is only a DNS name.
pub const SERVER_NAME: &str = "mahbot-beacon";

/// An introduction is a key exchange, not a message channel: a bigger payload is refused.
pub const MAX_PAYLOAD_BYTES: usize = 8 * 1024;

/// A registration's key material is one sealed public key; a larger blob is refused.
pub const MAX_KEY_BLOB_BYTES: usize = 4096;

const _: () = assert!(key_blob_len(PUBLIC_KEY_LEN) <= MAX_KEY_BLOB_BYTES);

/// A session pings every [`BEACON_KEEP_ALIVE`], so a quiet connection and its NAT binding survive.
pub const BEACON_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub const BEACON_KEEP_ALIVE: Duration = Duration::from_secs(10);

/// More than three times the server's exchange bound, which an introduction applies three times.
pub const BEACON_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Bounds the beacon's per-connection state and the introductions a recipient can leave unread; a
/// push beyond it waits for credit, then answers like an unregistered handle.
pub const MAX_CONCURRENT_STREAMS: u32 = 16;

/// The bandwidth-delay product of the 4 MiB/s a tunnel is paced at and 250 ms of round trip.
pub const TUNNEL_STREAM_WINDOW: u64 = 1024 * 1024;

/// [`TUNNEL_STREAM_WINDOW`] plus one [`MAX_FRAME_BYTES`]: a control frame fits beside a full
/// tunnel.
pub const CONNECTION_WINDOW: u64 = TUNNEL_STREAM_WINDOW + MAX_FRAME_BYTES as u64;

/// The smallest connection window each direction always has: enough for a control exchange to make
/// progress while an idle connection holds only its fixed state.
pub const MIN_CONNECTION_WINDOW: u64 = 8 * 1024;

const _: () = assert!(MIN_CONNECTION_WINDOW <= CONNECTION_WINDOW);

/// A pseudonymous handle: one-way over a secret, a step and a machine's fingerprint, so the beacon
/// can route by it without learning whose it is and cannot link one epoch's handle to another's
/// without the secret. The fingerprint alone yields no handle.
pub const HANDLE_LEN: usize = 32;
/// The length of a rendezvous secret and of the key it derives a registration's blob with.
pub use crate::identity::seal::SECRET_LEN;

/// How long one handle names a machine: long enough to refresh a few times, short enough that a
/// beacon's history of handles is not a history of machines.
pub const HANDLE_EPOCH_SECS: u64 = 300;

const HANDLE_DOMAIN: &[u8] = b"mahbot-peers handle v1";
/// A domain of its own for a pair's tunnel handles.
const TUNNEL_HANDLE_DOMAIN: &[u8] = b"mahbot-peers tunnel handle v1";
/// A domain of its own for a waiting machine's invitation rendezvous handle; it takes no
/// fingerprint.
const INVITATION_HANDLE_DOMAIN: &[u8] = b"mahbot-peers invitation handle v1";
/// A domain of its own for the joining machine's reply handle, derived from the invitation secret
/// and its own fingerprint.
const INVITATION_REPLY_HANDLE_DOMAIN: &[u8] = b"mahbot-peers invitation reply handle v1";

/// The domain separator of an introduction's signature and of its sealing's associated data.
const INTRODUCTION_DOMAIN: &[u8] = b"mahbot-peers introduction v1";

/// The largest sealed introduction a frame can carry: one full payload.
pub const MAX_SEALED_BYTES: usize =
    SEAL_OVERHEAD + FINGERPRINT_LEN + PUBLIC_KEY_LEN + SIGNATURE_LEN + 4 + MAX_PAYLOAD_BYTES;

/// A registration or lookup key: 32 bytes derived from a secret and a step, plus a fingerprint for
/// a pair's handles.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Handle([u8; HANDLE_LEN]);

impl Handle {
    #[must_use]
    pub const fn from_digest(bytes: [u8; HANDLE_LEN]) -> Self {
        Self(bytes)
    }

    /// `None` unless the bytes are exactly one handle.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(Self)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; HANDLE_LEN] {
        &self.0
    }
}

impl fmt::Debug for Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::hex::write(f, &self.0)
    }
}

/// Every handle domain, so the input bound below is derived from the same constants the handle
/// constructors use.
const HANDLE_DOMAINS: [&[u8]; 4] = [
    HANDLE_DOMAIN,
    TUNNEL_HANDLE_DOMAIN,
    INVITATION_HANDLE_DOMAIN,
    INVITATION_REPLY_HANDLE_DOMAIN,
];

/// The most a handle derivation hashes: the longest domain, the step, the secret and a fingerprint.
const HANDLE_INPUT_MAX: usize = longest_domain() + 8 + SECRET_LEN + FINGERPRINT_LEN;

const fn longest_domain() -> usize {
    let mut longest = 0;
    let mut at = 0;
    while at < HANDLE_DOMAINS.len() {
        let len = HANDLE_DOMAINS[at].len();
        if len > longest {
            longest = len;
        }
        at += 1;
    }
    longest
}

/// One handle under `domain` over a secret state, a step and an optional fingerprint.
fn handle_in(
    domain: &[u8],
    step: u64,
    secret: &[u8; SECRET_LEN],
    fingerprint: Option<&Fingerprint>,
) -> Handle {
    let mut input = Zeroizing::new([0u8; HANDLE_INPUT_MAX]);
    let mut at = domain.len();
    input[..at].copy_from_slice(domain);
    input[at..at + 8].copy_from_slice(&step.to_be_bytes());
    at += 8;
    input[at..at + SECRET_LEN].copy_from_slice(secret);
    at += SECRET_LEN;
    if let Some(fingerprint) = fingerprint {
        input[at..at + FINGERPRINT_LEN].copy_from_slice(fingerprint.as_bytes());
        at += FINGERPRINT_LEN;
    }
    let digest = digest::digest(&digest::SHA256, &input[..at]);
    Handle::from_bytes(digest.as_ref()).expect("SHA-256 is one handle long")
}

/// The peer handle a fingerprint has at `step` under a secret state.
#[must_use]
pub fn peer_handle(secret: &[u8; SECRET_LEN], step: u64, fingerprint: &Fingerprint) -> Handle {
    handle_in(HANDLE_DOMAIN, step, secret, Some(fingerprint))
}

/// The tunnel handle a fingerprint has at `step` under a secret state, in a domain of its own.
#[must_use]
pub fn tunnel_handle(secret: &[u8; SECRET_LEN], step: u64, fingerprint: &Fingerprint) -> Handle {
    handle_in(TUNNEL_HANDLE_DOMAIN, step, secret, Some(fingerprint))
}

/// A waiting machine's invitation rendezvous handle at `step`: derived from the invitation secret
/// alone, so it names no machine.
#[must_use]
pub fn invitation_handle(secret: &[u8; SECRET_LEN], step: u64) -> Handle {
    handle_in(INVITATION_HANDLE_DOMAIN, step, secret, None)
}

/// The joining machine's reply handle at `step`: derived from the invitation secret and the
/// joining machine's fingerprint.
#[must_use]
pub fn invitation_reply_handle(
    secret: &[u8; SECRET_LEN],
    step: u64,
    fingerprint: &Fingerprint,
) -> Handle {
    handle_in(
        INVITATION_REPLY_HANDLE_DOMAIN,
        step,
        secret,
        Some(fingerprint),
    )
}

/// The epoch a moment in whole Unix seconds falls in.
#[must_use]
pub const fn epoch_of(unix_seconds: u64) -> u64 {
    unix_seconds / HANDLE_EPOCH_SECS
}

#[derive(Debug)]
#[non_exhaustive]
pub enum BeaconError {
    Unavailable,
    /// No room: it serves what its share of the host's memory allows and closes the connection.
    Full,
    /// Nothing was stored: no registration for the addressee, or its connection could not take it.
    UnknownPeer(Handle),
    /// The beacon holds no registration for a peer this machine asked for: no key material was
    /// served, so nothing could be sealed to it.
    NoRegistration(PeerId),
    /// The beacon did not hand a sealed payload to the peer: no registration, or its connection
    /// could not take the frame.
    NotDelivered(PeerId),
    /// This machine could not seal a blob: the provider or entropy failed locally, not the beacon.
    SealFailed,
    PayloadTooLarge(usize),
    UnknownMessage(u8),
    Malformed,
    Refused(Refusal),
    /// An introduction arrived under a name whose key did not sign it: the recipient refuses it.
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
    /// The pair's record could not supply its rendezvous state: the record error is the fault.
    Record(RecordError),
}

impl fmt::Display for BeaconError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("the beacon is unavailable"),
            Self::Full => f.write_str(
                "the beacon serves as many machines as its share of the host's memory allows",
            ),
            Self::UnknownPeer(handle) => {
                write!(f, "the beacon did not hand the payload to {handle}")
            }
            Self::NoRegistration(peer) => {
                write!(f, "the beacon holds no registration for {peer}")
            }
            Self::NotDelivered(peer) => {
                write!(f, "the beacon did not hand the payload to {peer}")
            }
            Self::SealFailed => f.write_str("the payload could not be sealed on this machine"),
            Self::PayloadTooLarge(len) => write!(f, "a blob of {len} bytes exceeds its bound"),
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
            Self::Record(error) => write!(
                f,
                "the pair record could not supply its rendezvous state: {error}"
            ),
        }
    }
}

impl std::error::Error for BeaconError {}

/// The signature proves who sent it and that it was not altered, but not freshness. On the wire it
/// travels only inside a payload sealed to the recipient.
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

    /// The bytes a beacon carries: this introduction signed and sealed to `recipient`, with nothing
    /// outside the ciphertext but its size.
    pub fn sealed(
        signer: &Identity,
        to: PeerId,
        recipient: &PublicKey,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, BeaconError> {
        Self::signed(signer, to, payload)?.seal(recipient)
    }

    /// Seal this introduction to `recipient`; only its encryption secret opens the result.
    pub fn seal(&self, recipient: &PublicKey) -> Result<Vec<u8>, BeaconError> {
        let mut plaintext = Zeroizing::new(Vec::with_capacity(
            FINGERPRINT_LEN + PUBLIC_KEY_LEN + SIGNATURE_LEN + 4 + self.payload.len(),
        ));
        plaintext.extend_from_slice(self.to.as_bytes());
        plaintext.extend_from_slice(self.public.as_bytes());
        plaintext.extend_from_slice(&self.signature);
        plaintext.extend_from_slice(
            &u32::try_from(self.payload.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        plaintext.extend_from_slice(&self.payload);
        seal::seal(
            recipient,
            &envelope_aad(&recipient.fingerprint()),
            &plaintext,
        )
        .ok_or(BeaconError::SealFailed)
    }

    /// Open a sealed introduction addressed to `me` and check its signature.
    pub fn open(me: &Identity, blob: &[u8]) -> Result<Self, BeaconError> {
        let plaintext = Zeroizing::new(
            seal::open(me, &envelope_aad(&me.fingerprint()), blob).ok_or(BeaconError::Malformed)?,
        );
        let mut rest = plaintext.as_slice();
        let to = take_fingerprint(&mut rest).ok_or(BeaconError::Malformed)?;
        if to != me.fingerprint() {
            return Err(BeaconError::NotForThisMachine {
                intended: to,
                me: me.fingerprint(),
            });
        }
        let (public_bytes, after) = rest
            .split_at_checked(PUBLIC_KEY_LEN)
            .ok_or(BeaconError::Malformed)?;
        rest = after;
        let public = PublicKey::from_bytes(public_bytes).ok_or(BeaconError::Malformed)?;
        let (signature, after) = rest
            .split_first_chunk::<SIGNATURE_LEN>()
            .ok_or(BeaconError::Malformed)?;
        rest = after;
        let (length, after) = rest
            .split_first_chunk::<4>()
            .ok_or(BeaconError::Malformed)?;
        rest = after;
        let length = usize::try_from(u32::from_be_bytes(*length)).unwrap_or(usize::MAX);
        check_payload_len(length)?;
        if rest.len() != length {
            return Err(BeaconError::Malformed);
        }
        let introduction = Self::new(public, to, signature, rest.to_vec())?;
        if !introduction.is_authentic() {
            return Err(BeaconError::UnauthenticatedIntroduction {
                from: introduction.from(),
            });
        }
        Ok(introduction)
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

fn take_fingerprint(rest: &mut &[u8]) -> Option<Fingerprint> {
    let (bytes, after) = rest.split_first_chunk::<FINGERPRINT_LEN>()?;
    *rest = after;
    Some(Fingerprint::from_digest(*bytes))
}

/// Associated data binding an envelope to its addressee.
fn envelope_aad(to: &PeerId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(INTRODUCTION_DOMAIN.len() + FINGERPRINT_LEN);
    aad.extend_from_slice(INTRODUCTION_DOMAIN);
    aad.extend_from_slice(to.as_bytes());
    aad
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

/// The client presents no key at all: the beacon learns nobody who connects to it.
pub fn client_config(beacon: Fingerprint) -> Result<quinn::ClientConfig, BeaconError> {
    let tls = tls::client_config_anonymous(Arc::new(PinnedBeacon(beacon)), ALPN)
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
