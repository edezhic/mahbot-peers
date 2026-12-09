//! The beacon: the one global service, as the protocol and the client see it.
//!
//! The beacon helps machines find each other, tells a machine how it appears from
//! outside, and carries a pair's bytes when the two machines cannot reach each other
//! directly. It remembers, in memory and for a short lifetime, where an id currently
//! is; it hands one opaque payload from one machine to another while they are both
//! present; it answers with the address it observes on the connection the question
//! arrived over; and, when both machines have asked for each other, it pairs two
//! streams and copies bytes between them. It keeps no state on disk, it never sees a
//! conversation it can read — a tunnelled pair's traffic is encrypted between the two
//! machines and the beacon only forwards it — and it has no say in whether a
//! connection is allowed.
//!
//! Two properties are structural rather than promised. Registration is bound to
//! the caller's key as the TLS handshake proved it — no frame carries an id — and
//! the address recorded is the one the beacon observes on the caller's path, not
//! one the caller names. An introduction is signed by its sender over its public
//! key, the addressee's name and the payload, and the key travels with it: the
//! recipient checks all of that from what the beacon relays, so a relay that
//! rewrites any of them is refused, and the beacon cannot make a payload arrive
//! under another id.
//!
//! A tunnel is the same kind of fact. Each side signs a request naming the other,
//! the beacon verifies both signatures, and it pairs them only while both are
//! asking. What it carries is the pair's own QUIC connection, end to end: the key
//! check, the refusals, the rights, the host's floor and the audit entries are the
//! ones a direct connection would produce, because the beacon is not a party to
//! that connection. It can drop, delay or corrupt what it forwards, and such a
//! connection then fails or stalls honestly; it cannot read the traffic or forge a
//! frame in it.
//!
//! The server is a separate crate the product never runs and never ships: the
//! product pins the beacon's address and key, and the machine's presence speaks
//! [`client`] to it. The server's TLS configuration therefore lives with the server,
//! not here.

// The server half of the wire set is used by the beacon crate through `internals`; a
// default build has the client half only.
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
#[cfg_attr(not(feature = "internals"), allow(unused_imports))]
pub use wire::{
    FULL_CODE, FULL_REASON, Frame, MAX_FRAME_BYTES, PROTOCOL_VERSION, Push, Refusal, Request,
    Response, TUNNEL_EXPIRED_CODE, TUNNEL_LIMIT_CODE, TUNNEL_PEER_GONE_CODE,
};

/// The beacon's own protocol, distinct from the peer layer's: a connection
/// offered to one must not complete on the other.
///
/// The version is not in this name. It travels in every frame, so a change to
/// the message set is a refusal the client can name — "the beacon speaks 2, this
/// client speaks 1" — rather than a handshake failure that reads as a generic
/// transport error.
pub const ALPN: &[u8] = b"mahbot-beacon";

/// The name rustls is given for a beacon connection. With raw public keys the
/// name is not what identifies the service — the pinned key is — so it only has
/// to be a valid DNS name.
pub const SERVER_NAME: &str = "mahbot-beacon";

/// The largest opaque payload one introduction carries. Bigger ones are refused,
/// not stored or relayed: an introduction is a key exchange, not a message
/// channel.
pub const MAX_PAYLOAD_BYTES: usize = 8 * 1024;

/// How long a beacon connection may sit idle. A session pings every
/// [`BEACON_KEEP_ALIVE`], so an inactive but otherwise healthy connection — and the
/// NAT binding under it — is not dropped; a peer that is gone stops answering and
/// is cleaned up when this expires. A registration's own lifetime is separate: it
/// is refreshed by a request, not by the transport.
pub const BEACON_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// How often a session pings, so an idle session keeps its connection and its NAT
/// binding.
pub const BEACON_KEEP_ALIVE: Duration = Duration::from_secs(10);

/// How long one request may wait for its answer. The transport's idle timeout is
/// not a substitute: a request already sent to a beacon that is gone would wait
/// out the whole idle timeout, and the caller needs that failure named sooner. An
/// introduction makes the server apply its own exchange bound three times in
/// sequence — reading the request, handing the frame to the recipient, writing the
/// answer — so this bound is more than three times the server's, and a live but
/// slow beacon is never reported as dead.
pub const BEACON_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// The most streams one side may have open to the other at once. It bounds the
/// beacon's per-connection state, and it is the number of introductions a
/// recipient can leave unread. A push beyond it waits for credit; a push that
/// cannot complete within the server's exchange bound is answered
/// [`BeaconError::UnknownPeer`] — the same answer an unregistered id gets — so a
/// live recipient that stops reading is reported as a payload the beacon did not
/// hand over, instead of stalling the sender. Nothing is stored for a later
/// attempt.
pub const MAX_CONCURRENT_STREAMS: u32 = 16;

/// How many bytes of one tunnel's stream the beacon buffers before the pair must be
/// reading: the bandwidth-delay product of the rate the beacon advertises for a tunnel
/// at a quarter second of round trip.
///
/// Flow control, not the link, is what a window this size stops being: a tunnel is
/// paced at four mebibytes a second, and at 250 ms of round trip that rate needs a
/// mebibyte in flight — so a smaller window would cap a tunnelled transfer far below
/// what the contract promises, and a 1 GiB file would take hours instead of minutes.
/// The connection's own window is this one plus a frame, so one control frame still fits
/// beside a tunnel that is using all of its window.
pub const TUNNEL_STREAM_WINDOW: u64 = 1024 * 1024;

/// What one connection's receive window is: [`TUNNEL_STREAM_WINDOW`] plus one
/// [`MAX_FRAME_BYTES`], so one control frame fits beside a tunnel using all of its stream
/// window.
///
/// It is also the send window the beacon's server bounds itself to, so one connection can make
/// it hold one window in each direction and no more: the beacon derives how many connections it
/// serves from two of these. The client keeps the transport's own send bound — what a peer
/// machine holds is not the beacon's — so this is a server figure and not a protocol one.
pub const CONNECTION_WINDOW: u64 = TUNNEL_STREAM_WINDOW + MAX_FRAME_BYTES as u64;

/// The domain separator of an introduction's signature: the sender's key, the addressee's name
/// and the payload.
const INTRODUCTION_DOMAIN: &[u8] = b"mahbot-peers introduction v1";

/// The domain separator of a tunnel request's signature: one machine's consent to
/// have the beacon carry its bytes to and from one peer.
const TUNNEL_DOMAIN: &[u8] = b"mahbot-peers beacon tunnel v1";

/// This machine's consent to a tunnel with `to`, for a beacon to verify.
#[must_use]
pub fn tunnel_signature(me: &Identity, to: PeerId) -> [u8; SIGNATURE_LEN] {
    me.sign(&tunnel_transcript(&me.fingerprint(), &to))
}

/// Whether `signature` is `from`'s consent to a tunnel with `to`.
///
/// The beacon verifies both sides' signatures before it carries a byte, so a
/// machine that did not ask for a peer is never carried to or from it — as long as
/// the beacon is honest, which is the only thing a signature checked by the beacon
/// can promise. `from` is the key the tunnel request's own connection presented, so the
/// signature is checked against the machine that is actually asking, not against a name
/// the frame claims.
#[must_use]
pub fn tunnel_consent(from: &PublicKey, to: PeerId, signature: &[u8; SIGNATURE_LEN]) -> bool {
    from.verify(&tunnel_transcript(&from.fingerprint(), &to), signature)
}

/// What a tunnel request's signature covers: both names, so consent for one peer
/// cannot be replayed as consent for another.
fn tunnel_transcript(from: &PeerId, to: &PeerId) -> Vec<u8> {
    let mut message = Vec::with_capacity(TUNNEL_DOMAIN.len() + 2 * FINGERPRINT_LEN);
    message.extend_from_slice(TUNNEL_DOMAIN);
    message.extend_from_slice(from.as_bytes());
    message.extend_from_slice(to.as_bytes());
    message
}

/// Why the beacon, or a session with it, refused something.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum BeaconError {
    /// The service is not running, or the connection to it is gone.
    Unavailable,
    /// The beacon has no room for another connection: it is serving as many machines as its
    /// share of the host's memory allows, and it refused this one rather than grow past that
    /// share. Nothing was registered: the beacon closes the connection instead of answering on
    /// it, so the fact arrives with the handshake or with the first request that meets the close.
    ///
    /// It is not [`Self::Unavailable`]: the beacon answered. A place can come free, so a later
    /// attempt may pass, and a person gives the beacon a machine with more memory.
    Full,
    /// The beacon did not hand the payload to the addressee: it holds no registration for it, or
    /// its live connection could not take the frame within the server's exchange bound. Either
    /// way nothing was stored for a later attempt. This is the beacon's answer about one
    /// delivery, not a statement about the peer: a lookup that missed is a different answer,
    /// [`Session::lookup`]'s `Ok(None)`, and the two are reported as themselves.
    UnknownPeer(PeerId),
    /// The payload is larger than [`MAX_PAYLOAD_BYTES`].
    PayloadTooLarge(usize),
    /// The peer speaks another protocol version. It names both — the version the beacon
    /// answered under and the one this client speaks — so a caller can report a mismatch
    /// instead of retrying a frame the peer cannot read.
    VersionMismatch {
        /// The version the beacon speaks.
        beacon: u8,
        /// The version this build speaks.
        spoken: u8,
    },
    /// The kind is not in the message set, or was sent in the wrong direction.
    UnknownMessage(u8),
    /// A frame or body is not what its kind implies.
    Malformed,
    /// The beacon refused the request and named why.
    Refused(Refusal),
    /// An introduction arrived under an id whose key did not sign it. The
    /// recipient refuses it; the beacon cannot repair it.
    UnauthenticatedIntroduction { from: PeerId },
    /// The introduction is authentic but names another machine as its addressee: the beacon
    /// relayed it to the wrong recipient. The frame itself is intact, so this is not
    /// [`Self::Malformed`].
    NotForThisMachine { intended: PeerId, me: PeerId },
    /// The beacon answered with a message this request does not expect. The name
    /// is the answer's, so a caller can see what it got instead.
    Unexpected(&'static str),
    /// The connection, handshake or TLS configuration failed. The message is the
    /// transport's.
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

/// The beacon protocol's disagreement, worded by `crate::version::disagreement`: the remedy is
/// this protocol's and not the peer's — a person updates the one beacon every machine speaks to.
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

/// One opaque blob handed to a peer, with the sender's public key and its signature over
/// everything the introduction says.
///
/// The payload is never read here. [`Introduction::is_authentic`] is what makes the sender
/// believable, and it is what makes the sender's name believable too: the name is the digest
/// of the key carried here, and the signature covers that key, the addressee's name and the
/// payload. A relay can therefore neither re-attribute nor alter an introduction — and the
/// receiving machine needs nothing but what the beacon hands it to check both.
///
/// The signature proves who sent it and that it was not altered; it does not prove
/// freshness. A relay can replay an old introduction, and the ceremony must
/// tolerate that — its fresh values are what make a replayed transcript fail to
/// match, not this signature.
#[derive(Clone, PartialEq, Eq)]
pub struct Introduction {
    public: PublicKey,
    to: PeerId,
    signature: [u8; SIGNATURE_LEN],
    payload: Vec<u8>,
}

impl Introduction {
    /// Build an introduction from its wire parts, refusing an oversized payload.
    ///
    /// The sender is the key's own digest, so no caller can build one whose name and key
    /// disagree.
    ///
    /// # Errors
    ///
    /// [`BeaconError::PayloadTooLarge`] with the payload's length.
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

    /// Build and sign an introduction from `signer` to `to`.
    ///
    /// # Errors
    ///
    /// [`BeaconError::PayloadTooLarge`] with the payload's length.
    pub fn signed(signer: &Identity, to: PeerId, payload: Vec<u8>) -> Result<Self, BeaconError> {
        let public = signer.public_key().clone();
        let signature = signer.sign(&transcript(&public, &to, &payload));
        Self::new(public, to, &signature, payload)
    }

    /// Who sent it: the digest of the key it carries.
    #[must_use]
    pub fn from(&self) -> PeerId {
        self.public.fingerprint()
    }

    /// Who it is for.
    #[must_use]
    pub const fn to(&self) -> PeerId {
        self.to
    }

    /// The sender's public key: what the signature is checked against.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// The sender's signature over the key, the addressee's name and the payload: 2420 bytes.
    #[must_use]
    pub const fn signature(&self) -> &[u8; SIGNATURE_LEN] {
        &self.signature
    }

    /// The opaque bytes. The beacon relays them without acting on them.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Whether the key this introduction carries signed this exact introduction.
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

/// What an introduction's signature covers: the sender's key, the addressee's name, and the
/// payload.
///
/// The key is the one thing that must be here — a signature that merely travelled beside a
/// key would authenticate nothing about it — and it binds the sender's own name, which is that
/// key's digest. The addressee's name is here so a relay cannot re-attribute an introduction or
/// forward one meant for another machine.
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

/// The one definition of the payload cap: the checked constructor and the frame
/// decoder both ask here, so the sender and the verifier cannot disagree about
/// what is too large.
fn check_payload_len(len: usize) -> Result<(), BeaconError> {
    if len > MAX_PAYLOAD_BYTES {
        Err(BeaconError::PayloadTooLarge(len))
    } else {
        Ok(())
    }
}

/// A client configuration that pins the beacon's key and presents `me`.
///
/// # Errors
///
/// [`BeaconError::Transport`] when rustls or quinn refuses the configuration.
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

/// The transport settings the protocol needs: the idle timeout, the keep-alive
/// interval that makes a quiet session survive it, the per-connection stream limit
/// that bounds the beacon's state, and the receive window a tunnel needs.
///
/// The receive window is not one frame per stream: a tunnel's stream carries the pair's
/// own traffic, and [`TUNNEL_STREAM_WINDOW`] is what keeps the beacon's flow control from
/// capping it below the rate the contract advertises. The connection's window is
/// [`CONNECTION_WINDOW`] — that window plus one frame, so one control frame fits beside a tunnel
/// using all of its window. Nothing else here advertises or buffers a channel the protocol would
/// not drain: no QUIC datagram is offered, and the largest control frame is [`MAX_FRAME_BYTES`].
/// Every connection advertises the window, so what the beacon can be made to hold is its
/// connection cap times one window in each direction: this one, and the send window its server
/// bounds itself to. The server differs in two respects — it accepts no unidirectional stream and
/// it bounds its send side — and says so where its own configuration is built.
///
/// # Errors
///
/// [`BeaconError::Transport`] when the idle timeout is out of range for QUIC.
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
    // Disabled, not merely unused: a buffer for a channel the protocol never
    // reads is memory a peer could pin, and `None` is what stops quinn from
    // advertising DATAGRAM support at all.
    transport.datagram_receive_buffer_size(None);
    Ok(transport)
}

/// The pin: exactly the beacon's fingerprint, byte for byte.
#[derive(Debug)]
struct PinnedBeacon(Fingerprint);

impl PeerPolicy for PinnedBeacon {
    fn trusts(&self, peer: &Fingerprint) -> bool {
        *peer == self.0
    }
}
