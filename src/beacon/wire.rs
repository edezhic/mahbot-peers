//! The beacon's closed message set, as bytes: one frame is `[version][kind][body_len u32][body]`.
//! The set is closed: an unlisted kind, a body not exactly the length its kind implies, or a second
//! frame on a stream is refused. A tunnel request's answer is read with [`Frame::read_open`], after
//! which the same stream carries opaque bytes both ways.

// The rig builds and reads raw frames; a default build reaches them through the beacon client.
#![cfg_attr(not(feature = "internals"), allow(dead_code))]

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;

use quinn::{RecvStream, SendStream};

use super::{BeaconError, Introduction};
use crate::identity::{
    FINGERPRINT_LEN, Fingerprint, PUBLIC_KEY_LEN, PeerId, PublicKey, SIGNATURE_LEN,
};

/// The ALPN does not carry it: a change to the message set bumps this number only.
pub const PROTOCOL_VERSION: u8 = 1;

/// The largest frame this protocol reads or writes, header included; a bigger announcement is
/// refused.
pub const MAX_FRAME_BYTES: usize = 16 * 1024;

const HEADER_BYTES: usize = 6;

/// The largest frame this set can produce is an introduction push; this assertion keeps a wider key
/// or a longer signature from outgrowing the frame limit.
const _: () = assert!(
    HEADER_BYTES + PUBLIC_KEY_LEN + FINGERPRINT_LEN + SIGNATURE_LEN + 4 + super::MAX_PAYLOAD_BYTES
        <= MAX_FRAME_BYTES
);

/// A tunnel's stream is reset with this at the beacon's byte limit; nothing else is said but a
/// reset.
pub const TUNNEL_LIMIT_CODE: u32 = 1;

/// A tunnel's stream is reset with this when the other machine's connection ended, not the
/// beacon's.
pub const TUNNEL_PEER_GONE_CODE: u32 = 2;

/// A tunnel's streams are reset with this when the beacon's place for the pair ran out.
pub const TUNNEL_EXPIRED_CODE: u32 = 3;

/// A connection is closed with this when the beacon has no room; a beacon stopping sends the same
/// refusal.
pub const FULL_CODE: u32 = 4;

pub const FULL_REASON: &[u8] = b"the beacon has no room for another machine";

/// Requests, answers and pushes occupy separate ranges, so a wrong-way message is an unknown kind.
mod kind {
    pub const REGISTER: u8 = 0x01;
    pub const LOOKUP: u8 = 0x02;
    pub const OBSERVED_ADDRESS: u8 = 0x03;
    pub const INTRODUCE: u8 = 0x04;
    pub const TUNNEL: u8 = 0x05;

    pub const REGISTERED: u8 = 0x81;
    pub const ADDRESS: u8 = 0x82;
    pub const OBSERVED: u8 = 0x83;
    pub const DELIVERED: u8 = 0x84;
    pub const UNKNOWN_PEER: u8 = 0x85;
    pub const TUNNELED: u8 = 0x86;
    pub const REFUSED: u8 = 0x8F;

    pub const INTRODUCTION: u8 = 0xC1;
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Frame {
    version: u8,
    kind: u8,
    body: Vec<u8>,
}

impl Frame {
    #[must_use]
    pub fn new(version: u8, kind: u8, body: Vec<u8>) -> Self {
        Self {
            version,
            kind,
            body,
        }
    }

    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    #[must_use]
    pub const fn kind(&self) -> u8 {
        self.kind
    }

    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The decoders read the body only after the caller checked the version.
    pub fn require_version(&self) -> Result<(), BeaconError> {
        if self.version == PROTOCOL_VERSION {
            Ok(())
        } else {
            Err(BeaconError::VersionMismatch {
                beacon: self.version,
                spoken: PROTOCOL_VERSION,
            })
        }
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let len = u32::try_from(self.body.len()).unwrap_or(u32::MAX);
        let mut bytes = Vec::with_capacity(HEADER_BYTES + self.body.len());
        bytes.push(self.version);
        bytes.push(self.kind);
        bytes.extend_from_slice(&len.to_be_bytes());
        bytes.extend_from_slice(&self.body);
        bytes
    }

    /// A second frame on the same stream is refused, which is what makes the set closed.
    pub async fn read(recv: &mut RecvStream) -> Result<Self, BeaconError> {
        let frame = Self::read_open(recv).await?;
        if frame.kind() != kind::TUNNEL {
            let mut trailing = [0u8; 1];
            match recv.read(&mut trailing).await {
                Ok(None | Some(0)) => {}
                Err(error) => return Err(trailing_error(&error)),
                _ => return Err(BeaconError::Malformed),
            }
        }
        Ok(frame)
    }

    pub async fn read_open(recv: &mut RecvStream) -> Result<Self, BeaconError> {
        let mut header = [0u8; HEADER_BYTES];
        recv.read_exact(&mut header)
            .await
            .map_err(|error| read_error(&error))?;
        let body_len = usize::try_from(u32::from_be_bytes([
            header[2], header[3], header[4], header[5],
        ]))
        .unwrap_or(usize::MAX);
        if body_len > MAX_FRAME_BYTES - HEADER_BYTES {
            return Err(BeaconError::Malformed);
        }
        let mut bytes = vec![0u8; HEADER_BYTES + body_len];
        bytes[..HEADER_BYTES].copy_from_slice(&header);
        recv.read_exact(&mut bytes[HEADER_BYTES..])
            .await
            .map_err(|error| read_error(&error))?;
        Self::parse(&bytes)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, BeaconError> {
        if bytes.len() < HEADER_BYTES || bytes.len() > MAX_FRAME_BYTES {
            return Err(BeaconError::Malformed);
        }
        let body_len =
            usize::try_from(u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]))
                .unwrap_or(usize::MAX);
        if bytes.len() != HEADER_BYTES + body_len {
            return Err(BeaconError::Malformed);
        }
        Ok(Self {
            version: bytes[0],
            kind: bytes[1],
            body: bytes[HEADER_BYTES..].to_vec(),
        })
    }
}

/// A stream that ended early is malformed; one reset or lost is a dead exchange, not a frame
/// problem.
fn read_error(error: &quinn::ReadExactError) -> BeaconError {
    match error {
        quinn::ReadExactError::FinishedEarly(_) => BeaconError::Malformed,
        quinn::ReadExactError::ReadError(error) => trailing_error(error),
    }
}

fn trailing_error(error: &quinn::ReadError) -> BeaconError {
    match error {
        quinn::ReadError::Reset(_)
        | quinn::ReadError::ConnectionLost(_)
        | quinn::ReadError::ClosedStream => BeaconError::Unavailable,
        quinn::ReadError::IllegalOrderedRead | quinn::ReadError::ZeroRttRejected => {
            BeaconError::Malformed
        }
    }
}

pub async fn write(send: &mut SendStream, bytes: &[u8]) -> Result<(), BeaconError> {
    send.write_all(bytes)
        .await
        .map_err(|_| BeaconError::Unavailable)?;
    send.finish().map_err(|_| BeaconError::Unavailable)
}

pub async fn write_open(send: &mut SendStream, bytes: &[u8]) -> Result<(), BeaconError> {
    send.write_all(bytes)
        .await
        .map_err(|_| BeaconError::Unavailable)
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Request {
    /// No address and no id travel in the frame: the key is the connection's, the address the
    /// path's.
    Register,
    Lookup(PeerId),
    ObservedAddress,
    /// The frame carries no key: the beacon takes the caller's from the handshake and puts it on
    /// the push.
    Introduce {
        to: PeerId,
        signature: [u8; SIGNATURE_LEN],
        payload: Vec<u8>,
    },
    /// The beacon pairs two machines only when each has signed a request naming the other.
    Tunnel {
        to: PeerId,
        signature: [u8; SIGNATURE_LEN],
    },
}

impl Request {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let (kind, body) = match self {
            Self::Register => (kind::REGISTER, Vec::new()),
            Self::Lookup(id) => (kind::LOOKUP, id.as_bytes().to_vec()),
            Self::ObservedAddress => (kind::OBSERVED_ADDRESS, Vec::new()),
            Self::Introduce {
                to,
                signature,
                payload,
            } => {
                let mut body =
                    Vec::with_capacity(FINGERPRINT_LEN + SIGNATURE_LEN + 4 + payload.len());
                body.extend_from_slice(to.as_bytes());
                body.extend_from_slice(signature);
                body.extend_from_slice(
                    &u32::try_from(payload.len())
                        .unwrap_or(u32::MAX)
                        .to_be_bytes(),
                );
                body.extend_from_slice(payload);
                (kind::INTRODUCE, body)
            }
            Self::Tunnel { to, signature } => {
                let mut body = Vec::with_capacity(FINGERPRINT_LEN + SIGNATURE_LEN);
                body.extend_from_slice(to.as_bytes());
                body.extend_from_slice(signature);
                (kind::TUNNEL, body)
            }
        };
        Frame::new(PROTOCOL_VERSION, kind, body).encode()
    }

    pub fn decode(frame: &Frame) -> Result<Self, BeaconError> {
        let mut body = Reader::new(frame.body());
        let request = match frame.kind() {
            kind::REGISTER => {
                body.finish()?;
                Self::Register
            }
            kind::LOOKUP => {
                let id = body.peer_id()?;
                body.finish()?;
                Self::Lookup(id)
            }
            kind::OBSERVED_ADDRESS => {
                body.finish()?;
                Self::ObservedAddress
            }
            kind::INTRODUCE => {
                let to = body.peer_id()?;
                let signature = body.signature()?;
                let payload = body.payload()?;
                body.finish()?;
                Self::Introduce {
                    to,
                    signature,
                    payload,
                }
            }
            kind::TUNNEL => {
                let to = body.peer_id()?;
                let signature = body.signature()?;
                body.finish()?;
                Self::Tunnel { to, signature }
            }
            other => return Err(BeaconError::UnknownMessage(other)),
        };
        Ok(request)
    }

    pub(crate) fn introduce(introduction: Introduction) -> Self {
        let Introduction {
            to,
            signature,
            payload,
            ..
        } = introduction;
        Self::Introduce {
            to,
            signature,
            payload,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Response {
    Registered {
        lifetime: Duration,
    },
    Address(Option<SocketAddr>),
    Observed(SocketAddr),
    /// Written to the addressee's connection, which is not proof its application read it:
    /// at-least-once.
    Delivered,
    /// Nothing was stored: no registration for the id, or its connection could not take the frame.
    UnknownPeer(PeerId),
    Tunneled,
    Refused(Refusal),
}

impl Response {
    pub(crate) const fn name(&self) -> &'static str {
        match self {
            Self::Registered { .. } => "Registered",
            Self::Address(_) => "Address",
            Self::Observed(_) => "Observed",
            Self::Delivered => "Delivered",
            Self::UnknownPeer(_) => "UnknownPeer",
            Self::Tunneled => "Tunneled",
            Self::Refused(_) => "Refused",
        }
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let (kind, body) = match self {
            Self::Registered { lifetime } => {
                let seconds = u32::try_from(lifetime.as_secs()).unwrap_or(u32::MAX);
                (kind::REGISTERED, seconds.to_be_bytes().to_vec())
            }
            Self::Address(address) => (kind::ADDRESS, encode_optional_address(*address)),
            Self::Observed(address) => (kind::OBSERVED, encode_address(*address)),
            Self::Delivered => (kind::DELIVERED, Vec::new()),
            Self::UnknownPeer(id) => (kind::UNKNOWN_PEER, id.as_bytes().to_vec()),
            Self::Tunneled => (kind::TUNNELED, Vec::new()),
            Self::Refused(refusal) => (kind::REFUSED, vec![refusal.code()]),
        };
        Frame::new(PROTOCOL_VERSION, kind, body).encode()
    }

    pub fn decode(frame: &Frame) -> Result<Self, BeaconError> {
        let mut body = Reader::new(frame.body());
        let response = match frame.kind() {
            kind::REGISTERED => {
                let seconds = body.u32()?;
                body.finish()?;
                Self::Registered {
                    lifetime: Duration::from_secs(u64::from(seconds)),
                }
            }
            kind::ADDRESS => {
                let address = body.optional_address()?;
                body.finish()?;
                Self::Address(address)
            }
            kind::OBSERVED => {
                let address = body.address()?;
                body.finish()?;
                Self::Observed(address)
            }
            kind::DELIVERED => {
                body.finish()?;
                Self::Delivered
            }
            kind::UNKNOWN_PEER => {
                let id = body.peer_id()?;
                body.finish()?;
                Self::UnknownPeer(id)
            }
            kind::TUNNELED => {
                body.finish()?;
                Self::Tunneled
            }
            kind::REFUSED => {
                let refusal = Refusal::decode(body.u8()?)?;
                body.finish()?;
                Self::Refused(refusal)
            }
            other => return Err(BeaconError::UnknownMessage(other)),
        };
        Ok(response)
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Push {
    /// The key is the caller's as its connection presented it, so the addressee's check catches a
    /// forgery.
    Introduction {
        public: PublicKey,
        to: PeerId,
        signature: [u8; SIGNATURE_LEN],
        payload: Vec<u8>,
    },
}

impl Push {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let Self::Introduction {
            public,
            to,
            signature,
            payload,
        } = self;
        let mut body = Vec::with_capacity(
            PUBLIC_KEY_LEN + FINGERPRINT_LEN + SIGNATURE_LEN + 4 + payload.len(),
        );
        body.extend_from_slice(public.as_bytes());
        body.extend_from_slice(to.as_bytes());
        body.extend_from_slice(signature);
        body.extend_from_slice(
            &u32::try_from(payload.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        body.extend_from_slice(payload);
        Frame::new(PROTOCOL_VERSION, kind::INTRODUCTION, body).encode()
    }

    pub fn decode(frame: &Frame) -> Result<Self, BeaconError> {
        if frame.kind() != kind::INTRODUCTION {
            return Err(BeaconError::UnknownMessage(frame.kind()));
        }
        let mut body = Reader::new(frame.body());
        let public = body.public_key()?;
        let to = body.peer_id()?;
        let signature = body.signature()?;
        let payload = body.payload()?;
        body.finish()?;
        Ok(Self::Introduction {
            public,
            to,
            signature,
            payload,
        })
    }
}

/// The set is closed like the messages it answers: an unknown code is reported as an unknown
/// message.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    VersionMismatch,
    UnknownMessage,
    Malformed,
    PayloadTooLarge,
    /// The exchange did not complete within the beacon's bound.
    Slow,
    /// The peer named in a tunnel request is not asking for this machine at this moment.
    TunnelNotAsked,
    TunnelFull,
    /// The beacon already carries a tunnel for this pair: a second request has nothing to pair
    /// with.
    TunnelCarried,
    TunnelSignature,
}

impl Refusal {
    const fn code(self) -> u8 {
        match self {
            Self::VersionMismatch => 1,
            Self::UnknownMessage => 2,
            Self::Malformed => 3,
            Self::PayloadTooLarge => 4,
            Self::Slow => 5,
            Self::TunnelNotAsked => 6,
            Self::TunnelFull => 7,
            Self::TunnelSignature => 8,
            Self::TunnelCarried => 9,
        }
    }

    const fn decode(code: u8) -> Result<Self, BeaconError> {
        match code {
            1 => Ok(Self::VersionMismatch),
            2 => Ok(Self::UnknownMessage),
            3 => Ok(Self::Malformed),
            4 => Ok(Self::PayloadTooLarge),
            5 => Ok(Self::Slow),
            6 => Ok(Self::TunnelNotAsked),
            7 => Ok(Self::TunnelFull),
            8 => Ok(Self::TunnelSignature),
            9 => Ok(Self::TunnelCarried),
            other => Err(BeaconError::UnknownMessage(other)),
        }
    }
}

/// Every read is length-checked, so a body of the wrong shape is [`BeaconError::Malformed`].
struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], BeaconError> {
        if self.bytes.len() < len {
            return Err(BeaconError::Malformed);
        }
        let (taken, rest) = self.bytes.split_at(len);
        self.bytes = rest;
        Ok(taken)
    }

    fn u8(&mut self) -> Result<u8, BeaconError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, BeaconError> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn peer_id(&mut self) -> Result<PeerId, BeaconError> {
        let bytes = self.take(FINGERPRINT_LEN)?;
        let mut id = [0u8; FINGERPRINT_LEN];
        id.copy_from_slice(bytes);
        Ok(Fingerprint::from_digest(id))
    }

    fn public_key(&mut self) -> Result<PublicKey, BeaconError> {
        PublicKey::from_spki(self.take(PUBLIC_KEY_LEN)?).ok_or(BeaconError::Malformed)
    }

    fn signature(&mut self) -> Result<[u8; SIGNATURE_LEN], BeaconError> {
        let bytes = self.take(SIGNATURE_LEN)?;
        let mut signature = [0u8; SIGNATURE_LEN];
        signature.copy_from_slice(bytes);
        Ok(signature)
    }

    fn payload(&mut self) -> Result<Vec<u8>, BeaconError> {
        let len = usize::try_from(self.u32()?).unwrap_or(usize::MAX);
        super::check_payload_len(len)?;
        Ok(self.take(len)?.to_vec())
    }

    fn address(&mut self) -> Result<SocketAddr, BeaconError> {
        match self.u8()? {
            4 => {
                let octets = self.take(4)?;
                let port = self.u16()?;
                Ok(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]),
                    port,
                )))
            }
            6 => {
                let octets = self.take(16)?;
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(octets);
                let port = self.u16()?;
                let flowinfo = self.u32()?;
                let scope_id = self.u32()?;
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(bytes),
                    port,
                    flowinfo,
                    scope_id,
                )))
            }
            _ => Err(BeaconError::Malformed),
        }
    }

    fn optional_address(&mut self) -> Result<Option<SocketAddr>, BeaconError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.address()?)),
            _ => Err(BeaconError::Malformed),
        }
    }

    fn u16(&mut self) -> Result<u16, BeaconError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn finish(self) -> Result<(), BeaconError> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err(BeaconError::Malformed)
        }
    }
}

fn encode_address(address: SocketAddr) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(1 + 16 + 2 + 8);
    match address {
        SocketAddr::V4(v4) => {
            bytes.push(4);
            bytes.extend_from_slice(&v4.ip().octets());
            bytes.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            bytes.push(6);
            bytes.extend_from_slice(&v6.ip().octets());
            bytes.extend_from_slice(&v6.port().to_be_bytes());
            // A link-local address is meaningless without its scope, so both extra fields travel.
            bytes.extend_from_slice(&v6.flowinfo().to_be_bytes());
            bytes.extend_from_slice(&v6.scope_id().to_be_bytes());
        }
    }
    bytes
}

fn encode_optional_address(address: Option<SocketAddr>) -> Vec<u8> {
    match address {
        Some(address) => {
            let mut bytes = vec![1];
            bytes.extend_from_slice(&encode_address(address));
            bytes
        }
        None => vec![0],
    }
}
