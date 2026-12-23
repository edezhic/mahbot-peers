//! The beacon's closed message set, as bytes: one frame is `[version][kind][body_len u32][body]`.
//! The set is closed: an unlisted kind, a body not exactly the length its kind implies, or a second
//! frame on a stream is refused. A tunnel request's answer is read with [`Frame::read_open`], after
//! which the same stream carries opaque bytes both ways. Frames name handles, never fingerprints,
//! and the introduction a frame carries is already sealed to its recipient.

// The rig builds and reads raw frames; a default build reaches them through the beacon client.
#![cfg_attr(not(feature = "internals"), allow(dead_code))]

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;

use quinn::{RecvStream, SendStream};

use super::{BeaconError, Handle, MAX_KEY_BLOB_BYTES, MAX_SEALED_BYTES};

/// The ALPN does not carry it: a change to the message set bumps this number only.
pub const PROTOCOL_VERSION: u8 = 2;

/// The largest frame this protocol reads or writes, header included; a bigger announcement is
/// refused.
pub const MAX_FRAME_BYTES: usize = 16 * 1024;

const HEADER_BYTES: usize = 6;

const HANDLE_LEN: usize = super::HANDLE_LEN;

/// The largest frame this set can produce is an introduction request; this assertion keeps a wider
/// key, signature or payload from outgrowing the sealed blob the frame carries.
const _: () = assert!(HEADER_BYTES + HANDLE_LEN + 4 + MAX_SEALED_BYTES <= MAX_FRAME_BYTES);

/// A registration's body is one handle and one key blob.
const _: () = assert!(HEADER_BYTES + HANDLE_LEN + 4 + MAX_KEY_BLOB_BYTES <= MAX_FRAME_BYTES);

/// A tunnel's stream is reset with this at the beacon's byte limit; nothing else is said but a
/// reset.
pub const TUNNEL_LIMIT_CODE: u32 = 1;

/// A tunnel's stream is reset with this when the other machine's connection ended, not the
/// beacon's.
pub const TUNNEL_PEER_GONE_CODE: u32 = 2;

/// A tunnel's streams are reset with this when the beacon's place for the pair ran out.
pub const TUNNEL_EXPIRED_CODE: u32 = 3;

/// A connection is closed with this when the beacon has no room for another machine.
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

    /// A second frame on the same stream is refused, which is what makes the set closed; the
    /// exception is a tunnel request, whose stream goes on to carry opaque bytes both ways, so the
    /// server reads that request with this method and the client reads its answer with
    /// [`Frame::read_open`].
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
        let body_len = body_length(header)?;
        let mut bytes = vec![0u8; HEADER_BYTES + body_len];
        bytes[..HEADER_BYTES].copy_from_slice(&header);
        recv.read_exact(&mut bytes[HEADER_BYTES..])
            .await
            .map_err(|error| read_error(&error))?;
        Self::parse(&bytes)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, BeaconError> {
        let Some(header) = bytes.first_chunk::<HEADER_BYTES>() else {
            return Err(BeaconError::Malformed);
        };
        if bytes.len() > MAX_FRAME_BYTES || bytes.len() - HEADER_BYTES != body_length(*header)? {
            return Err(BeaconError::Malformed);
        }
        Ok(Self {
            version: bytes[0],
            kind: bytes[1],
            body: bytes[HEADER_BYTES..].to_vec(),
        })
    }
}

/// The body length a frame header states, refusing one too long for a whole frame.
fn body_length(header: [u8; HEADER_BYTES]) -> Result<usize, BeaconError> {
    let len = usize::try_from(u32::from_be_bytes([
        header[2], header[3], header[4], header[5],
    ]))
    .map_err(|_| BeaconError::Malformed)?;
    if len > MAX_FRAME_BYTES - HEADER_BYTES {
        return Err(BeaconError::Malformed);
    }
    Ok(len)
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
    /// No address travels in the frame: the address is the path's. The handle is one-way over the
    /// fingerprint, and the key material is sealed under a key derived from that fingerprint.
    Register {
        handle: Handle,
        key: Vec<u8>,
    },
    Lookup(Handle),
    ObservedAddress,
    /// The frame carries no key: the blob is sealed to the addressee and only its machine opens it.
    Introduce {
        to: Handle,
        blob: Vec<u8>,
    },
    /// The beacon pairs two machines only when each has asked for the other's handle.
    Tunnel {
        from: Handle,
        to: Handle,
    },
}

impl Request {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let (kind, body) = match self {
            Self::Register { handle, key } => {
                let mut body = Vec::with_capacity(HANDLE_LEN + 4 + key.len());
                body.extend_from_slice(handle.as_bytes());
                body.extend_from_slice(&u32::try_from(key.len()).unwrap_or(u32::MAX).to_be_bytes());
                body.extend_from_slice(key);
                (kind::REGISTER, body)
            }
            Self::Lookup(handle) => (kind::LOOKUP, handle.as_bytes().to_vec()),
            Self::ObservedAddress => (kind::OBSERVED_ADDRESS, Vec::new()),
            Self::Introduce { to, blob } => {
                let mut body = Vec::with_capacity(HANDLE_LEN + 4 + blob.len());
                body.extend_from_slice(to.as_bytes());
                body.extend_from_slice(
                    &u32::try_from(blob.len()).unwrap_or(u32::MAX).to_be_bytes(),
                );
                body.extend_from_slice(blob);
                (kind::INTRODUCE, body)
            }
            Self::Tunnel { from, to } => {
                let mut body = Vec::with_capacity(2 * HANDLE_LEN);
                body.extend_from_slice(from.as_bytes());
                body.extend_from_slice(to.as_bytes());
                (kind::TUNNEL, body)
            }
        };
        Frame::new(PROTOCOL_VERSION, kind, body).encode()
    }

    pub fn decode(frame: &Frame) -> Result<Self, BeaconError> {
        let mut body = Reader::new(frame.body());
        let request = match frame.kind() {
            kind::REGISTER => {
                let handle = body.handle()?;
                let key = body.blob(MAX_KEY_BLOB_BYTES)?;
                body.finish()?;
                Self::Register { handle, key }
            }
            kind::LOOKUP => {
                let handle = body.handle()?;
                body.finish()?;
                Self::Lookup(handle)
            }
            kind::OBSERVED_ADDRESS => {
                body.finish()?;
                Self::ObservedAddress
            }
            kind::INTRODUCE => {
                let to = body.handle()?;
                let blob = body.blob(MAX_SEALED_BYTES)?;
                body.finish()?;
                Self::Introduce { to, blob }
            }
            kind::TUNNEL => {
                let from = body.handle()?;
                let to = body.handle()?;
                body.finish()?;
                Self::Tunnel { from, to }
            }
            other => return Err(BeaconError::UnknownMessage(other)),
        };
        Ok(request)
    }
}

/// What a lookup answers for a live registration: the address the beacon observed and the sealed
/// key material the registration left.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Found {
    pub address: SocketAddr,
    pub key: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Response {
    Registered {
        lifetime: Duration,
    },
    Address(Option<Found>),
    Observed(SocketAddr),
    /// Written to the addressee's connection, which is not proof its application read it:
    /// at-least-once.
    Delivered,
    /// Nothing was stored: no registration for the handle, or its connection could not take the
    /// frame.
    UnknownPeer(Handle),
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
            Self::Address(found) => (kind::ADDRESS, encode_found(found.as_ref())),
            Self::Observed(address) => (kind::OBSERVED, encode_address(*address)),
            Self::Delivered => (kind::DELIVERED, Vec::new()),
            Self::UnknownPeer(handle) => (kind::UNKNOWN_PEER, handle.as_bytes().to_vec()),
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
                let found = body.found()?;
                body.finish()?;
                Self::Address(found)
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
                let handle = body.handle()?;
                body.finish()?;
                Self::UnknownPeer(handle)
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
    /// Sealed to the addressee: the beacon knows only that a blob of this size arrived.
    Introduction { blob: Vec<u8> },
}

impl Push {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let Self::Introduction { blob } = self;
        let mut body = Vec::with_capacity(4 + blob.len());
        body.extend_from_slice(&u32::try_from(blob.len()).unwrap_or(u32::MAX).to_be_bytes());
        body.extend_from_slice(blob);
        Frame::new(PROTOCOL_VERSION, kind::INTRODUCTION, body).encode()
    }

    pub fn decode(frame: &Frame) -> Result<Self, BeaconError> {
        if frame.kind() != kind::INTRODUCTION {
            return Err(BeaconError::UnknownMessage(frame.kind()));
        }
        let mut body = Reader::new(frame.body());
        let blob = body.blob(MAX_SEALED_BYTES)?;
        body.finish()?;
        Ok(Self::Introduction { blob })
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
            Self::TunnelCarried => 8,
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
            8 => Ok(Self::TunnelCarried),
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

    fn u16(&mut self) -> Result<u16, BeaconError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn handle(&mut self) -> Result<Handle, BeaconError> {
        Handle::from_bytes(self.take(HANDLE_LEN)?).ok_or(BeaconError::Malformed)
    }

    fn blob(&mut self, max: usize) -> Result<Vec<u8>, BeaconError> {
        let len = usize::try_from(self.u32()?).unwrap_or(usize::MAX);
        if len > max {
            return Err(BeaconError::PayloadTooLarge(len));
        }
        Ok(self.take(len)?.to_vec())
    }

    fn found(&mut self) -> Result<Option<Found>, BeaconError> {
        match self.u8()? {
            0 => Ok(None),
            1 => {
                let address = self.address()?;
                let key = self.blob(MAX_KEY_BLOB_BYTES)?;
                Ok(Some(Found { address, key }))
            }
            _ => Err(BeaconError::Malformed),
        }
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

    fn finish(self) -> Result<(), BeaconError> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err(BeaconError::Malformed)
        }
    }
}

fn encode_found(found: Option<&Found>) -> Vec<u8> {
    match found {
        None => vec![0],
        Some(found) => {
            let mut bytes = vec![1];
            bytes.extend_from_slice(&encode_address(found.address));
            bytes.extend_from_slice(
                &u32::try_from(found.key.len())
                    .unwrap_or(u32::MAX)
                    .to_be_bytes(),
            );
            bytes.extend_from_slice(&found.key);
            bytes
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
