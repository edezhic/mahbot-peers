//! The connection level's wire fact, and the one exchange that carries it.
//!
//! # What travels
//!
//! The binding is this machine's own decision about the pair. When a connection is
//! established, each side sends the fact it holds — a [`Fact`], or nothing — over one
//! bidirectional stream, and takes the other side's as a
//! [`crate::peer::Claim`]. The claim names the pair — on a machine with no binding it is
//! the only thing that names it — and grants nothing: nothing is allowed because another machine
//! said so.
//!
//! The frame is the version byte, [`PROTOCOL_VERSION`], followed by the fact's bytes. The version
//! byte is the one thing the exchange settles: a peer that sends another number speaks another
//! version of the peer protocol, and the connection is refused, naming both. The fact is best
//! effort — a peer may hold none and send the version alone, and a fact can be re-sent on the next
//! connection — so a fact this build cannot encode never fails a connection; a stream that ends
//! with nothing on it does, because then no version was read.
//!
//! # Why the exchange runs before adoption
//!
//! The version is authoritative, so it must be read before the connection is kept: a peer that
//! speaks another version is never adopted, and the dial answers a typed fact instead of "no
//! path". A peer that does not finish the exchange is not adopted either — nothing was read, so
//! nothing is assumed — and its address is one the dial failed at. The whole exchange is bounded
//! by [`EXCHANGE_BUDGET`] of the injected runtime's time, so a peer that opens a stream and
//! stalls cannot park a task.
//!
//! # What the exchange is not
//!
//! It is not the pair's traffic. A connection that only exchanged its binding and then died
//! carried nothing, and `peer::connect` judges it so because the exchange's frames are already
//! inside the counters it samples at adoption.

use std::fmt;
use std::time::Duration;

use quinn::{Connection, Runtime};

use crate::beacon::timeout;
use crate::peer::access::Fact;
use crate::peer::connect::Started;

/// The version of the peer protocol this build speaks.
///
/// It travels once per connection, as the first byte of this exchange — which runs before
/// adoption, so a peer that speaks another version is never adopted — and in the two payloads a
/// pair has the beacon relay, the ceremony's and the punch's, because those are peer payloads that
/// never touch a connection. Raising it is one deliberate act that moves every place at once. The
/// domain-separation labels that end in `v1` are labels and not versions — one of them derives the
/// six symbols a pairing comparison shows — so they never move with this number.
pub const PROTOCOL_VERSION: u8 = 1;

/// The most bytes one fact may be read with.
///
/// A fact this build writes is under five hundred bytes; the cap keeps a peer from making the
/// reader allocate by opening a stream and writing.
const MAX_FACT_BYTES: usize = 1024;

/// The most bytes one side may send in the exchange: the version byte and the largest fact.
pub const MAX_EXCHANGE_BYTES: usize = 1 + MAX_FACT_BYTES;

/// How long one exchange may take, measured by the injected runtime.
///
/// Every place that adopts a completed handshake starts it when that handshake completes — a
/// direct dial, the punch and the tunnel — and a set of connections adopted together shares one,
/// so the network waiting before a handshake cannot eat it. An accepted connection gets what is
/// left of the handshake's own budget, capped at this one, floored at `connect::EXCHANGE_FLOOR` and
/// measured after the record read; `accept` in `peer::connect` states what that bounds.
pub const EXCHANGE_BUDGET: Duration = Duration::from_secs(10);

/// The peer protocol's disagreement, worded by `crate::version::disagreement`: the remedy is this
/// protocol's — a person runs the same build on both machines.
pub(crate) fn version_disagreement(
    f: &mut fmt::Formatter<'_>,
    spoken: u8,
    theirs: u8,
) -> fmt::Result {
    crate::version::disagreement(
        f,
        "peer",
        spoken,
        theirs,
        "a person runs the same version on both machines",
    )
}

/// What the peer's half of the exchange said.
pub(super) enum Greeting {
    /// The peer speaks this build's version. Its fact is as it arrived; empty when the peer sent
    /// none.
    Fact(Vec<u8>),
    /// The peer speaks another version of the peer protocol.
    Version {
        /// The version the peer speaks.
        theirs: u8,
    },
    /// No version was read: the stream failed, the peer finished it without writing, or the budget
    /// passed.
    Unfinished,
}

/// Exchange the connection level's version and fact over a live connection, within `budget`.
///
/// The answer is the peer's fact when it speaks this build's version, the version it speaks
/// otherwise, and [`Greeting::Unfinished`] when no version was read: the stream failed, or the peer
/// finished it without writing. The fact is best effort; the version is not — a peer that said
/// nothing at all is not one this build knows how to talk to, and the caller does not adopt it.
pub(super) async fn exchange(
    connection: &Connection,
    local: Option<Fact>,
    started: Started,
    budget: Duration,
    runtime: &dyn Runtime,
) -> Greeting {
    timeout(runtime, budget, exchange_within(connection, local, started))
        .await
        .unwrap_or(Greeting::Unfinished)
}

async fn exchange_within(
    connection: &Connection,
    local: Option<Fact>,
    started: Started,
) -> Greeting {
    // A fact this build cannot encode is one it does not send: the refusal is
    // unreachable for a fact built from labels and a moment, and a peer is better
    // served by the next connection than by a connection failed here. The version byte
    // still travels, so the peer reads a number it understands.
    let mut own = vec![PROTOCOL_VERSION];
    if let Some(fact) = local
        && let Ok(bytes) = fact.encode()
    {
        own.extend_from_slice(&bytes);
    }
    let bytes = match started {
        // Write first: the peer, which accepted the stream, is waiting for our frame, and its
        // own read must complete with our version even when it is the one that is wrong.
        Started::Here => {
            let Ok((mut send, mut recv)) = connection.open_bi().await else {
                return Greeting::Unfinished;
            };
            if send.write_all(&own).await.is_err() || send.finish().is_err() {
                return Greeting::Unfinished;
            }
            match recv.read_to_end(MAX_EXCHANGE_BYTES).await {
                Ok(bytes) => bytes,
                Err(_) => return Greeting::Unfinished,
            }
        }
        // Read first, then write, then decide: the peer opened the stream and wrote before it
        // read, and its read must complete with our version whichever version it sent.
        Started::There => {
            let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                return Greeting::Unfinished;
            };
            let Ok(bytes) = recv.read_to_end(MAX_EXCHANGE_BYTES).await else {
                return Greeting::Unfinished;
            };
            if send.write_all(&own).await.is_err() || send.finish().is_err() {
                return Greeting::Unfinished;
            }
            bytes
        }
    };
    match bytes.split_first() {
        Some((&PROTOCOL_VERSION, fact)) => Greeting::Fact(fact.to_vec()),
        Some((&theirs, _)) => Greeting::Version { theirs },
        None => Greeting::Unfinished,
    }
}
