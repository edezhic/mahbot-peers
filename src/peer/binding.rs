//! The connection level's wire fact, and the one exchange that carries it: the version byte,
//! `PROTOCOL_VERSION`, followed by the fact's bytes, read before the connection is kept so a peer
//! of another build is never adopted. The fact is best effort; the version is not.

use std::fmt;
use std::time::Duration;

use quinn::{Connection, Runtime};

use crate::beacon::timeout;
use crate::peer::access::Fact;
use crate::peer::connect::Started;

/// It travels once per connection, as the first byte of this exchange, and in the two payloads a
/// pair has the beacon relay — the ceremony's and the punch's. Raising it moves every place at
/// once; the domain-separation labels ending in `v1` are labels, not versions.
pub const PROTOCOL_VERSION: u8 = 1;

const MAX_FACT_BYTES: usize = 1024;

pub const MAX_EXCHANGE_BYTES: usize = 1 + MAX_FACT_BYTES;

/// Every place that adopts a completed handshake starts it when the handshake completes, and a set
/// adopted together shares one. An accepted connection gets what is left of that handshake's
/// budget.
pub const EXCHANGE_BUDGET: Duration = Duration::from_secs(10);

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

pub(super) enum Greeting {
    Fact(Vec<u8>),
    Version { theirs: u8 },
    Unfinished,
}

/// The fact is best effort; the version is not, so a peer that said nothing is not adopted.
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
    let mut own = vec![PROTOCOL_VERSION];
    if let Some(fact) = local
        && let Ok(bytes) = fact.encode()
    {
        own.extend_from_slice(&bytes);
    }
    let bytes = match started {
        // Write first: the peer is waiting for our frame, and its read must complete with our
        // version even when it is the one that is wrong.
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
        // Read first, then write: the peer wrote before it read, and its read must complete with
        // our version whichever it sent.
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
