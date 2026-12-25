//! The connection level's wire fact, and the one exchange that carries it: the version byte,
//! `PROTOCOL_VERSION`, then the binding fact and the rights projection for the pair the connection
//! serves, read before the connection is kept so a peer of another build is never adopted. The
//! fact may be absent; the version and the projection are not.

use std::fmt;
use std::time::Duration;

use quinn::{Connection, Runtime};

use crate::beacon::timeout;
use crate::peer::access::Fact;
use crate::peer::connect::Started;
use crate::peer::held::{MAX_PROJECTION_BYTES, Projection};

/// It travels once per connection, as the first byte of this exchange, and in the two payloads a
/// pair has the beacon relay — the ceremony's and the punch's. Raising it moves every place at
/// once; the domain-separation labels ending in `v1` are labels, not versions.
pub const PROTOCOL_VERSION: u8 = 10;

const MAX_FACT_BYTES: usize = 1024;

/// The version byte, the fact's two-byte length, the fact and the projection.
pub const MAX_EXCHANGE_BYTES: usize = 1 + 2 + MAX_FACT_BYTES + MAX_PROJECTION_BYTES;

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
    Fact(Exchanged),
    Version { theirs: u8 },
    Unfinished,
}

/// What both sides of the exchange said: the peer's binding fact (empty when it sent none), its
/// projection for the pair, and this machine's own projection that went back.
pub(super) struct Exchanged {
    pub fact: Vec<u8>,
    pub theirs: Projection,
    pub ours: Projection,
}

/// The fact may be absent; the version and the projection are not, so a peer that said nothing or
/// a projection this build cannot read is not adopted.
pub(super) async fn exchange(
    connection: &Connection,
    local: Option<Fact>,
    projection: impl Fn() -> Projection + Send,
    started: Started,
    budget: Duration,
    runtime: &dyn Runtime,
) -> Greeting {
    timeout(
        runtime,
        budget,
        exchange_within(connection, local, projection, started),
    )
    .await
    .unwrap_or(Greeting::Unfinished)
}

async fn exchange_within(
    connection: &Connection,
    local: Option<Fact>,
    projection: impl Fn() -> Projection + Send,
    started: Started,
) -> Greeting {
    let fact = local.and_then(|fact| fact.encode().ok());
    let fact_len = fact.as_ref().map_or(0u16, |bytes| {
        u16::try_from(bytes.len()).expect("a fact fits")
    });
    let frame = |projection: &Projection| {
        let mut own = vec![PROTOCOL_VERSION];
        own.extend_from_slice(&fact_len.to_be_bytes());
        if let Some(bytes) = &fact {
            own.extend_from_slice(bytes);
        }
        own.extend_from_slice(&projection.encode());
        own
    };
    let (bytes, ours) = match started {
        // Write first: the peer is waiting for our frame, and its read must complete with our
        // version even when it is the one that is wrong.
        Started::Here => {
            let Ok((mut send, mut recv)) = connection.open_bi().await else {
                return Greeting::Unfinished;
            };
            let ours = projection();
            let own = frame(&ours);
            if send.write_all(&own).await.is_err() || send.finish().is_err() {
                return Greeting::Unfinished;
            }
            match recv.read_to_end(MAX_EXCHANGE_BYTES).await {
                Ok(bytes) => (bytes, ours),
                Err(_) => return Greeting::Unfinished,
            }
        }
        // Read first, then write: the peer wrote before it read, and its read must complete with
        // our version whichever it sent. The snapshot is taken after the peer's frame arrived, so
        // a right changed while the exchange was in flight is the one this frame carries.
        Started::There => {
            let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                return Greeting::Unfinished;
            };
            let Ok(bytes) = recv.read_to_end(MAX_EXCHANGE_BYTES).await else {
                return Greeting::Unfinished;
            };
            let ours = projection();
            let own = frame(&ours);
            if send.write_all(&own).await.is_err() || send.finish().is_err() {
                return Greeting::Unfinished;
            }
            (bytes, ours)
        }
    };
    let Some((&version, rest)) = bytes.split_first() else {
        return Greeting::Unfinished;
    };
    if version != PROTOCOL_VERSION {
        return Greeting::Version { theirs: version };
    }
    let Some((length, rest)) = rest.split_first_chunk::<2>() else {
        return Greeting::Unfinished;
    };
    let fact_len = usize::from(u16::from_be_bytes(*length));
    if fact_len > MAX_FACT_BYTES {
        return Greeting::Unfinished;
    }
    let Some((fact, rest)) = rest.split_at_checked(fact_len) else {
        return Greeting::Unfinished;
    };
    let Some(theirs) = Projection::decode(rest) else {
        return Greeting::Unfinished;
    };
    Greeting::Fact(Exchanged {
        fact: fact.to_vec(),
        theirs,
        ours,
    })
}
