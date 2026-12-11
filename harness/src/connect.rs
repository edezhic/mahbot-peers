//! Connecting two machines over the simulated link.
//!
//! A connection attempt drives the clock itself, because nothing else would: a lost handshake
//! datagram is retransmitted by a quinn timer, and a timer only fires when time moves. One machine
//! may serve several dialers at once, so each attempt takes only its own dialer's connection.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::internals::net::{self, TransportError};
use mahbot_peers::internals::peer::{ConnectFailure, Connections, RecordStore, Recovery};
use mahbot_peers::internals::tls::PeerPolicy;
use quinn::{Connection, Endpoint, Incoming};

use crate::clock::MockClock;
use crate::machine::Machine;

/// From the library, so the rig and the crate cannot name the same service differently.
pub const SERVER_NAME: &str = mahbot_peers::internals::net::SERVER_NAME;

#[derive(Debug, Default)]
pub struct TrustSet {
    peers: Mutex<HashSet<Fingerprint>>,
}

impl TrustSet {
    pub fn insert(&self, peer: Fingerprint) {
        self.lock().insert(peer);
    }

    pub fn contains(&self, peer: &Fingerprint) -> bool {
        self.lock().contains(peer)
    }

    fn lock(&self) -> MutexGuard<'_, HashSet<Fingerprint>> {
        self.peers.lock().expect("trust set is not poisoned")
    }
}

impl PeerPolicy for TrustSet {
    fn trusts(&self, peer: &Fingerprint) -> bool {
        self.contains(peer)
    }
}

#[derive(Debug)]
pub struct Policy {
    pub trust: Arc<TrustSet>,
    pub records: RecordStore,
}

impl PeerPolicy for Policy {
    /// The policy reads the file, not a loaded copy, so a handshake sees a withdrawal written here.
    fn trusts(&self, peer: &Fingerprint) -> bool {
        self.trust.contains(peer) || self.records.trusts(peer)
    }
}

/// One entry per address, replaced by a newer connection from the same dialer.
#[derive(Debug, Default)]
pub(crate) struct Unclaimed {
    waiting: Mutex<HashMap<SocketAddr, Incoming>>,
}

impl Unclaimed {
    fn lock(&self) -> MutexGuard<'_, HashMap<SocketAddr, Incoming>> {
        self.waiting
            .lock()
            .expect("the unclaimed connections are not poisoned")
    }

    fn put(&self, incoming: Incoming) {
        // Dropping the previous connection closes it: the attempt that would have taken it gave up.
        self.lock().insert(incoming.remote_address(), incoming);
    }

    fn take(&self, from: SocketAddr) -> Option<Incoming> {
        self.lock().remove(&from)
    }
}

impl Machine {
    /// Both directions are pinned to the machine's trust set: an untrusted peer cannot complete a
    /// handshake.
    pub(crate) fn endpoint(&self) -> Result<Endpoint, TransportError> {
        let mut slot = self.endpoint_slot();
        if let Some(endpoint) = slot.as_ref() {
            return Ok(endpoint.clone());
        }
        let policy: Arc<dyn PeerPolicy> = Arc::new(Policy {
            trust: Arc::clone(&self.trust),
            records: self.records.clone(),
        });
        let endpoint = net::endpoint(
            &self.transport,
            Arc::clone(&self.socket) as Arc<dyn quinn::AsyncUdpSocket>,
            self.clock.runtime(),
            &self.identity,
            policy,
        )?;
        *slot = Some(endpoint.clone());
        Ok(endpoint)
    }

    /// The task belongs to the runtime current at the first connect: a machine cannot be carried
    /// across two `block_on` calls. A panic in it is resumed on the attempt that found it finished.
    pub(crate) async fn start_accepting(&self) -> Result<(), ConnectError> {
        let finished = {
            let mut slot = self.accepting();
            match slot.as_ref() {
                Some(task) if task.is_finished() => slot.take(),
                _ => None,
            }
        };
        if let Some(task) = finished
            && let Err(error) = task.await
        {
            std::panic::resume_unwind(error.into_panic());
        }
        let endpoint = self.endpoint()?;
        let mut slot = self.accepting();
        if slot.is_some() {
            return Ok(());
        }
        let unclaimed = Arc::clone(&self.unclaimed);
        *slot = Some(tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                unclaimed.put(incoming);
            }
        }));
        Ok(())
    }
}

#[derive(Debug)]
pub struct Pair {
    pub client: Connection,
    pub server: Connection,
}

pub const DEFAULT_CONNECT_BUDGET: Duration = Duration::from_secs(10);

/// How long a paced `ensure` is left alone before the case asks it again.
const DIAL_POLL: Duration = Duration::from_millis(10);

/// The product's own way up: `ensure` is the one dial there is, and `live` is what it made.
///
/// `ensure` is paced, so a call that finds the pair dialling or waiting makes no dial: the helper
/// moves the case's clock to the policy's own moment and asks again, which is what a keeper does. It
/// is a wait, never a dial of its own.
pub(crate) async fn dial(
    clock: &MockClock,
    manager: &Connections,
    endpoint: &Endpoint,
    peer: &Fingerprint,
) -> Result<Connection, ConnectFailure> {
    loop {
        let (state, failure) = manager.ensure(endpoint, peer).await;
        // A live pair is the answer whatever the dial reported: `WrongPeer` describes an address
        // that proved another key, not the connection the pair holds.
        if let Some(connection) = manager.live(peer) {
            return Ok(connection);
        }
        if let Some(failure) = failure {
            return Err(failure);
        }
        let wait = match state {
            Recovery::Waiting { until, .. } | Recovery::Exhausted { until, .. } => {
                until.saturating_duration_since(clock.now())
            }
            // A dial another caller holds, or a pair nobody is waiting on: one step, and ask again.
            _ => Duration::ZERO,
        };
        clock.advance(wait.max(DIAL_POLL)).await;
    }
}

/// The dial goes to `to`'s own address and the server takes the connection its dialer filed.
pub async fn connect(from: &Machine, to: &Machine) -> Result<Pair, ConnectError> {
    connect_by(from, to, DEFAULT_CONNECT_BUDGET).await
}

pub async fn connect_by(
    from: &Machine,
    to: &Machine,
    budget: Duration,
) -> Result<Pair, ConnectError> {
    to.start_accepting().await?;
    drive(from, to, budget).await
}

async fn drive(from: &Machine, to: &Machine, budget: Duration) -> Result<Pair, ConnectError> {
    let client_endpoint = from.endpoint()?;
    let attempt = attempt(from, to, &client_endpoint);
    from.clock
        .drive(budget, attempt)
        .await
        .unwrap_or(Err(ConnectError::TimedOut { budget }))
}

/// The accept side is polled while the dial is pending: the server holds its half until taken.
async fn attempt(
    from: &Machine,
    to: &Machine,
    client_endpoint: &Endpoint,
) -> Result<Pair, ConnectError> {
    let accept = accept_for(to, from.addr());
    let dial = async {
        client_endpoint
            .connect(to.addr(), SERVER_NAME)
            .map_err(ConnectError::Connect)?
            .await
            .map_err(ConnectError::Connection)
    };
    let (server, client) = tokio::try_join!(accept, dial)?;
    Ok(Pair { client, server })
}

async fn accept_for(to: &Machine, from: SocketAddr) -> Result<Connection, ConnectError> {
    loop {
        let Some(incoming) = to.unclaimed.take(from) else {
            tokio::task::yield_now().await;
            continue;
        };
        if let Some(server) = settle(incoming).await? {
            return Ok(server);
        }
    }
}

/// `None` when it belongs to an abandoned attempt, whose abort closes its connection.
async fn settle(incoming: Incoming) -> Result<Option<Connection>, ConnectError> {
    match incoming.await {
        Ok(server) => Ok(Some(server)),
        Err(quinn::ConnectionError::ConnectionClosed { .. }) => Ok(None),
        Err(error) => Err(ConnectError::Connection(error)),
    }
}

#[derive(Debug)]
pub enum ConnectError {
    Transport(TransportError),
    Connect(quinn::ConnectError),
    Connection(quinn::ConnectionError),
    TimedOut { budget: Duration },
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => write!(f, "endpoint: {error}"),
            Self::Connect(error) => write!(f, "cannot dial: {error}"),
            Self::Connection(error) => write!(f, "handshake: {error}"),
            Self::TimedOut { budget } => {
                write!(f, "no handshake within {budget:?} of virtual time")
            }
        }
    }
}

impl std::error::Error for ConnectError {}

impl From<TransportError> for ConnectError {
    fn from(error: TransportError) -> Self {
        Self::Transport(error)
    }
}
