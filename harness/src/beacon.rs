//! The beacon, in-process: the real server over the simulated link.
//!
//! There is no stand-in for the protocol here. The server is `mahbot-beacon`'s,
//! served over the harness's abstract socket and driven by the harness's clock;
//! the clients are the library's. A test can start it, stop it, kill it and
//! restart it, and a stopped one answers nothing — the "beacon is down" case is
//! expressible without a network.
//!
//! The server's whole memory is exposed as a [`Registry`] so a case can assert what
//! the beacon does *not* hold: there is no mailbox and no payload in it, and the
//! tunnel requests and carried tunnels it does hold name a pair and a connection
//! and never a byte.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use mahbot_beacon::config::server_config;
use mahbot_beacon::core::{Action, ConnectionId, Registry};
use mahbot_beacon::server::{BeaconServer, DEFAULT_MAX_CONNECTIONS};
use mahbot_peers::identity::{Fingerprint, Identity, PublicKey};
use mahbot_peers::internals::beacon::{Beacon, Request};
use mahbot_peers::internals::identity::SIGNATURE_LEN;
use quinn::{AsyncUdpSocket, Endpoint, EndpointConfig};
use rustls::client::ResolvesClientCert;

use crate::clock::MockClock;
use crate::connect::TrustSet;
use crate::link::{Link, LinkedSocket};
use crate::machine::Machine;
use crate::sim::Sim;

/// An endpoint over the link's socket, carrying the server's TLS configuration.
pub(crate) fn endpoint(
    socket: &Arc<LinkedSocket>,
    config: quinn::ServerConfig,
    runtime: Arc<dyn quinn::Runtime>,
) -> io::Result<Endpoint> {
    Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        Some(config),
        Arc::clone(socket) as Arc<dyn AsyncUdpSocket>,
        runtime,
    )
}

/// A beacon client's configuration for a case that has to vary the TLS half:
/// `alpn` is the protocol it offers, and `resolver` is where its identity comes
/// from — `None` presents the machine's own key, `Some` supplies the case's own
/// (the unauthenticated case presents none). The pinned key and the transport
/// settings are the beacon client's own, so no case assembles them by hand.
pub(crate) fn client_config(
    machine: &Machine,
    key: Fingerprint,
    alpn: &[u8],
    resolver: Option<Arc<dyn ResolvesClientCert>>,
) -> Result<quinn::ClientConfig, String> {
    let trust = TrustSet::default();
    trust.insert(key);
    let policy: Arc<dyn mahbot_peers::internals::tls::PeerPolicy> = Arc::new(trust);
    let tls = match resolver {
        Some(resolver) => mahbot_peers::internals::tls::client_config_with_resolver(
            &machine.identity,
            resolver,
            policy,
            alpn,
        ),
        None => mahbot_peers::internals::tls::client_config(&machine.identity, policy, alpn),
    }
    .map_err(|error| error.to_string())?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls))
        .map_err(|error| format!("{error:?}"))?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(
        mahbot_peers::internals::beacon::transport_config().map_err(|error| error.to_string())?,
    ));
    Ok(config)
}

/// A running beacon and everything needed to restart it.
pub struct TestBeacon {
    identity: Identity,
    socket: Arc<LinkedSocket>,
    link: Link,
    clock: MockClock,
    runtime: Arc<dyn quinn::Runtime>,
    max_connections: usize,
    /// What the server paces and bounds one tunnel's direction by, when a case moves it to
    /// prove the pacing or the limit cheaply: bytes per second, then bytes in one direction.
    tunnel: Option<(u64, u64)>,
    endpoint: Mutex<Option<Endpoint>>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    registry: Mutex<Option<Arc<Mutex<Registry>>>>,
}

impl TestBeacon {
    /// Start a beacon with a fresh identity at the next free address.
    pub fn start(sim: &Sim) -> io::Result<Self> {
        Self::start_with_limit(sim, DEFAULT_MAX_CONNECTIONS)
    }

    /// Start a beacon that paces each tunnel at `rate` bytes per second per direction and
    /// ends it after `quota` bytes in one direction. A case moves both so the pacing and the
    /// limit are provable without moving a gigabyte.
    pub fn start_with_tunnel(sim: &Sim, rate: u64, quota: u64) -> io::Result<Self> {
        Self::build(sim, DEFAULT_MAX_CONNECTIONS, Some((rate, quota)))
    }

    /// Start a beacon that serves at most `max` connections at once.
    pub fn start_with_limit(sim: &Sim, max: usize) -> io::Result<Self> {
        Self::build(sim, max, None)
    }

    fn build(sim: &Sim, max: usize, tunnel: Option<(u64, u64)>) -> io::Result<Self> {
        let beacon = Self {
            identity: crate::root::detached_identity()?,
            socket: sim.link().attach_next(),
            link: sim.link().clone(),
            clock: sim.clock().clone(),
            runtime: sim.clock().runtime(),
            max_connections: max,
            tunnel,
            endpoint: Mutex::new(None),
            task: Mutex::new(None),
            registry: Mutex::new(None),
        };
        beacon.spawn()?;
        Ok(beacon)
    }

    /// Where it listens: the address a client pins.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.socket.addr()
    }

    /// The key a client pins.
    #[must_use]
    pub fn key(&self) -> Fingerprint {
        self.identity.fingerprint()
    }

    /// The identity itself, for a rogue server that must pass the pin.
    #[must_use]
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// What the beacon remembers: the run in progress, or the last run's memory
    /// once it is stopped.
    #[must_use]
    pub fn registry(&self) -> Arc<Mutex<Registry>> {
        Arc::clone(
            self.registry
                .lock()
                .expect("beacon registry is not poisoned")
                .as_ref()
                .expect("a beacon has a registry"),
        )
    }

    /// The connection the beacon holds `peer`'s registration on, or `None` when it holds none.
    ///
    /// A read of the beacon's memory, not a request: it asks the registry the question a lookup
    /// asks and reads the connection number from the answer an introduction would be delivered
    /// on. `now` is zero, so the lazy expiry sweep drops nothing; nothing is registered, pushed
    /// or sent, and a probe for an unknown peer answers `None`.
    #[must_use]
    pub fn registration_connection(&self, peer: &PublicKey) -> Option<u64> {
        let registry = self.registry();
        let mut registry = registry
            .lock()
            .expect("the beacon registry is not poisoned");
        match registry.handle(
            peer,
            ConnectionId(u64::MAX),
            SocketAddr::from(([192, 0, 2, 1], 1)),
            Duration::ZERO,
            Request::Introduce {
                to: peer.fingerprint(),
                signature: [0u8; SIGNATURE_LEN],
                payload: Vec::new(),
            },
        ) {
            Action::Deliver { connection, .. } => Some(connection.0),
            Action::Reply(_) | Action::Pair { .. } | Action::Wait { .. } => None,
        }
    }

    /// A client for `machine`, on the endpoint the machine also uses for peers.
    pub fn client(&self, machine: &Machine) -> Result<Beacon, String> {
        let endpoint = machine.endpoint().map_err(|error| error.to_string())?;
        Ok(Beacon::new(
            endpoint,
            Arc::clone(&self.runtime),
            self.address(),
            self.key(),
            machine.identity.clone(),
        ))
    }

    /// Stop answering: the endpoint closes and every connection on it goes.
    pub fn stop(&self) {
        self.teardown(true);
    }

    /// Stop as a killed process does: nothing is delivered to it any more and its
    /// endpoint is dropped without a `CONNECTION_CLOSE`, so a client only learns
    /// the beacon is gone from its own request bound.
    ///
    /// The server's connection tasks and the transport's state for them survive
    /// until the idle timeout — a real process death would take them with it — so
    /// a restart has to wait that out before it can take the socket back.
    pub fn kill(&self) {
        self.link.silence(self.address());
        self.teardown(false);
    }

    /// Stop and start again at the same address with the same key, as a process
    /// restart does. Everything registered is gone: there is no disk and no
    /// recovery.
    ///
    /// # Errors
    ///
    /// When the stopped endpoint will not release its socket, so the restart
    /// cannot be honest.
    pub async fn restart(&mut self) -> Result<(), String> {
        self.stop();
        // The wait covers a killed beacon too: its connection tasks and transport
        // state go only when the idle timeout expires.
        let steps = mahbot_peers::internals::beacon::BEACON_IDLE_TIMEOUT.as_secs() / 5 + 2;
        for _ in 0..steps {
            if Arc::strong_count(&self.socket) == 1 {
                break;
            }
            self.clock.advance(Duration::from_secs(5)).await;
            tokio::task::yield_now().await;
        }
        let holders = Arc::strong_count(&self.socket);
        if holders != 1 {
            return Err(format!(
                "the stopped beacon still holds its socket ({holders} references)"
            ));
        }
        self.spawn().map_err(|error| error.to_string())
    }

    fn spawn(&self) -> io::Result<()> {
        self.link.resume(self.address());
        let config = server_config(&self.identity).map_err(io::Error::other)?;
        let endpoint = endpoint(&self.socket, config, Arc::clone(&self.runtime))?;
        let registry = Arc::new(Mutex::new(Registry::new()));
        let server = BeaconServer::new(
            endpoint.clone(),
            Arc::clone(&self.runtime),
            Arc::new(self.clock.clone()),
            Arc::clone(&registry),
        )
        .with_max_connections(self.max_connections);
        let server = match self.tunnel {
            Some((rate, quota)) => server.with_tunnel_rate(rate).with_tunnel_quota(quota),
            None => server,
        };
        *self.endpoint() = Some(endpoint);
        *self.task() = Some(tokio::spawn(server.run()));
        *self
            .registry
            .lock()
            .expect("beacon registry slot is not poisoned") = Some(registry);
        Ok(())
    }

    fn teardown(&self, close: bool) {
        // A poisoned slot means an earlier panic is already unwinding; a second
        // panic here would abort the process and hide it.
        if let Ok(mut slot) = self.endpoint.lock()
            && let Some(endpoint) = slot.take()
            && close
        {
            endpoint.close(0u32.into(), b"beacon stopped");
        }
        if let Ok(mut slot) = self.task.lock()
            && let Some(task) = slot.take()
        {
            task.abort();
        }
    }

    fn endpoint(&self) -> MutexGuard<'_, Option<Endpoint>> {
        self.endpoint
            .lock()
            .expect("beacon endpoint slot is not poisoned")
    }

    fn task(&self) -> MutexGuard<'_, Option<tokio::task::JoinHandle<()>>> {
        self.task.lock().expect("beacon task slot is not poisoned")
    }
}

impl Drop for TestBeacon {
    fn drop(&mut self) {
        self.teardown(true);
    }
}
