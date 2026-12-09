//! The beacon, in-process: the real server over the simulated link.
//!
//! There is no stand-in for the protocol here. The server is `mahbot-beacon`'s,
//! served over the harness's abstract socket and driven by the harness's clock;
//! the clients are the library's. A test can start it, stop it, kill it and
//! restart it. A stop is the orderly one a stop signal produces: [`TestBeacon::close`]
//! tells every connection the beacon is going away, and [`TestBeacon::stop_and_drain`]
//! is the wait the binary makes before it exits. A kill is a process death, where
//! nothing is told and the client learns only from its own bound. Either way a stopped
//! beacon serves no request, so the "beacon is down" case is expressible without a
//! network.
//!
//! The server's whole memory is exposed as a [`Registry`] so a case can assert what
//! the beacon does *not* hold: there is no mailbox and no payload in it, and the
//! tunnel requests and carried tunnels it does hold name a pair and a connection
//! and never a byte.
//!
//! The memory the beacon is told the machine has is the case's to move, because that figure is
//! the host's and not the library's: [`PLENTY`] is the default, and a case about the capacity rule
//! starts its beacon with [`TestBeacon::start_with_connections`].

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use mahbot_beacon::capacity::{CONNECTION_CHARGE, Capacity, MAX_CONNECTIONS, SHARE};
use mahbot_beacon::config::server_config;
use mahbot_beacon::core::{Action, ConnectionId, Registry};
use mahbot_beacon::server::{self, BeaconServer};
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

/// The memory a case's beacon is told the machine has unless it says otherwise: enough that the
/// fixed ceiling, and not the memory, is what bounds it. A case that is about the memory rule
/// passes its own figure.
pub const PLENTY: u64 = 16 * 1024 * 1024 * 1024;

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
    /// The memory the beacon is told the machine has: the figure its capacity is derived from.
    memory: u64,
    /// What the server paces and bounds one tunnel's direction by, when a case moves it to
    /// prove the pacing or the limit cheaply: bytes per second, then bytes in one direction.
    tunnel: Option<(u64, u64)>,
    endpoint: Mutex<Option<Endpoint>>,
    task: Mutex<Option<tokio::task::JoinHandle<bool>>>,
    registry: Mutex<Option<Arc<Mutex<Registry>>>>,
}

impl TestBeacon {
    /// Start a beacon with a fresh identity at the next free address.
    pub fn start(sim: &Sim) -> io::Result<Self> {
        Self::build(sim, MAX_CONNECTIONS, PLENTY, None)
    }

    /// Start a beacon that paces each tunnel at `rate` bytes per second per direction and
    /// ends it after `quota` bytes in one direction. A case moves both so the pacing and the
    /// limit are provable without moving a gigabyte.
    pub fn start_with_tunnel(sim: &Sim, rate: u64, quota: u64) -> io::Result<Self> {
        Self::build(sim, MAX_CONNECTIONS, PLENTY, Some((rate, quota)))
    }

    /// Start a beacon that serves at most `max` connections at once.
    pub fn start_with_limit(sim: &Sim, max: usize) -> io::Result<Self> {
        Self::build(sim, max, PLENTY, None)
    }

    /// Start a beacon whose share holds exactly `connections` connections at the charge the
    /// capacity derives: the memory a host would have to supply for that many.
    pub fn start_with_connections(sim: &Sim, connections: u64) -> io::Result<Self> {
        Self::build(
            sim,
            MAX_CONNECTIONS,
            SHARE * CONNECTION_CHARGE * connections,
            None,
        )
    }

    fn build(sim: &Sim, max: usize, memory: u64, tunnel: Option<(u64, u64)>) -> io::Result<Self> {
        let beacon = Self {
            identity: crate::root::detached_identity()?,
            socket: sim.link().attach_next(),
            link: sim.link().clone(),
            clock: sim.clock().clone(),
            runtime: sim.clock().runtime(),
            max_connections: max,
            memory,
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

    /// Close the endpoint as a stop signal's first half does: every connection is told the beacon
    /// is going away and the endpoint closes. The server's task is aborted rather than awaited;
    /// [`Self::stop_and_drain`] is the binary's whole stop, wait included.
    pub fn close(&self) {
        self.halt(true);
    }

    /// Stop as the binary does: close, then wait for the server to finish with its connections.
    /// Answers whether the transport drained within the beacon's shutdown bound — the same answer
    /// the binary's exit status carries.
    ///
    /// # Errors
    ///
    /// When the beacon is not running — a plain [`Self::close`] takes its task — or when its
    /// server task panicked.
    pub async fn stop_and_drain(&self) -> Result<bool, String> {
        let task = self
            .teardown(true)
            .ok_or_else(|| "the beacon is not running".to_owned())?;
        // A caller that gives up on the wait — a case's bound firing — aborts the server with the
        // handle rather than leaving it running.
        let _abort = AbortOnDrop(task.abort_handle());
        task.await.map_err(|error| error.to_string())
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
        self.halt(false);
    }

    /// Stop and start again at the same address with the same key, as a process
    /// restart does. Everything registered is gone: there is no disk and no
    /// recovery, and the stop is the close [`Self::close`] makes, so a client sees
    /// what a real restart produces.
    ///
    /// # Errors
    ///
    /// When the stopped endpoint will not release its socket, so the restart
    /// cannot be honest.
    pub async fn restart(&mut self) -> Result<(), String> {
        self.close();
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
        let capacity = Capacity::of(self.memory).ok_or_else(|| {
            io::Error::other(format!(
                "a case's memory of {} bytes cannot hold one connection",
                self.memory
            ))
        })?;
        let server = BeaconServer::new(
            endpoint.clone(),
            Arc::clone(&self.runtime),
            Arc::new(self.clock.clone()),
            Arc::clone(&registry),
            capacity,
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

    /// Take the endpoint and the task, telling every connection the beacon is going away when
    /// `notify` is set, and abort the task without waiting for it.
    fn halt(&self, notify: bool) {
        if let Some(task) = self.teardown(notify) {
            task.abort();
        }
    }

    /// Take the endpoint and the task, telling every connection the beacon is going away when
    /// `notify` is set. Answers the task so the caller decides whether to abort it or wait for it.
    fn teardown(&self, notify: bool) -> Option<tokio::task::JoinHandle<bool>> {
        // A poisoned slot means an earlier panic is already unwinding; a second
        // panic here would abort the process and hide it.
        if let Ok(mut slot) = self.endpoint.lock()
            && let Some(endpoint) = slot.take()
            && notify
        {
            server::close(&endpoint);
        }
        self.task.lock().ok().and_then(|mut slot| slot.take())
    }

    fn endpoint(&self) -> MutexGuard<'_, Option<Endpoint>> {
        self.endpoint
            .lock()
            .expect("beacon endpoint slot is not poisoned")
    }

    fn task(&self) -> MutexGuard<'_, Option<tokio::task::JoinHandle<bool>>> {
        self.task.lock().expect("beacon task slot is not poisoned")
    }
}

/// Aborts the task it holds when dropped, so a caller that gives up on the wait does not leave the
/// server running.
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Drop for TestBeacon {
    fn drop(&mut self) {
        self.halt(true);
    }
}
