//! The beacon, in-process: the real server over the simulated link.
//!
//! There is no stand-in for the protocol here: the server is `mahbot-beacon`'s, served over the
//! harness's abstract socket and driven by the harness's clock. A stop is the orderly one a stop
//! signal produces, so a stopped beacon serves no request.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use mahbot_beacon::capacity::{Capacity, MAX_CONNECTIONS};
use mahbot_beacon::config::server_config;
use mahbot_beacon::core::Registry;
use mahbot_beacon::server::{self, BeaconServer};
use mahbot_peers::identity::{Fingerprint, Identity};
use mahbot_peers::internals::beacon::Beacon;
use quinn::{AsyncUdpSocket, Endpoint, EndpointConfig};
use rustls::client::ResolvesClientCert;

use crate::clock::MockClock;
use crate::connect::TrustSet;
use crate::link::{Link, LinkedSocket};
use crate::machine::Machine;
use crate::sim::Sim;

pub const PLENTY: u64 = 16 * 1024 * 1024 * 1024;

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

/// `None` presents the machine's own key, `Some` the case's own; the pinned key and transport
/// settings are the client's own.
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

pub struct TestBeacon {
    identity: Identity,
    socket: Arc<LinkedSocket>,
    link: Link,
    clock: MockClock,
    runtime: Arc<dyn quinn::Runtime>,
    max_connections: usize,
    memory: u64,
    tunnel: Option<(u64, u64)>,
    endpoint: Mutex<Option<Endpoint>>,
    task: Mutex<Option<tokio::task::JoinHandle<bool>>>,
    registry: Mutex<Option<Arc<Mutex<Registry>>>>,
}

impl TestBeacon {
    pub fn start(sim: &Sim) -> io::Result<Self> {
        Self::build(sim, MAX_CONNECTIONS, PLENTY, None)
    }

    /// Moved so the pacing and the limit are provable without moving a gigabyte.
    pub fn start_with_tunnel(sim: &Sim, rate: u64, quota: u64) -> io::Result<Self> {
        Self::build(sim, MAX_CONNECTIONS, PLENTY, Some((rate, quota)))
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

    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.socket.addr()
    }

    #[must_use]
    pub fn key(&self) -> Fingerprint {
        self.identity.fingerprint()
    }

    #[must_use]
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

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

    /// Aborted rather than awaited; [`Self::stop_and_drain`] is the binary's whole stop.
    pub fn close(&self) {
        self.halt(true);
    }

    /// Whether the transport drained within the beacon's shutdown bound, the binary's exit status.
    pub async fn stop_and_drain(&self) -> Result<bool, String> {
        let task = self
            .teardown(true)
            .ok_or_else(|| "the beacon is not running".to_owned())?;
        let _abort = AbortOnDrop(task.abort_handle());
        task.await.map_err(|error| error.to_string())
    }

    /// Everything registered is gone: there is no disk and no recovery.
    pub async fn restart(&mut self) -> Result<(), String> {
        self.close();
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

    fn halt(&self, notify: bool) {
        if let Some(task) = self.teardown(notify) {
            task.abort();
        }
    }

    fn teardown(&self, notify: bool) -> Option<tokio::task::JoinHandle<bool>> {
        // A poisoned slot means an earlier panic is unwinding; a second would abort the process.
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

/// Aborts the task it holds when dropped, so a caller that gives up leaves no server running.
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
