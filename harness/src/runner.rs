//! The seam as the rig runs it: one machine runner and one runner per paired peer.
//!
//! The cases that prove the seam build it exactly as a product does. This file reaches the rig's
//! own machine handle through the one `internals` mechanism; the cases it drives use only what a
//! consumer can call.

use std::future::Future as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahbot_peers::peer::Transport;
use mahbot_peers::peer::{
    BeaconConfig, Binding, Deliveries, Executor, Floor, Folder, FolderName, FolderSink, Limits,
    Listings, Machine as Seam, MachineConfig, MachineState, MessageProvider, Moment, NoFloor,
    Outcomes, Peer, PeerState, Refusal, RightsConfig, Runtime, Storage, StreamHandler,
};
use quinn::AsyncUdpSocket;

use crate::beacon::TestBeacon;
use crate::clock::MockClock;
use crate::machine::Machine;
use crate::messages::{Collected, NOW, Providers, SimMoment};
use crate::sim::Sim;

pub struct Runner {
    pub machine: Arc<Seam>,
    endings: Mutex<Vec<tokio::task::JoinHandle<Option<Refusal>>>>,
    machine_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Runner {
    /// A runner with no floor, an in-process executor and otherwise default supplies.
    pub fn bare(
        sim: &Sim,
        beacon: Option<&TestBeacon>,
        machine: &Machine,
        binding: Option<Binding>,
    ) -> Result<Arc<Self>, String> {
        Self::start_with(
            sim,
            beacon,
            machine,
            Supplies {
                floor: Arc::new(NoFloor),
                ..Default::default()
            },
            crate::actions::Executions::new(sim.clock().runtime()),
            binding,
        )
    }

    pub fn start_with(
        sim: &Sim,
        beacon: Option<&TestBeacon>,
        machine: &Machine,
        supplies: Supplies,
        executor: Arc<dyn Executor>,
        binding: Option<Binding>,
    ) -> Result<Arc<Self>, String> {
        Self::start_on_clock(
            beacon,
            machine,
            supplies,
            Some(executor),
            binding,
            sim.clock(),
        )
    }

    /// No executor: "work on me" is refused at grant and at use.
    pub fn start_without_executor(
        sim: &Sim,
        beacon: Option<&TestBeacon>,
        machine: &Machine,
        supplies: Supplies,
        binding: Option<Binding>,
    ) -> Result<Arc<Self>, String> {
        Self::start_on_clock(beacon, machine, supplies, None, binding, sim.clock())
    }

    /// A machine whose runtime and moment run on their own clock, for a case that needs two
    /// machines' clocks to differ.
    pub fn start_on_clock(
        beacon: Option<&TestBeacon>,
        machine: &Machine,
        supplies: Supplies,
        executor: Option<Arc<dyn Executor>>,
        binding: Option<Binding>,
        clock: &MockClock,
    ) -> Result<Arc<Self>, String> {
        let transport = Transport::default()
            .with_idle_timeout(machine.transport.idle_timeout())
            .with_keep_alive(machine.transport.keep_alive());
        let moment = Arc::new(SimMoment::new(clock.clone(), NOW));
        let config = Self::config_with_moment(
            beacon,
            machine,
            machine.storage_handle(),
            supplies,
            executor,
            binding,
            Limits::default(),
            transport,
            clock.runtime(),
            Arc::clone(&moment),
        );
        let machine = Seam::open(config).map_err(|error| error.to_string())?;
        Ok(Arc::new(Self {
            machine,
            endings: Mutex::new(Vec::new()),
            machine_task: Mutex::new(None),
        }))
    }

    /// A refused machine has no runner, so a case builds the configuration and calls `open`.
    #[expect(
        clippy::too_many_arguments,
        reason = "one argument per machine fact a case has to vary, as MachineConfig has one per field"
    )]
    pub fn config(
        sim: &Sim,
        beacon: Option<&TestBeacon>,
        machine: &Machine,
        storage: Arc<dyn Storage>,
        supplies: Supplies,
        executor: Option<Arc<dyn Executor>>,
        binding: Option<Binding>,
        limits: Limits,
        transport: Transport,
        runtime: Arc<dyn Runtime>,
    ) -> MachineConfig {
        let moment = Arc::new(SimMoment::new(sim.clock().clone(), NOW));
        Self::config_with_moment(
            beacon, machine, storage, supplies, executor, binding, limits, transport, runtime,
            moment,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "one argument per machine fact a case has to vary, as MachineConfig has one per field"
    )]
    fn config_with_moment(
        beacon: Option<&TestBeacon>,
        machine: &Machine,
        storage: Arc<dyn Storage>,
        supplies: Supplies,
        executor: Option<Arc<dyn Executor>>,
        binding: Option<Binding>,
        limits: Limits,
        transport: Transport,
        runtime: Arc<dyn Runtime>,
        moment: Arc<SimMoment>,
    ) -> MachineConfig {
        let Supplies {
            floor,
            deliveries,
            provider,
            outcomes,
            folders,
            fetch_sinks,
            streams,
            listings,
            rights,
        } = supplies;
        let mut config = MachineConfig::new(
            storage,
            Arc::clone(&machine.socket) as Arc<dyn AsyncUdpSocket>,
            runtime,
            Arc::clone(&moment) as Arc<dyn Moment>,
            floor,
        )
        .rights(rights.unwrap_or_else(crate::rights::standard))
        .declared(vec![machine.addr()])
        .limits(limits)
        .transport(transport);
        if let Some(executor) = executor {
            config = config.executor(executor);
        }
        if let Some(beacon) = beacon {
            config = config.beacon(BeaconConfig::new(beacon.address(), beacon.key()));
        }
        if let Some(deliveries) = deliveries {
            config = config.deliveries(deliveries);
        }
        if let Some(provider) = provider {
            config = config.provider(provider);
        }
        if let Some(outcomes) = outcomes {
            config = config.outcomes(outcomes);
        }
        for (name, folder) in folders {
            config = config.folder(name, folder);
        }
        for (name, fetch_sink) in fetch_sinks {
            config = config.fetch_sink(name, fetch_sink);
        }
        if let Some(streams) = streams {
            config = config.streams(streams);
        }
        if let Some(listings) = listings {
            config = config.listings(listings);
        }
        if let Some(binding) = binding {
            config = config.binding(binding);
        }
        config
    }

    #[must_use]
    pub fn state(&self) -> MachineState {
        self.machine.state()
    }

    pub fn peer(&self, peer: &Machine) -> Result<Arc<Peer>, String> {
        self.machine
            .peer(&peer.fingerprint())
            .map_err(|refusal| refusal.to_string())
    }

    #[must_use]
    pub fn peer_state(&self, peer: &Machine) -> Option<PeerState> {
        self.machine
            .peer(&peer.fingerprint())
            .ok()
            .and_then(|peer| peer.state())
    }

    /// The future holds no strong reference: dropping the last `Arc<Machine>` stops it.
    pub fn run(self: &Arc<Self>) {
        let future = Arc::clone(&self.machine).run();
        *self
            .machine_task
            .lock()
            .expect("the machine task is not poisoned") = Some(tokio::spawn(future));
    }

    pub fn abort_machine(&self) {
        if let Some(task) = self
            .machine_task
            .lock()
            .expect("the machine task is not poisoned")
            .take()
        {
            task.abort();
        }
    }

    pub fn run_peer(self: &Arc<Self>, peer: &Machine) -> Result<(), String> {
        self.spawn_peer(peer, None)
    }

    /// A runner future that stops being polled while `paused` is set, without being dropped.
    pub fn run_peer_pausable(
        self: &Arc<Self>,
        peer: &Machine,
        paused: Arc<AtomicBool>,
    ) -> Result<(), String> {
        let runner = self.peer(peer)?;
        let handle = tokio::spawn(async move {
            let mut run = Box::pin(runner.run());
            std::future::poll_fn(|context| {
                if paused.load(Ordering::SeqCst) {
                    return std::task::Poll::Pending;
                }
                run.as_mut().poll(context)
            })
            .await
        });
        self.endings
            .lock()
            .expect("the runner's endings are not poisoned")
            .push(handle);
        Ok(())
    }

    /// As [`Self::run_peer`], returning once the runner has been polled once so its push loop has
    /// made its first attempt.
    pub async fn run_peer_polled(self: &Arc<Self>, peer: &Machine) -> Result<(), String> {
        let polled = Arc::new(AtomicBool::new(false));
        self.spawn_peer(peer, Some(Arc::clone(&polled)))?;
        while !polled.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        Ok(())
    }

    fn spawn_peer(
        self: &Arc<Self>,
        peer: &Machine,
        polled: Option<Arc<AtomicBool>>,
    ) -> Result<(), String> {
        let runner = self.peer(peer)?;
        let handle = tokio::spawn(async move {
            let mut run = Box::pin(runner.run());
            let mut polled = polled;
            std::future::poll_fn(|context| {
                let result = run.as_mut().poll(context);
                if let Some(polled) = polled.take() {
                    polled.store(true, Ordering::SeqCst);
                }
                result
            })
            .await
        });
        self.endings
            .lock()
            .expect("the runner's endings are not poisoned")
            .push(handle);
        Ok(())
    }

    fn take_ending(&self) -> Option<tokio::task::JoinHandle<Option<Refusal>>> {
        self.endings
            .lock()
            .expect("the runner's endings are not poisoned")
            .pop()
    }

    pub fn cancel_peer(&self) {
        if let Some(task) = self.take_ending() {
            task.abort();
        }
    }

    /// Aborts the last runner and waits for its future to be dropped.
    pub async fn cancel_peer_and_wait(&self) {
        if let Some(task) = self.take_ending() {
            task.abort();
            let _ = task.await;
        }
    }

    #[must_use]
    pub fn any_ended(&self) -> bool {
        self.endings
            .lock()
            .expect("the runner's endings are not poisoned")
            .iter()
            .any(tokio::task::JoinHandle::is_finished)
    }

    /// `None` when every runner was stopped by the machine going away, or there is none to wait on.
    pub async fn wait_end(&self) -> Option<Refusal> {
        std::future::poll_fn(|context| {
            let mut endings = self
                .endings
                .lock()
                .expect("the runner's endings are not poisoned");
            for (index, task) in endings.iter_mut().enumerate() {
                if let std::task::Poll::Ready(result) = std::pin::Pin::new(task).poll(context) {
                    endings.swap_remove(index);
                    return std::task::Poll::Ready(result.ok().flatten());
                }
            }
            std::task::Poll::Pending
        })
        .await
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        if let Ok(mut task) = self.machine_task.lock()
            && let Some(task) = task.take()
        {
            task.abort();
        }
        if let Ok(mut tasks) = self.endings.lock() {
            for task in tasks.drain(..) {
                task.abort();
            }
        }
    }
}

/// A `deliveries` of `None` is a machine that takes no message; the executor and binding are filled
/// in by the rig.
pub struct Supplies {
    pub floor: Arc<dyn Floor>,
    pub deliveries: Option<Arc<dyn Deliveries>>,
    /// The product's message-fields provider; a machine that sends supplies one.
    pub provider: Option<Arc<dyn MessageProvider>>,
    /// Where terminal message outcomes go; `None` leaves them to the tracing events.
    pub outcomes: Option<Arc<dyn Outcomes>>,
    pub folders: Vec<(FolderName, Arc<dyn Folder>)>,
    pub fetch_sinks: Vec<(FolderName, Arc<dyn FolderSink>)>,
    pub streams: Option<Arc<dyn StreamHandler>>,
    pub listings: Option<Arc<dyn Listings>>,
    /// `None` is the standard product configuration: all four rig rights declared and every
    /// guarded operation mapped.
    pub rights: Option<RightsConfig>,
}

impl Default for Supplies {
    fn default() -> Self {
        Self {
            floor: Arc::new(mahbot_peers::peer::NoFloor),
            deliveries: Some(Collected::new()),
            provider: Some(Providers::echo() as Arc<dyn MessageProvider>),
            outcomes: None,
            folders: Vec::new(),
            fetch_sinks: Vec::new(),
            streams: None,
            listings: None,
            rights: None,
        }
    }
}

pub const SEAM_BUDGET: Duration = Duration::from_secs(120);
