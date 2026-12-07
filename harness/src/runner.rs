//! The seam as the rig runs it: one machine runner and one runner per paired peer.
//!
//! The cases that prove the seam build it exactly as a product does: a storage root, the
//! machine's socket, the beacon's address and key, the clock, the delivery sink a case supplies,
//! the executor, the floor and the declared addresses. The rig's own machine handle is built on
//! the one `internals` mechanism, so this file reaches it through that handle rather than through
//! the seam alone; the seam cases it drives use only what a consumer of the published crate can
//! call.

use std::future::Future as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahbot_peers::peer::Transport;
use mahbot_peers::peer::{
    BeaconConfig, Binding, Capture, Catalogue, Deliveries, Executor, Floor, Frames, Limits,
    Machine as Seam, MachineConfig, MachineState, Moment, Peer, PeerState, Refusal, Runtime, Sink,
    Source, Watcher,
};
use quinn::AsyncUdpSocket;

use crate::beacon::TestBeacon;
use crate::machine::Machine;
use crate::messages::{Collected, NOW, SimMoment};
use crate::sim::Sim;

/// One machine's seam, the moment it reads and the tasks a case started.
pub struct Runner {
    pub machine: Arc<Seam>,
    pub moment: Arc<SimMoment>,
    endings: Mutex<Vec<tokio::task::JoinHandle<Option<Refusal>>>>,
    machine_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Runner {
    /// Build a machine runner over `machine`'s root and socket, with an empty sink.
    ///
    /// # Errors
    ///
    /// The seam's refusal, as text.
    pub fn start(
        sim: &Sim,
        beacon: Option<&TestBeacon>,
        machine: &Machine,
        floor: Arc<dyn Floor>,
        executor: Arc<dyn Executor>,
        binding: Option<Binding>,
    ) -> Result<Arc<Self>, String> {
        Self::start_with(
            sim,
            beacon,
            machine,
            Supplies {
                floor,
                ..Default::default()
            },
            executor,
            binding,
        )
    }

    /// The same, with the supplies a case names.
    ///
    /// # Errors
    ///
    /// The seam's refusal, as text.
    pub fn start_with(
        sim: &Sim,
        beacon: Option<&TestBeacon>,
        machine: &Machine,
        supplies: Supplies,
        executor: Arc<dyn Executor>,
        binding: Option<Binding>,
    ) -> Result<Arc<Self>, String> {
        Self::start_with_executor(sim, beacon, machine, supplies, Some(executor), binding)
    }

    /// The same, with no action executor: a machine that carries out no work, so "work on me" is
    /// refused at grant and at use.
    ///
    /// # Errors
    ///
    /// The seam's refusal, as text.
    pub fn start_without_executor(
        sim: &Sim,
        beacon: Option<&TestBeacon>,
        machine: &Machine,
        supplies: Supplies,
        binding: Option<Binding>,
    ) -> Result<Arc<Self>, String> {
        Self::start_with_executor(sim, beacon, machine, supplies, None, binding)
    }

    fn start_with_executor(
        sim: &Sim,
        beacon: Option<&TestBeacon>,
        machine: &Machine,
        supplies: Supplies,
        executor: Option<Arc<dyn Executor>>,
        binding: Option<Binding>,
    ) -> Result<Arc<Self>, String> {
        let transport = Transport::default()
            .with_idle_timeout(machine.transport.idle_timeout())
            .with_keep_alive(machine.transport.keep_alive());
        let (config, moment) = Self::config(
            sim,
            beacon,
            machine,
            machine.root.path().to_owned(),
            supplies,
            executor,
            binding,
            Limits::default(),
            transport,
            sim.clock().runtime(),
        );
        let machine = Seam::open(config).map_err(|error| error.to_string())?;
        Ok(Arc::new(Self {
            machine,
            moment,
            endings: Mutex::new(Vec::new()),
            machine_task: Mutex::new(None),
        }))
    }

    /// The configuration a runner is built from, with the root, the limits and the transport the
    /// caller names.
    ///
    /// A case that has to refuse a machine before it exists — a root another account can write, a
    /// limit no machine can run with, a transport the endpoint cannot build — builds the
    /// configuration here and calls `Machine::open` itself, because a refused machine has no
    /// runner to hold. The moment is answered with it, for the runner a machine that opens becomes.
    #[expect(
        clippy::too_many_arguments,
        reason = "one argument per machine fact a case has to vary, as MachineConfig has one per field"
    )]
    pub fn config(
        sim: &Sim,
        beacon: Option<&TestBeacon>,
        machine: &Machine,
        root: std::path::PathBuf,
        supplies: Supplies,
        executor: Option<Arc<dyn Executor>>,
        binding: Option<Binding>,
        limits: Limits,
        transport: Transport,
        runtime: Arc<dyn Runtime>,
    ) -> (MachineConfig, Arc<SimMoment>) {
        let Supplies {
            floor,
            deliveries,
            source,
            sink,
            capture,
            frames,
            watcher,
            tools,
        } = supplies;
        let moment = Arc::new(SimMoment::new(sim.clock().clone(), NOW));
        let mut config = MachineConfig::new(
            root,
            Arc::clone(&machine.socket) as Arc<dyn AsyncUdpSocket>,
            runtime,
            Arc::clone(&moment) as Arc<dyn Moment>,
            floor,
        )
        .tools(tools)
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
        if let Some(source) = source {
            config = config.source(source);
        }
        if let Some(sink) = sink {
            config = config.sink(sink);
        }
        if let Some(capture) = capture {
            config = config.capture(capture);
        }
        if let Some(frames) = frames {
            config = config.frames(frames);
        }
        if let Some(watcher) = watcher {
            config = config.watcher(watcher);
        }
        if let Some(binding) = binding {
            config = config.binding(binding);
        }
        (config, moment)
    }

    /// The machine's state, read now.
    #[must_use]
    pub fn state(&self) -> MachineState {
        self.machine.state()
    }

    /// Ask for `peer`'s runner. The machine keeps the same one until it is dropped.
    ///
    /// # Errors
    ///
    /// The seam's refusal, as text.
    pub fn peer(&self, peer: &Machine) -> Result<Arc<Peer>, String> {
        self.machine
            .peer(&peer.fingerprint())
            .map_err(|refusal| refusal.to_string())
    }

    /// This peer's state, read now, or nothing when the machine keeps no runner for it.
    #[must_use]
    pub fn peer_state(&self, peer: &Machine) -> Option<PeerState> {
        self.machine
            .peer(&peer.fingerprint())
            .ok()
            .and_then(|peer| peer.state())
    }

    /// Start the machine runner.
    ///
    /// The spawned future holds no strong reference to the machine, exactly as a product's
    /// `runtime.spawn(machine.clone().run())` does: dropping the last `Arc<Machine>` stops it.
    pub fn run(self: &Arc<Self>) {
        let future = Arc::clone(&self.machine).run();
        *self
            .machine_task
            .lock()
            .expect("the machine task is not poisoned") = Some(tokio::spawn(future));
    }

    /// Abort the machine runner's future, as a product stopping it would, keeping the handle.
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

    /// Start `peer`'s runner and keep the handle its reason is read from.
    ///
    /// # Errors
    ///
    /// The seam's refusal, as text.
    pub fn run_peer(self: &Arc<Self>, peer: &Machine) -> Result<(), String> {
        let runner = self.peer(peer)?;
        let handle = tokio::spawn(async move { runner.run().await });
        self.endings
            .lock()
            .expect("the runner's endings are not poisoned")
            .push(handle);
        Ok(())
    }

    /// Abort the most recent peer runner, as a product dropping the future would.
    pub fn cancel_peer(&self) {
        if let Some(task) = self
            .endings
            .lock()
            .expect("the runner's endings are not poisoned")
            .pop()
        {
            task.abort();
        }
    }

    /// Whether any peer runner this case started has ended.
    #[must_use]
    pub fn any_ended(&self) -> bool {
        self.endings
            .lock()
            .expect("the runner's endings are not poisoned")
            .iter()
            .any(tokio::task::JoinHandle::is_finished)
    }

    /// Wait until any peer runner ends, and answer why.
    ///
    /// `None` when every runner was stopped by the machine going away, or when there is no
    /// runner to wait for.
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

/// What a case supplies to a machine runner: the harness's own floor, the delivery sink it may
/// leave out, and the product surfaces the case varies.
///
/// A `deliveries` of `None` is a machine that takes no message: `peer::messages` states what that
/// costs a peer. The executor and the binding are not here: they are machine facts the rig fills in
/// when it builds a runner, so a `Supplies` can never name a machine that runs nothing.
pub struct Supplies {
    pub floor: Arc<dyn Floor>,
    pub deliveries: Option<Arc<dyn Deliveries>>,
    pub source: Option<Arc<dyn Source>>,
    pub sink: Option<Arc<dyn Sink>>,
    pub capture: Option<Arc<dyn Capture>>,
    pub frames: Option<Arc<dyn Frames>>,
    pub watcher: Option<Arc<dyn Watcher>>,
    pub tools: Catalogue,
}

impl Default for Supplies {
    /// The harness's floor and deliveries with no product surface at all: the base a case adds the
    /// surfaces it needs to.
    fn default() -> Self {
        Self {
            floor: Arc::new(mahbot_peers::peer::NoFloor),
            deliveries: Some(Collected::new()),
            source: None,
            sink: None,
            capture: None,
            frames: None,
            watcher: None,
            tools: Catalogue::new(Vec::new()),
        }
    }
}

/// The bound a case waits for a runner's answer.
pub const SEAM_BUDGET: Duration = Duration::from_secs(120);
