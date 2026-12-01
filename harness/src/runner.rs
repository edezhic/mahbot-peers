//! The seam as the rig runs it: one machine runner and one runner per paired peer.
//!
//! The cases that prove the seam build it exactly as a product does: a storage root, the
//! machine's socket, the beacon's address and key, the clock, the delivery sink, the executor,
//! the floor and the declared addresses. The rig's own machine handle is built on the one
//! `internals` mechanism, so this file reaches it through that handle rather than through the
//! seam alone; the seam cases it drives use only what a consumer of the published crate can call.

use std::future::Future as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahbot_peers::Transport;
use mahbot_peers::peer::{
    BeaconConfig, Binding, Deliveries, Executor, Floor, Limits, Machine as Seam, MachineConfig,
    MachineState, Moment, Peer, PeerState, Refusal, Sink, Source,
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
        floor: Arc<dyn Floor + Send + Sync>,
        executor: Arc<dyn Executor + Send + Sync>,
        binding: Binding,
    ) -> Result<Arc<Self>, String> {
        Self::start_with(
            sim,
            beacon,
            machine,
            Supplies {
                floor,
                deliveries: Collected::new(),
                executor,
                source: None,
                sink: None,
                binding,
            },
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
    ) -> Result<Arc<Self>, String> {
        let Supplies {
            floor,
            deliveries,
            executor,
            source,
            sink,
            binding,
        } = supplies;
        let moment = Arc::new(SimMoment::new(sim.clock().clone(), NOW));
        let config = MachineConfig {
            root: machine.root.path().to_owned(),
            socket: Arc::clone(&machine.socket) as Arc<dyn AsyncUdpSocket>,
            runtime: sim.clock().runtime(),
            beacon: beacon.map(|beacon| BeaconConfig {
                address: beacon.address(),
                pinned: beacon.key(),
            }),
            moment: Arc::clone(&moment) as Arc<dyn Moment + Send + Sync>,
            deliveries,
            executor,
            source,
            sink,
            floor,
            declared: vec![machine.addr()],
            limits: Limits::default(),
            binding,
            transport: Transport {
                idle_timeout: machine.transport.idle_timeout,
                keep_alive: machine.transport.keep_alive,
            },
        };
        let machine = Seam::open(config).map_err(|error| error.to_string())?;
        Ok(Arc::new(Self {
            machine,
            moment,
            endings: Mutex::new(Vec::new()),
            machine_task: Mutex::new(None),
        }))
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

/// What a case supplies to a machine runner.
pub struct Supplies {
    pub floor: Arc<dyn Floor + Send + Sync>,
    pub deliveries: Arc<dyn Deliveries + Send + Sync>,
    pub executor: Arc<dyn Executor + Send + Sync>,
    pub source: Option<Arc<dyn Source + Send + Sync>>,
    pub sink: Option<Arc<dyn Sink + Send + Sync>>,
    pub binding: Binding,
}

/// The bound a case waits for a runner's answer.
pub const SEAM_BUDGET: Duration = Duration::from_secs(120);
