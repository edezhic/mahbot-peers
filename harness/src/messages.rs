//! The peer layer's rig: a moment read from the simulated clock, a sink that keeps what the
//! receiver's caller was handed, an executor, and the service tasks a case starts and stops.
//!
//! The layers have no clock and no runtime of their own — both are injected — so only the case
//! moves time.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use mahbot_peers::internals::peer::{Connections, Inbox, InboxError, inbox};
use mahbot_peers::peer::{
    Acceptance, Actions, Deliveries, Delivery, Executor, Floor, MessageDraft, Messages, Moment,
    QueueState, Timestamp,
};

use crate::actions::Executions;
use crate::machine::Machine;
use crate::sim::Sim;

pub const NOW: Timestamp = Timestamp::from_unix_seconds(1_000_000);

/// A valid hyphenated UUID text for message number `n`, deterministic across a case.
#[must_use]
pub fn uuid_text(n: u64) -> String {
    format!("00000000-0000-4000-8000-{n:012x}")
}

/// A draft with a unique identifier for the message numbered `n` in one case.
#[must_use]
pub fn draft(n: u64, content: impl Into<String>) -> MessageDraft {
    MessageDraft::new(uuid_text(n), content)
}

/// The content field of a delivered JSON message document.
pub fn document_content(document: &str) -> Result<String, String> {
    let value: serde_json::Value = serde_json::from_str(document)
        .map_err(|error| format!("the delivered document is not JSON: {error}"))?;
    value
        .get("content")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "the delivered document has no string content".to_owned())
}

/// A directory for received attachments, kept alive by its handle.
pub fn attachments_dir(prefix: &str) -> Result<tempfile::TempDir, String> {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir()
        .map_err(|error| error.to_string())
}

const WAIT_YIELDS: usize = 16;

/// Coarse on purpose: the clock fires every deadline in order, so a further jump costs nothing.
const WAIT_STEP: Duration = Duration::from_millis(100);

/// The base a case composes at, plus the virtual time passed, plus however far the case pushed this
/// layer's own moment: a day-long retention needs no three-day walk of the simulation's timers.
pub struct SimMoment {
    clock: crate::clock::MockClock,
    base: Timestamp,
    shifted: Mutex<Duration>,
}

impl SimMoment {
    #[must_use]
    pub fn new(clock: crate::clock::MockClock, base: Timestamp) -> Self {
        Self {
            clock,
            base,
            shifted: Mutex::new(Duration::ZERO),
        }
    }

    pub fn shift(&self, by: Duration) {
        *self
            .shifted
            .lock()
            .expect("the moment's shift is not poisoned") += by;
    }
}

impl Moment for SimMoment {
    fn now(&self) -> Timestamp {
        let shifted = *self
            .shifted
            .lock()
            .expect("the moment's shift is not poisoned");
        self.base.plus(self.clock.elapsed()).plus(shifted)
    }
}

pub struct FixedMoment(pub Timestamp);

impl Moment for FixedMoment {
    fn now(&self) -> Timestamp {
        self.0
    }
}

/// The same simulated clock and base the message and action layers use.
pub fn manager_moment(sim: &Sim) -> Arc<dyn Moment> {
    Arc::new(SimMoment::new(sim.clock().clone(), NOW))
}

#[must_use]
pub fn layer_moment(clock: crate::clock::MockClock) -> Arc<SimMoment> {
    Arc::new(SimMoment::new(clock, NOW))
}

pub struct Collected {
    delivered: Mutex<Vec<Delivery>>,
    refusing: AtomicBool,
    during: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Default for Collected {
    fn default() -> Self {
        Self {
            delivered: Mutex::new(Vec::new()),
            refusing: AtomicBool::new(false),
            during: Mutex::new(None),
        }
    }
}

impl Collected {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    #[must_use]
    pub fn deliveries(&self) -> Vec<Delivery> {
        self.lock().clone()
    }

    #[must_use]
    pub fn take(&self) -> Vec<Delivery> {
        std::mem::take(&mut *self.lock())
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    pub fn refuse(&self) {
        self.refusing.store(true, Ordering::SeqCst);
    }

    pub fn allow(&self) {
        self.refusing.store(false, Ordering::SeqCst);
    }

    pub fn pop(&self) -> Option<Delivery> {
        self.lock().pop()
    }

    /// Run `hook` once inside the next delivery, before the message is recorded.
    pub fn during_next_delivery(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .during
            .lock()
            .expect("the delivery hook is not poisoned") = Some(Box::new(hook));
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Delivery>> {
        self.delivered
            .lock()
            .expect("the delivery sink is not poisoned")
    }
}

impl Deliveries for Collected {
    fn deliver(&self, delivery: Delivery) -> Acceptance {
        if let Some(hook) = self
            .during
            .lock()
            .expect("the delivery hook is not poisoned")
            .take()
        {
            hook();
        }
        if self.refusing.load(Ordering::SeqCst) {
            return Acceptance::Refused;
        }
        self.lock().push(delivery);
        Acceptance::Taken
    }
}

pub struct Messaging {
    pub messages: Arc<Messages>,
    pub actions: Arc<Actions>,
    pub moment: Arc<SimMoment>,
    pub collected: Arc<Collected>,
    pub executions: Arc<Executions>,
    inbox: Arc<Inbox>,
    /// The offer loop dials with it, so it must be the serving machine's endpoint, not the peer's.
    endpoint: quinn::Endpoint,
    tasks: Mutex<Vec<tokio::task::JoinHandle<Result<(), InboxError>>>>,
}

impl Messaging {
    pub fn open(sim: &Sim, machine: &Machine, floor: Arc<dyn Floor>) -> Result<Self, String> {
        Self::open_with_attachments(sim, machine, floor, None)
    }

    pub fn open_with_attachments(
        sim: &Sim,
        machine: &Machine,
        floor: Arc<dyn Floor>,
        attachments_dir: Option<PathBuf>,
    ) -> Result<Self, String> {
        Self::open_with_config(
            sim,
            machine,
            floor,
            attachments_dir,
            crate::rights::standard(),
        )
    }

    /// As [`Self::open_with_attachments`], with the product's own right mapping.
    pub fn open_with_config(
        sim: &Sim,
        machine: &Machine,
        floor: Arc<dyn Floor>,
        attachments_dir: Option<PathBuf>,
        rights: mahbot_peers::peer::RightsConfig,
    ) -> Result<Self, String> {
        let collected = Collected::new();
        let moment = Arc::new(SimMoment::new(sim.clock().clone(), NOW));
        let runtime = sim.clock().runtime();
        let executions = Executions::new(Arc::clone(&runtime));
        let messages = Arc::new(machine.root.messages(
            machine.records.clone(),
            Arc::clone(&floor),
            Arc::clone(&moment) as Arc<dyn Moment>,
            collected.clone(),
            attachments_dir,
            Arc::clone(&runtime),
            rights,
        )?);
        let actions = Arc::new(machine.actions(
            Arc::clone(&floor),
            Arc::clone(&moment) as Arc<dyn Moment>,
            Arc::clone(&executions) as Arc<dyn Executor>,
        )?);
        let inbox = Arc::new(inbox::open(
            Arc::clone(&messages),
            Arc::clone(&actions),
            Arc::clone(&runtime),
        ));
        Ok(Self {
            messages,
            actions,
            moment,
            collected,
            executions,
            inbox,
            endpoint: machine.endpoint().map_err(|error| error.to_string())?,
            tasks: Mutex::new(Vec::new()),
        })
    }

    /// The handle is kept: dropping the layer stops the service, and [`Self::endings`] reports it.
    pub fn serve(&self, connections: &Arc<Connections>, peer: &Machine) {
        let peer_id = peer.fingerprint();
        let inbox = Arc::clone(&self.inbox);
        let connections = Arc::clone(connections);
        let endpoint = self.endpoint.clone();
        let handle = tokio::spawn(async move {
            inbox
                .serve(connections, endpoint, peer_id)
                .await
                .map(|never| match never {})
        });
        self.tasks().push(handle);
    }

    /// The layer stays open: [`Self::serve`] starts a fresh service over the same root.
    pub fn stop(&self) {
        for task in self.tasks().drain(..) {
            task.abort();
        }
    }

    /// A service that met a decision ends with that refusal; a fault of the moment is retried.
    pub async fn endings(&self) -> Vec<Result<(), String>> {
        let tasks: Vec<_> = self.tasks().drain(..).collect();
        let mut endings = Vec::with_capacity(tasks.len());
        for task in tasks {
            endings.push(match task.await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) => Err(error.to_string()),
                Err(error) => Err(error.to_string()),
            });
        }
        endings
    }

    /// A service that met a fault of the moment is still the same future; a decision ends it.
    #[must_use]
    pub fn running(&self) -> bool {
        let tasks = self.tasks();
        !tasks.is_empty() && tasks.iter().all(|task| !task.is_finished())
    }

    fn tasks(&self) -> MutexGuard<'_, Vec<tokio::task::JoinHandle<Result<(), InboxError>>>> {
        self.tasks
            .lock()
            .expect("the service tasks are not poisoned")
    }
}

impl Drop for Messaging {
    fn drop(&mut self) {
        for task in self.tasks().drain(..) {
            task.abort();
        }
    }
}

pub async fn wait_for(
    sim: &Sim,
    collected: &Collected,
    count: usize,
    budget: Duration,
) -> Result<Vec<Delivery>, String> {
    wait_until(sim, count, budget, "delivered", || {
        (collected.len(), collected.deliveries())
    })
    .await
}

async fn wait_until(
    sim: &Sim,
    count: usize,
    budget: Duration,
    what: &str,
    poll: impl Fn() -> (usize, Vec<Delivery>),
) -> Result<Vec<Delivery>, String> {
    let mut spent = Duration::ZERO;
    loop {
        for _ in 0..WAIT_YIELDS {
            let (seen, deliveries) = poll();
            if seen >= count {
                return Ok(deliveries);
            }
            tokio::task::yield_now().await;
        }
        if spent >= budget {
            let (seen, _) = poll();
            return Err(format!(
                "{seen} of {count} messages were {what} within {budget:?} of virtual time"
            ));
        }
        let step = WAIT_STEP.min(budget - spent);
        sim.clock().advance(step).await;
        spent += step;
    }
}

async fn wait_queue<T>(
    sim: &Sim,
    messages: &Messages,
    peer: &mahbot_peers::identity::PeerId,
    budget: Duration,
    wanted: impl Fn(&QueueState) -> Option<T>,
    what: &str,
) -> Result<T, String> {
    let mut spent = Duration::ZERO;
    loop {
        let state = messages.state(peer).map_err(|error| error.to_string())?;
        if let Some(value) = wanted(&state) {
            return Ok(value);
        }
        if spent >= budget {
            return Err(format!(
                "the queue was `{state:?}` after {budget:?} of virtual time, not {what}"
            ));
        }
        for _ in 0..WAIT_YIELDS {
            tokio::task::yield_now().await;
        }
        let step = WAIT_STEP.min(budget - spent);
        sim.clock().advance(step).await;
        spent += step;
    }
}

pub async fn wait_empty(
    sim: &Sim,
    messages: &Messages,
    peer: &mahbot_peers::identity::PeerId,
    budget: Duration,
) -> Result<(), String> {
    wait_queue(
        sim,
        messages,
        peer,
        budget,
        |state| (*state == QueueState::Empty).then_some(()),
        "empty",
    )
    .await
}

pub async fn wait_throttled(
    sim: &Sim,
    messages: &Messages,
    peer: &mahbot_peers::identity::PeerId,
    budget: Duration,
) -> Result<Duration, String> {
    wait_queue(
        sim,
        messages,
        peer,
        budget,
        |state| match state {
            QueueState::Throttled { retry_after } => Some(*retry_after),
            _ => None,
        },
        "throttled",
    )
    .await
}
