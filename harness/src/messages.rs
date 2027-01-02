//! The peer layer's rig: a moment read from the simulated clock, a sink that keeps what the
//! receiver's caller was handed, an executor, and the service tasks a case starts and stops.
//!
//! The layers have no clock and no runtime of their own — both are injected — so only the case
//! moves time.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use mahbot_peers::internals::peer::{Connections, Inbox, InboxError, inbox};
use mahbot_peers::peer::{
    Acceptance, Actions, Deliveries, Delivery, Executor, Floor, MessageFields, MessageOutcome,
    MessageProvider, Messages, Moment, Outcomes, QueueState, Timestamp,
};

use crate::actions::Executions;
use crate::machine::Machine;
use crate::sim::Sim;

pub const NOW: Timestamp = Timestamp::from_unix_seconds(1_000_000);

/// The prefix the rig's default provider recognizes as a reference carrying fields beside its text.
const RIG_REFERENCE_PREFIX: &str = "\u{1}rig-fields:";

/// A product's reference for a message, with optional attachments and metadata a case attaches
/// to the message it is building. A plain reference is the message's text; one carrying
/// attachments or metadata encodes them in the opaque reference the rig's echoing provider
/// decodes, so a case that only sends text stores that text as the reference itself.
#[derive(Clone, Debug)]
pub struct Reference {
    text: String,
    attachments: Vec<PathBuf>,
    metadata: Option<String>,
}

impl Reference {
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            attachments: Vec::new(),
            metadata: None,
        }
    }

    #[must_use]
    pub fn attachment(mut self, path: impl Into<PathBuf>) -> Self {
        self.attachments.push(path.into());
        self
    }

    #[must_use]
    pub fn attachments(mut self, paths: impl IntoIterator<Item = impl Into<PathBuf>>) -> Self {
        self.attachments = paths.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub fn metadata(mut self, metadata: impl Into<String>) -> Self {
        self.metadata = Some(metadata.into());
        self
    }
}

impl From<Reference> for String {
    fn from(reference: Reference) -> Self {
        if reference.attachments.is_empty() && reference.metadata.is_none() {
            return reference.text;
        }
        let encoded = serde_json::json!({
            "text": reference.text,
            "attachments": reference
                .attachments
                .iter()
                .map(|path| path.to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            "metadata": reference.metadata,
        });
        format!("{RIG_REFERENCE_PREFIX}{encoded}")
    }
}

/// A product's reference for a message, whose fields are its text.
#[must_use]
pub fn reference(content: impl Into<String>) -> Reference {
    Reference::text(content)
}

/// Decode a rig reference into the fields the default echoing provider answers.
fn decode_reference(reference: &str) -> Option<MessageFields> {
    let encoded = reference.strip_prefix(RIG_REFERENCE_PREFIX)?;
    let value: serde_json::Value = serde_json::from_str(encoded).ok()?;
    let text = value.get("text")?.as_str()?.to_owned();
    let attachments = value
        .get("attachments")?
        .as_array()?
        .iter()
        .map(|path| path.as_str().map(PathBuf::from))
        .collect::<Option<Vec<_>>>()?;
    let metadata = match value.get("metadata")? {
        serde_json::Value::Null => None,
        serde_json::Value::String(text) => Some(text.clone()),
        _ => return None,
    };
    Some(MessageFields {
        text,
        attachments,
        metadata,
    })
}

/// Fields with one text and no attachments or metadata.
#[must_use]
pub fn text_fields(text: impl Into<String>) -> MessageFields {
    MessageFields {
        text: text.into(),
        attachments: Vec::new(),
        metadata: None,
    }
}

/// The rig's fields registry: a case registers fields for a reference (`set`, `set_text`) or
/// denies it (`deny`); an unregistered reference answers the fields its text encodes when `echo`
/// is on, and `None` otherwise.
#[derive(Default)]
pub struct Providers {
    entries: Mutex<HashMap<String, Option<MessageFields>>>,
    panics: Mutex<HashSet<String>>,
    calls: Mutex<Vec<String>>,
    echo: AtomicBool,
}

impl Providers {
    #[must_use]
    pub fn echo() -> Arc<Self> {
        let providers = Self::default();
        providers.echo.store(true, Ordering::SeqCst);
        Arc::new(providers)
    }

    #[must_use]
    pub fn silent() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Answer `fields` for `reference`.
    pub fn set(&self, reference: &str, fields: MessageFields) {
        self.entries
            .lock()
            .expect("the fields map is not poisoned")
            .insert(reference.to_owned(), Some(fields));
    }

    /// Answer text-only fields for `reference`.
    pub fn set_text(&self, reference: &str, text: impl Into<String>) {
        self.set(reference, text_fields(text));
    }

    /// Answer `None` for `reference`: the product can no longer fill it.
    pub fn deny(&self, reference: &str) {
        self.entries
            .lock()
            .expect("the fields map is not poisoned")
            .insert(reference.to_owned(), None);
    }

    /// Panic when asked for `reference`.
    pub fn panic(&self, reference: &str) {
        self.panics
            .lock()
            .expect("the panic set is not poisoned")
            .insert(reference.to_owned());
    }

    /// Every reference the provider was asked for, in order.
    #[must_use]
    pub fn calls(&self) -> Vec<String> {
        self.calls
            .lock()
            .expect("the call log is not poisoned")
            .clone()
    }
}

impl MessageProvider for Providers {
    fn fields(&self, reference: &str) -> Option<MessageFields> {
        self.calls
            .lock()
            .expect("the call log is not poisoned")
            .push(reference.to_owned());
        if self
            .panics
            .lock()
            .expect("the panic set is not poisoned")
            .contains(reference)
        {
            panic!("the test provider panicked for `{reference}`");
        }
        if let Some(entry) = self
            .entries
            .lock()
            .expect("the fields map is not poisoned")
            .get(reference)
        {
            return entry.clone();
        }
        if self.echo.load(Ordering::SeqCst) {
            if let Some(fields) = decode_reference(reference) {
                return Some(fields);
            }
            return Some(text_fields(reference));
        }
        None
    }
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
    outcomes: Mutex<Vec<MessageOutcome>>,
    refusing: AtomicBool,
    during: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    during_outcome: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Default for Collected {
    fn default() -> Self {
        Self {
            delivered: Mutex::new(Vec::new()),
            outcomes: Mutex::new(Vec::new()),
            refusing: AtomicBool::new(false),
            during: Mutex::new(None),
            during_outcome: Mutex::new(None),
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

    #[must_use]
    pub fn outcomes(&self) -> Vec<MessageOutcome> {
        self.outcome_lock().clone()
    }

    #[must_use]
    pub fn outcome_len(&self) -> usize {
        self.outcome_lock().len()
    }

    /// Run `hook` once inside the next outcome callback, before the outcome is recorded.
    pub fn during_next_outcome(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .during_outcome
            .lock()
            .expect("the outcome hook is not poisoned") = Some(Box::new(hook));
    }

    fn outcome_lock(&self) -> MutexGuard<'_, Vec<MessageOutcome>> {
        self.outcomes
            .lock()
            .expect("the outcome sink is not poisoned")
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

impl Outcomes for Collected {
    fn outcome(&self, outcome: MessageOutcome) {
        if let Some(hook) = self
            .during_outcome
            .lock()
            .expect("the outcome hook is not poisoned")
            .take()
        {
            hook();
        }
        self.outcome_lock().push(outcome);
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
    pub providers: Arc<Providers>,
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
        Self::open_with_options(
            sim,
            machine,
            floor,
            attachments_dir,
            rights,
            Some(Providers::echo()),
            true,
        )
    }

    /// A machine that sends nothing: no message-fields provider at all.
    pub fn open_without_provider(
        sim: &Sim,
        machine: &Machine,
        floor: Arc<dyn Floor>,
        attachments_dir: Option<PathBuf>,
        rights: mahbot_peers::peer::RightsConfig,
    ) -> Result<Self, String> {
        Self::open_with_options(sim, machine, floor, attachments_dir, rights, None, true)
    }

    /// A machine whose terminal outcomes stay tracing events: no outcomes callback.
    pub fn open_without_outcomes(
        sim: &Sim,
        machine: &Machine,
        floor: Arc<dyn Floor>,
        attachments_dir: Option<PathBuf>,
        rights: mahbot_peers::peer::RightsConfig,
    ) -> Result<Self, String> {
        Self::open_with_options(
            sim,
            machine,
            floor,
            attachments_dir,
            rights,
            Some(Providers::echo()),
            false,
        )
    }

    fn open_with_options(
        sim: &Sim,
        machine: &Machine,
        floor: Arc<dyn Floor>,
        attachments_dir: Option<PathBuf>,
        rights: mahbot_peers::peer::RightsConfig,
        provider: Option<Arc<Providers>>,
        with_outcomes: bool,
    ) -> Result<Self, String> {
        let collected = Collected::new();
        let moment = Arc::new(SimMoment::new(sim.clock().clone(), NOW));
        let runtime = sim.clock().runtime();
        let executions = Executions::new(Arc::clone(&runtime));
        let has_provider = provider.is_some();
        let providers = provider.unwrap_or_else(Providers::silent);
        let messages = Arc::new(machine.root.messages(
            machine.records.clone(),
            Arc::clone(&floor),
            Arc::clone(&moment) as Arc<dyn Moment>,
            collected.clone(),
            with_outcomes.then(|| Arc::clone(&collected) as Arc<dyn Outcomes>),
            has_provider.then(|| Arc::clone(&providers) as Arc<dyn MessageProvider>),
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
            providers,
            executions,
            inbox,
            endpoint: machine.endpoint().map_err(|error| error.to_string())?,
            tasks: Mutex::new(Vec::new()),
        })
    }

    /// The handle is kept: dropping the layer stops the service, and [`Self::endings`] reports it.
    pub fn serve(&self, connections: &Arc<Connections>, peer: &Machine) {
        let peer_id = peer.fingerprint();
        let epoch = peer.records().epoch(&peer_id);
        let inbox = Arc::clone(&self.inbox);
        let connections = Arc::clone(connections);
        let endpoint = self.endpoint.clone();
        let handle = tokio::spawn(async move {
            inbox
                .serve(connections, endpoint, epoch)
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

pub async fn wait_for_outcomes(
    sim: &Sim,
    collected: &Collected,
    count: usize,
    budget: Duration,
) -> Result<Vec<MessageOutcome>, String> {
    wait_until(sim, count, budget, "outcomes reported", || {
        (collected.outcome_len(), collected.outcomes())
    })
    .await
}

pub async fn wait_for(
    sim: &Sim,
    collected: &Collected,
    count: usize,
    budget: Duration,
) -> Result<Vec<Delivery>, String> {
    wait_until(sim, count, budget, "messages delivered", || {
        (collected.len(), collected.deliveries())
    })
    .await
}

async fn wait_until<T>(
    sim: &Sim,
    count: usize,
    budget: Duration,
    what: &str,
    poll: impl Fn() -> (usize, Vec<T>),
) -> Result<Vec<T>, String> {
    let mut spent = Duration::ZERO;
    loop {
        for _ in 0..WAIT_YIELDS {
            let (seen, values) = poll();
            if seen >= count {
                return Ok(values);
            }
            tokio::task::yield_now().await;
        }
        if spent >= budget {
            let (seen, _) = poll();
            return Err(format!(
                "{seen} of {count} {what} within {budget:?} of virtual time"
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
