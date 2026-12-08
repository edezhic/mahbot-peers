//! The seam the product runs: one machine runner and one runner per paired peer.
//!
//! [`Machine::open`] builds the machine from a storage root and the product's supplies: it mints
//! or loads the identity, opens the records, the log, the rights and the layers, builds the
//! endpoint, prunes an attempt whose lifetime passed and ends a right whose term passed. It builds
//! the beacon registration without starting it, so a machine that is not running is not findable.
//!
//! [`Machine::run`] is that machine's one future: it starts the registration and keeps it until
//! the future ends, runs the accept loop, and runs the thirty-second cadence that prunes an
//! expired attempt, ends a lapsed right, sweeps every peer's message queue and every listed
//! peer's action memory, and ends every transfer that has waited out its pair.
//! [`Machine::peer`] hands out the one runner per paired peer, and [`Peer::run`] is that peer's
//! keeper and reading service. A view of either machine's screen is the exception to the cadence:
//! the screen layer re-reads its own right on the keeper's five-second round, wherever the view is
//! waiting, so a view ends within that round rather than at the machine's thirty seconds.
//!
//! A machine may be less than a product's main one: it may host no assistant, take no message or
//! run no action, which is [`MachineConfig`] built without `.binding`, `.deliveries` or
//! `.executor`.
//!
//! Nothing here starts a loop the product did not ask for; dropping the future a runner returns
//! ends what that runner owns, and dropping the machine closes its endpoint and its registration.

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use quinn::{AsyncUdpSocket, Endpoint, Runtime};

use crate::identity::access::RootRefusal;
use crate::identity::{Fingerprint, Identity};
use crate::net::Transport;
use crate::peer::access::{Binding, Claim, Label, Right};
use crate::peer::actions::{ActionAnswer, ActionError, ActionId, Actions, Executor};
use crate::peer::audit::{AuditError, AuditLog};
use crate::peer::connect::{Connections, MACHINE_GONE_CAUSE};
use crate::peer::inbox::Inbox;
use crate::peer::messages::{Deliveries, Envelope, MessageError, Messages};
use crate::peer::moment::Moment;
use crate::peer::pair::{Opening, Outcome, PairError, Person};
use crate::peer::presence::{Presence, Registration};
use crate::peer::record::{Limits, LimitsError, RecordError, RecordStore};
use crate::peer::recovery::Recovery as Pacing;
use crate::peer::refusal::Refusal;
use crate::peer::rights::{Floor, Rights, RightsError, Supplies};
use crate::peer::screen::{Capture, Frames, ViewRefusal, ViewStart, Views, Want, Watcher};
use crate::peer::tools::{Catalogue, Listing, ToolError, Tools};
use crate::peer::transfer::{
    Digest, Offering, Sink, Source, Transfer, TransferError, TransferName, Transfers,
};

/// How often the machine runner's cadence runs: an attempt whose lifetime passed is pruned, a right
/// whose term passed is ended, every peer's message queue and every listed peer's action memory is
/// swept, a transfer that waited out its pair is ended and its sink told, and the first fault the
/// round could not mend is reported and the next round does the work again.
const CADENCE: Duration = Duration::from_secs(30);

/// The beacon this machine registers at: where it is and the key it is pinned to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BeaconConfig {
    address: SocketAddr,
    pinned: Fingerprint,
}

impl BeaconConfig {
    /// The beacon at `address`, pinned to `pinned`.
    #[must_use]
    pub const fn new(address: SocketAddr, pinned: Fingerprint) -> Self {
        Self { address, pinned }
    }

    /// The beacon's address.
    #[must_use]
    pub const fn address(&self) -> SocketAddr {
        self.address
    }

    /// The beacon's key, as the product pinned it.
    #[must_use]
    pub const fn pinned(&self) -> Fingerprint {
        self.pinned
    }
}

/// The supplies a machine cannot run without, and the named methods for everything else.
///
/// One way to build a machine: [`Self::new`] takes the five supplies it cannot run without — the
/// storage root, the datagram socket, the runtime, the clock and the policy floor — and every
/// other capability has a named method and a default. An absent capability means that capability
/// is refused: a machine with no delivery sink takes no message, one with no executor runs no
/// action and lists no tool, and one with no capture shows no screen. Absent declared addresses
/// mean none, and the limits, the transport and the tool catalogue start at their defaults.
///
/// The fields are private, so a field added later breaks nobody and a host cannot forget a
/// mandatory supply.
pub struct MachineConfig {
    root: PathBuf,
    socket: Arc<dyn AsyncUdpSocket>,
    runtime: Arc<dyn Runtime>,
    beacon: Option<BeaconConfig>,
    moment: Arc<dyn Moment>,
    deliveries: Option<Arc<dyn Deliveries>>,
    executor: Option<Arc<dyn Executor>>,
    tools: Catalogue,
    source: Option<Arc<dyn Source>>,
    sink: Option<Arc<dyn Sink>>,
    capture: Option<Arc<dyn Capture>>,
    frames: Option<Arc<dyn Frames>>,
    watcher: Option<Arc<dyn Watcher>>,
    floor: Arc<dyn Floor>,
    declared: Vec<SocketAddr>,
    limits: Limits,
    binding: Option<Binding>,
    transport: Transport,
}

impl MachineConfig {
    /// The five supplies a machine cannot run without.
    ///
    /// `root` is the storage root. It must exist; the crate never creates it. No account but the
    /// owner may create, remove or rename what is inside it, or inside the directory that holds
    /// it: [`Machine::open`] refuses such a root — and one that belongs to another account — as
    /// [`MachineError::Root`], before anything is created. A root that is a symbolic link is
    /// judged at its target.
    #[must_use]
    pub fn new(
        root: impl Into<PathBuf>,
        socket: Arc<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
        moment: Arc<dyn Moment>,
        floor: Arc<dyn Floor>,
    ) -> Self {
        Self {
            root: root.into(),
            socket,
            runtime,
            beacon: None,
            moment,
            deliveries: None,
            executor: None,
            tools: Catalogue::new(Vec::new()),
            source: None,
            sink: None,
            capture: None,
            frames: None,
            watcher: None,
            floor,
            declared: Vec::new(),
            limits: Limits::default(),
            binding: None,
            transport: Transport::default(),
        }
    }

    /// The beacon this machine registers at. Absent means it is not findable at one and reaches
    /// peers by direct path only.
    #[must_use]
    pub fn beacon(mut self, beacon: BeaconConfig) -> Self {
        self.beacon = Some(beacon);
        self
    }

    /// Where an inbound message goes. Absent means this machine takes no message:
    /// [`Deliveries`] says what a peer then sees.
    #[must_use]
    pub fn deliveries(mut self, deliveries: Arc<dyn Deliveries>) -> Self {
        self.deliveries = Some(deliveries);
        self
    }

    /// What runs an inbound action. Absent means this machine refuses "work on me" at grant and
    /// at use, and lists no tool: the answer is that a person cannot help.
    #[must_use]
    pub fn executor(mut self, executor: Arc<dyn Executor>) -> Self {
        self.executor = Some(executor);
        self
    }

    /// The tools this machine offers, in the order a peer's listing returns them.
    ///
    /// Declared here and nowhere else: machine-wide, fixed for the process's life, and in memory
    /// only, so two processes on one root may serve different catalogues. A catalogue that breaks
    /// a declaration rule fails [`Machine::open`] with a reason naming what is wrong, before
    /// anything is written or bound.
    #[must_use]
    pub fn tools(mut self, tools: Catalogue) -> Self {
        self.tools = tools;
        self
    }

    /// Where an offered file's bytes come from. Absent means this machine offers no file.
    #[must_use]
    pub fn source(mut self, source: Arc<dyn Source>) -> Self {
        self.source = Some(source);
        self
    }

    /// Where an inbound file's bytes land. Absent means this machine takes no file and cannot be
    /// granted [`Capability::PUT_FILES`](crate::peer::Capability::PUT_FILES).
    ///
    /// [`crate::peer::Directory`] is the sink this crate ships: a product that only wants received files in one
    /// directory names it and writes no receiving code. A product with its own storage writes its
    /// own [`Sink`].
    #[must_use]
    pub fn sink(mut self, sink: Arc<dyn Sink>) -> Self {
        self.sink = Some(sink);
        self
    }

    /// Where this machine's screen frames come from. Absent means a peer cannot watch its screen.
    #[must_use]
    pub fn capture(mut self, capture: Arc<dyn Capture>) -> Self {
        self.capture = Some(capture);
        self
    }

    /// Where a watched peer's frames land. Absent means this machine cannot start a view.
    #[must_use]
    pub fn frames(mut self, frames: Arc<dyn Frames>) -> Self {
        self.frames = Some(frames);
        self
    }

    /// Told when a peer starts and ends a view of this machine's screen.
    #[must_use]
    pub fn watcher(mut self, watcher: Arc<dyn Watcher>) -> Self {
        self.watcher = Some(watcher);
        self
    }

    /// The addresses the product knows this machine has. Absent means none are declared.
    #[must_use]
    pub fn declared(mut self, addresses: Vec<SocketAddr>) -> Self {
        self.declared = addresses;
        self
    }

    /// The record's attempt limit and attempt lifetime.
    ///
    /// Checked by [`Machine::open`] before anything is created: a limit no machine can run
    /// with — no tolerated failure, or an attempt that expires before a person can compare —
    /// is refused as [`MachineError::Limits`], and the machine leaves nothing behind.
    #[must_use]
    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// This machine's own connection-level fact: the account, the instance and the assistant a
    /// new pair is bound to. Absent on a machine that hosts no assistant of its own: a finished
    /// ceremony then leaves the pair unbound and invents no assistant, and the pair is named by
    /// the far side's claim — [`Machine::claim`] is that read — until the product binds this
    /// machine to one with [`Rights::bind`].
    #[must_use]
    pub fn binding(mut self, binding: Binding) -> Self {
        self.binding = Some(binding);
        self
    }

    /// The transport the endpoint is built from.
    ///
    /// Checked by [`Machine::open`] before anything is created: a transport whose idle timeout
    /// cannot be expressed, one the keeper cannot settle inside, or one whose keep-alive could
    /// never fire is refused as [`MachineError::Transport`], and the machine leaves nothing
    /// behind.
    #[must_use]
    pub fn transport(mut self, transport: Transport) -> Self {
        self.transport = transport;
        self
    }
}

impl fmt::Debug for MachineConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MachineConfig")
            .field("root", &self.root)
            .field("beacon", &self.beacon)
            .field("declared", &self.declared)
            .finish_non_exhaustive()
    }
}

/// Why a machine runner could not be built.
#[derive(Debug)]
#[non_exhaustive]
pub enum MachineError {
    /// The key file could not be loaded or minted.
    Identity(crate::identity::keyfile::KeyFileError),
    /// The storage root, or the directory that holds it, lets an account other than its owner
    /// create, remove or rename what is inside. Judged before anything is created.
    Root(RootRefusal),
    /// The limits the machine was configured with are ones no machine can run with.
    Limits(LimitsError),
    /// The record store could not be opened or pruned.
    Record(RecordError),
    /// The audit log could not be opened.
    Audit(AuditError),
    /// The message layer could not be opened.
    Messages(Box<MessageError>),
    /// The action layer could not be opened.
    Actions(Box<ActionError>),
    /// The declared catalogue breaks a declaration rule: a name that cannot name a tool, two
    /// entries with the same name in the same case or another, a description that breaks a line,
    /// or a catalogue past its bound.
    Catalogue(ToolError),
    /// The start-up expiry of a right whose term passed could not be written.
    Rights(RightsError),
    /// The endpoint could not be built, or the transport is one the manager cannot use.
    Transport(crate::net::TransportError),
}

impl fmt::Display for MachineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity(error) => error.fmt(f),
            Self::Root(error) => error.fmt(f),
            Self::Limits(error) => error.fmt(f),
            Self::Record(error) => error.fmt(f),
            Self::Audit(error) => error.fmt(f),
            Self::Messages(error) => error.fmt(f),
            Self::Actions(error) => error.fmt(f),
            Self::Catalogue(error) => error.fmt(f),
            Self::Rights(error) => error.fmt(f),
            Self::Transport(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for MachineError {}

impl From<crate::identity::keyfile::KeyFileError> for MachineError {
    fn from(error: crate::identity::keyfile::KeyFileError) -> Self {
        // The root is judged at the start of the key step, before the key file is read or minted;
        // its refusal is the root's own, not a fault of the key.
        match error {
            crate::identity::keyfile::KeyFileError::Root(refusal) => Self::Root(refusal),
            other => Self::Identity(other),
        }
    }
}

impl From<LimitsError> for MachineError {
    fn from(error: LimitsError) -> Self {
        Self::Limits(error)
    }
}

impl From<RecordError> for MachineError {
    fn from(error: RecordError) -> Self {
        Self::Record(error)
    }
}

impl From<AuditError> for MachineError {
    fn from(error: AuditError) -> Self {
        Self::Audit(error)
    }
}

impl From<MessageError> for MachineError {
    fn from(error: MessageError) -> Self {
        Self::Messages(Box::new(error))
    }
}

impl From<ActionError> for MachineError {
    fn from(error: ActionError) -> Self {
        Self::Actions(Box::new(error))
    }
}

impl From<ToolError> for MachineError {
    fn from(error: ToolError) -> Self {
        Self::Catalogue(error)
    }
}

impl From<RightsError> for MachineError {
    fn from(error: RightsError) -> Self {
        Self::Rights(error)
    }
}

impl From<crate::net::TransportError> for MachineError {
    fn from(error: crate::net::TransportError) -> Self {
        Self::Transport(error)
    }
}

/// One machine as the product runs it.
pub struct Machine {
    inner: Arc<Inner>,
}

/// The state of one machine, as the product shows it.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct MachineState {
    /// The beacon registration, when the machine has a beacon.
    pub registration: Option<Registration>,
    /// The peers a person paired, and the assistant each is bound to, if a binding was decided.
    pub peers: Vec<PairedPeer>,
    /// What this machine's own work could not do: the start-up prune or rights expiry, or the
    /// cadence's attempt prune, rights expiry, message sweep or action-memory sweep.
    /// [`Refusal::person_can_help`] says whether a person can act on it, and it can be
    /// [`Refusal::Momentary`] — a fault of the moment is reported rather than swallowed. `None`
    /// when that work all succeeded. This read never writes it; a single record it could not read
    /// is on the peer it belongs to, as [`PairedPeer::trouble`].
    pub trouble: Option<Refusal>,
    /// What this read could not read: the records directory could not be listed, so `peers` is
    /// empty and this says why. `None` when the directory was listed.
    pub unread: Option<Refusal>,
}

/// One peer a person paired, and the assistant this machine bound it to, if it has one.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedPeer {
    /// The peer.
    pub peer: Fingerprint,
    /// The assistant the binding names, when this machine decided one: `None` on a machine that
    /// hosts no assistant and has not bound itself to the one a claim names.
    pub assistant: Option<Label>,
    /// What this machine could not read for the peer at this instant, when it could not read the
    /// peer's record. The peer is still listed — one unreadable record does not hide the rest —
    /// and this says why it has no assistant and no runner.
    pub trouble: Option<Refusal>,
}

/// How a live connection is carried, as a product shows it.
pub use crate::peer::connect::Route;

/// The recovery state of one pair, as the product shows it.
///
/// `Idle` when nothing is dialling — the product has not started the runner, a runner it started
/// was cancelled, or a stop's cause has gone — and otherwise what the pair is doing. The policy's
/// own type carries the dial's `ConnectFailure` for the layers; the product sees the one
/// vocabulary.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Recovery {
    /// Nothing is dialling the pair: the product has not started this peer's runner, a runner
    /// it started was cancelled, or the decision that stopped one no longer holds. The pair
    /// is dialled as soon as a runner starts.
    Idle,
    /// The pair has a live connection.
    Connected,
    /// A dial is in flight.
    Dialling {
        /// How many of this episode's dials have reached nothing, this one counted.
        dial: u32,
    },
    /// The next dial is due after this long.
    Waiting {
        /// How long until the next dial is due.
        after: Duration,
        /// How many of this episode's dials reached nothing.
        dial: u32,
        /// What the last dial of this episode met. A connection that arrived from another build is
        /// not a dial of the pair, so its answer is [`PeerState::last`] and not this.
        last: Option<Refusal>,
    },
    /// This episode is used up; the pair is dialled once a re-check after this long.
    Exhausted {
        /// How long until the next single dial is due.
        after: Duration,
        /// How many of the episode's dials reached nothing.
        dials: u32,
        /// What the last dial of the episode met; `None` once the pair's own connection disproved
        /// it, which only a version refusal can be. An arrival is not a dial, and its answer is
        /// [`PeerState::last`].
        last: Option<Refusal>,
    },
    /// Nothing dials it again by itself until a person acts.
    Stopped {
        /// What stopped it.
        cause: Refusal,
    },
}

/// The state of one peer, as the product shows it.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct PeerState {
    /// The peer.
    pub peer: Fingerprint,
    /// How the live connection is carried: `Some(Route::Beacon)` says it goes through the
    /// beacon, `Some(Route::Direct)` says it is straight between the machines, and `None`
    /// says there is no live connection to name a route for.
    pub route: Option<Route>,
    /// What the recovery policy is doing.
    pub recovery: Recovery,
    /// The last refusal the pair met — by a dial, or by a connection that arrived while the pair
    /// held no connection of its own; an arrival on a live pair is not kept, because the connection
    /// there is the peer at this build's version. A tunnel's stops being it once a direct path
    /// carries the pair. It is wider than `recovery`'s own `last`, which is what the last dial met:
    /// a version refusal from an arrival is here alone, because it was not a dial.
    pub last: Option<Refusal>,
    /// Every row on file for this peer, per assistant, as the record carries them — a row a person
    /// withdrew, one a term ended and one whose capability this machine cannot serve are all here.
    /// [`PeerState::live_rights`] is the view of what is live here now.
    ///
    /// It is wider than [`crate::peer::Rights::rights`], which answers one pair: a machine that
    /// rebound the peer keeps the rows of the pair it left, and this is the only read that reaches
    /// them.
    pub rights: Vec<Right>,
    /// The rows that are live here: the same view as [`crate::peer::Rights::live`], over a whole
    /// peer. [`PeerState::rights`] is every row on file.
    pub live_rights: Vec<Right>,
    /// How many messages are waiting to be sent.
    pub waiting: usize,
    /// What this machine could not read or find for the peer at this instant: no record
    /// ([`Refusal::NotPaired`]), a record or a queue it could not read, or a fault of the moment.
    /// `None` when everything was read; a field the failed read would have filled is left at its
    /// default, and this says which read failed or found nothing.
    pub trouble: Option<Refusal>,
}

struct Inner {
    identity: Identity,
    endpoint: Endpoint,
    store: RecordStore,
    audit: AuditLog,
    rights: Arc<Rights>,
    /// What this machine can carry out, computed once from the configuration: the delivery sink,
    /// the file sink and the capture. The decision refuses a capability it cannot serve, and
    /// [`PeerState::live_rights`] reports only what it can.
    supplies: Supplies,
    messages: Arc<Messages>,
    actions: Arc<Actions>,
    tools: Arc<Tools>,
    transfers: Arc<Transfers>,
    views: Arc<Views>,
    source: Option<Arc<dyn Source>>,
    connections: Arc<Connections>,
    presence: Option<Arc<Presence>>,
    binding: Option<Binding>,
    inbox: Arc<Inbox>,
    runtime: Arc<dyn Runtime>,
    moment: Arc<dyn Moment>,
    peers: Mutex<BTreeMap<Fingerprint, Weak<Peer>>>,
    trouble: Arc<Mutex<Option<Refusal>>>,
    stopped: AtomicBool,
    /// Whether the machine runner is running now. Two accept loops and two cadences on one
    /// endpoint is a second of everything, so a second concurrent run answers at once.
    running: AtomicBool,
}

impl fmt::Debug for Inner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Machine")
            .field("identity", &self.identity)
            .field("beacon", &self.presence.is_some())
            .finish_non_exhaustive()
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        self.inner.stopped.store(true, Ordering::SeqCst);
        // Every pair this machine holds ends with it, tunnels included, so a peer's runner still
        // alive cannot keep a connection — or the beacon's place for it — past the machine.
        self.inner.connections.close_all();
        self.inner
            .endpoint
            .close(0u32.into(), MACHINE_GONE_CAUSE.as_bytes());
        if let Some(presence) = &self.inner.presence {
            presence.halt();
        }
    }
}

impl Inner {
    /// What the machine last failed to do on its own cadence, if anything.
    fn trouble(&self) -> Option<Refusal> {
        self.trouble
            .lock()
            .expect("the trouble slot is not poisoned")
            .clone()
    }
}

/// The first of the two faults one cadence round is handed — the record it could not prune and the
/// term it could not mark ended — in the one vocabulary. The caller folds in what the queue and
/// action-memory sweeps could not do.
fn cadence_trouble(record: Option<RecordError>, expired: Option<RightsError>) -> Option<Refusal> {
    record
        .map(Refusal::from)
        .or_else(|| expired.map(Refusal::from))
}

/// Report a start-up fault a retry can mend, keeping the first one seen.
///
/// Both start-up sweeps — the record prune and the rights expiry — answer the same way: a
/// non-deferrable refusal stops the machine, and a fault of the moment is shown in its state
/// rather than dropped, because the cadence's first round may be thirty seconds away.
fn note_startup_fault(trouble: &Mutex<Option<Refusal>>, error: Refusal) {
    trouble
        .lock()
        .expect("the trouble slot is not poisoned")
        .get_or_insert(error);
}

/// The layers one machine runner owns.
struct Layers {
    messages: Arc<Messages>,
    actions: Arc<Actions>,
    tools: Arc<Tools>,
    transfers: Arc<Transfers>,
    views: Arc<Views>,
    inbox: Arc<Inbox>,
}

/// Open the layers the machine runner owns, over one root and one log.
fn open_layers(
    config: &MachineConfig,
    store: &RecordStore,
    audit: &AuditLog,
    catalogue: Arc<Catalogue>,
) -> Result<Layers, MachineError> {
    let messages = Arc::new(Messages::open(
        &config.root,
        store.clone(),
        audit.clone(),
        Arc::clone(&config.floor),
        Arc::clone(&config.moment) as Arc<dyn Moment>,
        config.deliveries.clone(),
        Arc::clone(&config.runtime),
    )?);
    let actions = Arc::new(Actions::open(
        &config.root,
        store.clone(),
        audit.clone(),
        Arc::clone(&config.floor),
        Arc::clone(&config.moment) as Arc<dyn Moment>,
        config.executor.clone(),
        Arc::clone(&catalogue),
        Arc::clone(&config.runtime),
    )?);
    let tools = Arc::new(Tools::open(
        store.clone(),
        audit.clone(),
        Arc::clone(&config.floor),
        Arc::clone(&config.moment) as Arc<dyn Moment>,
        actions.serves_work(),
        catalogue,
        Arc::clone(&config.runtime),
    )?);
    let transfers = Arc::new(Transfers::open(
        store.clone(),
        audit.clone(),
        Arc::clone(&config.floor),
        Arc::clone(&config.moment) as Arc<dyn Moment>,
        config.sink.clone(),
        Arc::clone(&config.runtime),
    ));
    let mut inbox = Inbox::new(
        Arc::clone(&messages),
        Arc::clone(&actions),
        Arc::clone(&tools),
        Arc::clone(&config.runtime),
    );
    if config.sink.is_some() {
        inbox = inbox.with_transfers(Arc::clone(&transfers));
    }
    // The screen layer is built even on a machine that cannot capture: the decision refuses that
    // capability, and the layer is what a served view runs on.
    let views = Arc::new(Views::open(
        store.clone(),
        audit.clone(),
        Arc::clone(&config.floor),
        Arc::clone(&config.moment) as Arc<dyn Moment>,
        config.capture.clone(),
        config.frames.clone(),
        config.watcher.clone(),
        Arc::clone(&config.runtime),
    ));
    inbox = inbox.with_screens(Arc::clone(&views));
    Ok(Layers {
        messages,
        actions,
        tools,
        transfers,
        views,
        inbox: Arc::new(inbox),
    })
}

impl Machine {
    /// Build the machine runner over `config`, answering the handle the product keeps.
    ///
    /// This is the only way into a machine: the identity is minted or loaded from the root,
    /// every layer is opened over it, and the endpoint is built over the socket and runtime
    /// the product supplied. It prunes an attempt whose lifetime passed and ends a right whose
    /// term passed, so neither outlives a restart, and a fault of the moment those met is shown in
    /// [`MachineState::trouble`] rather than dropped. No peer's runner is built here:
    /// [`Machine::peer`] is what hands out one runner per paired peer. The beacon registration is
    /// built here but not started: it belongs to [`Machine::run`], so a machine that is not running
    /// is not findable.
    ///
    /// # Errors
    ///
    /// The first refusal from the configuration, the root, the key file, the records, the log, a
    /// layer, the start-up prune or rights expiry that was not a fault of the moment, the
    /// transport or the connection manager.
    ///
    /// Every check that reads nothing but the configuration comes first, before anything is
    /// written, so a machine refused for one leaves no key, no log and no directory behind:
    ///
    /// 1. the declared catalogue ([`MachineError::Catalogue`]);
    /// 2. the limits ([`MachineError::Limits`]);
    /// 3. the transport ([`MachineError::Transport`]);
    /// 4. the storage root and the directory that holds it ([`MachineError::Root`]), judged at
    ///    the start of the key step — a missing root is refused rather than created, through
    ///    [`MachineError::Identity`];
    /// 5. the key, the records, the log, the rights, the layers, the endpoint and the connection
    ///    manager, in that order.
    ///
    /// A machine is opened inside the runtime it was given: the endpoint it builds spawns its
    /// driver there, and a runtime that is not in context raises when asked to. That raise is the
    /// runtime's own answer and this crate does not catch it.
    pub fn open(config: MachineConfig) -> Result<Arc<Self>, MachineError> {
        // Before anything is written or bound: a bad catalogue, a limit or a transport leaves
        // nothing behind.
        config.tools.validate()?;
        config.limits.validate()?;
        config.transport.validate()?;
        let identity = crate::identity::keyfile::load_or_create(&config.root)?;
        let store = RecordStore::open(&config.root, config.limits)?;
        let trouble = Arc::new(Mutex::new(None));
        let now = config.moment.now();
        // A start-up sweep that a momentary fault refused is reported in the machine's state
        // rather than dropped: the cadence would report the same fault on its first round.
        if let Err(error) = store.prune_expired(now) {
            if error.deferrable() {
                note_startup_fault(&trouble, Refusal::from(error));
            } else {
                return Err(error.into());
            }
        }
        let audit = AuditLog::open(&config.root)?;
        // What this machine can carry out, computed once: the decision refuses a capability with
        // no supply, and the live view reports only what it can serve.
        let supplies = Supplies {
            write: config.deliveries.is_some(),
            put_files: config.sink.is_some(),
            see_screen: config.capture.is_some(),
            work: config.executor.is_some(),
        };
        let rights = Arc::new(Rights::new(
            store.clone(),
            audit.clone(),
            supplies,
            Arc::clone(&config.moment),
        ));
        // A term that passed while the machine was off is marked ended now, so a person's grant
        // cannot outlive its term across a restart.
        if let Err(error) = rights.end_expired(now) {
            if !error.deferrable() {
                return Err(error.into());
            }
            note_startup_fault(&trouble, Refusal::from(error));
        }
        let catalogue = Arc::new(config.tools.clone());
        let Layers {
            messages,
            actions,
            tools,
            transfers,
            views,
            inbox,
        } = open_layers(&config, &store, &audit, catalogue)?;
        let endpoint = config.transport.endpoint(
            Arc::clone(&config.socket),
            Arc::clone(&config.runtime),
            &identity,
            Arc::new(store.clone()),
        )?;
        let beacon = config.beacon.map(|beacon| {
            crate::beacon::Beacon::new(
                endpoint.clone(),
                Arc::clone(&config.runtime),
                beacon.address,
                beacon.pinned,
                identity.clone(),
            )
        });
        // Built, not started: the registration belongs to the run future, so a machine that is
        // not running is not findable at the beacon. `Machine::run` starts it.
        let presence = beacon.map(|beacon| Arc::new(Presence::build(beacon)));
        let manager = Connections::new(
            &identity,
            store.clone(),
            Arc::clone(&config.moment) as Arc<dyn Moment>,
            None,
            Arc::clone(&config.runtime),
            &config.transport,
        )?;
        let connections = Arc::new(match presence.clone() {
            Some(presence) => manager.with_presence(presence),
            None => manager,
        });
        connections.declares(config.declared.iter().copied());
        connections.attach_rights(Arc::clone(&rights));
        Ok(Arc::new(Self {
            inner: Arc::new(Inner {
                identity,
                endpoint,
                store,
                audit,
                rights,
                supplies,
                messages,
                actions,
                tools,
                transfers,
                views,
                source: config.source,
                connections,
                presence,
                binding: config.binding.map(|binding| binding.stamped(now)),
                inbox,
                runtime: config.runtime,
                moment: config.moment,
                peers: Mutex::new(BTreeMap::new()),
                trouble,
                stopped: AtomicBool::new(false),
                running: AtomicBool::new(false),
            }),
        }))
    }

    /// This machine's state, read now.
    ///
    /// The records directory is the source, not this handle's loaded copy: every record is read
    /// on its own, so one this machine cannot read is listed with [`PairedPeer::trouble`] instead
    /// of hiding the peers after it, and a record another process wrote is seen here.
    #[must_use]
    pub fn state(&self) -> MachineState {
        // A directory that cannot be listed is a fault of this read: the peer list cannot be read
        // at all, and saying so is truer than showing the last list this handle held.
        let (listed, unread) = match self.inner.store.listed() {
            Ok(listed) => (listed, None),
            Err(error) => (Vec::new(), Some(Refusal::from(error))),
        };
        let mut peers = Vec::new();
        for peer in listed {
            match self.inner.store.reread(&peer) {
                Ok(Some(record)) if record.is_paired() => peers.push(PairedPeer {
                    peer,
                    assistant: record
                        .binding()
                        .map(|binding| binding.fact().assistant().clone()),
                    trouble: None,
                }),
                Ok(_) => {}
                Err(error) => peers.push(PairedPeer {
                    peer,
                    assistant: None,
                    trouble: Some(Refusal::from(error)),
                }),
            }
        }
        MachineState {
            registration: self
                .inner
                .presence
                .as_ref()
                .map(|presence| presence.state()),
            peers,
            trouble: self.inner.trouble(),
            unread,
        }
    }

    /// This machine's own identity: its key's one human rendering.
    ///
    /// A cheap read of what the machine already holds, unlike [`Self::state`], which lists every
    /// peer and re-reads each peer's record from disk.
    #[must_use]
    pub fn identity(&self) -> Fingerprint {
        self.inner.identity.fingerprint()
    }

    /// Ask for the runner of a peer whose record says a person paired it.
    ///
    /// The same peer answers the same runner until it is dropped: re-binding the peer to the
    /// other assistant does not create a second one.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotPaired`], [`Refusal::TrustWithdrawn`], [`Refusal::Closed`],
    /// [`Refusal::RecordUnusable`] or [`Refusal::Momentary`] when the record says the peer has no
    /// runner: a record fault the layer calls momentary is retryable, and the same call answers
    /// the runner once it passes.
    pub fn peer(&self, peer: &Fingerprint) -> Result<Arc<Peer>, Refusal> {
        let id = *peer;
        // One lock for the check and the insert: two callers cannot build two runners for one
        // peer, which would be two keepers and two readers on one connection.
        let mut peers = self
            .inner
            .peers
            .lock()
            .expect("the peer map is not poisoned");
        if let Some(existing) = peers.get(&id).and_then(Weak::upgrade) {
            return Ok(existing);
        }
        let record = match self.inner.store.reread(&id) {
            Ok(record) => record.ok_or(Refusal::NotPaired)?,
            Err(error) => return Err(Refusal::from(error)),
        };
        // The crate's one classifier, in the record's own precedence: the same record answers
        // the same reason here and in the keeper.
        if let Some(untrusted) = record.untrusted(&self.inner.store.limits()) {
            return Err(untrusted.into());
        }
        let runner = Arc::new(Peer {
            machine: Arc::downgrade(&self.inner),
            id,
            claimed: AtomicBool::new(false),
        });
        peers.insert(id, Arc::downgrade(&runner));
        Ok(runner)
    }

    /// Report that this machine's network changed: the affected pairs start a fresh episode, and
    /// the registration is renewed on a new session — unless the runner is not running, in which
    /// case there is no registration to renew and nothing registers until the next run. A beacon
    /// dial that is in flight when the change lands is not registered on: the session it produces
    /// is closed unregistered and the next round dials for the attempt that replaced it.
    pub fn network_changed(&self) {
        self.inner.connections.network_changed();
    }

    /// Run the machine: the accept loop, the beacon registration and the cadence.
    ///
    /// The future holds no strong reference to the machine, so dropping the product's
    /// `Arc<Machine>` closes the endpoint and stops the registration, and this future then
    /// ends. It also ends when the endpoint closes for any other reason. Nothing inside the
    /// crate ends it by itself, and nothing restarts it.
    ///
    /// One accept loop, one registration and one cadence per machine: a second concurrent call
    /// answers at once and starts nothing. The beacon presence belongs to this future: it
    /// registers while the runner runs and stops when the runner ends, however it ends — a closed
    /// endpoint or a product that drops the future — so a machine nothing is accepting for is
    /// never left looking findable. A later run registers again.
    ///
    /// Every thirty seconds the cadence prunes an attempt whose lifetime passed, ends a right
    /// whose term passed, sweeps every peer's message queue and every listed peer's action memory,
    /// ends every transfer that waited out its pair, and reports the first fault it could not mend
    /// in [`MachineState::trouble`].
    ///
    /// The future is [`Send`], so a product spawns it on any runtime it likes.
    pub fn run(self: &Arc<Self>) -> impl std::future::Future<Output = ()> + Send + 'static {
        let machine = Arc::downgrade(&self.inner);
        async move {
            let Some(inner) = machine.upgrade() else {
                return;
            };
            // One accept loop and one cadence per machine: a second concurrent run has nothing
            // to add and must not put a second accept loop on the endpoint.
            if inner.running.swap(true, Ordering::SeqCst) {
                return;
            }
            let _running = MachineRunning(Arc::downgrade(&inner));
            // The presence is tied to this future: it starts here and the guard below stops it
            // when the future ends, so a machine with no accept loop is not findable. The guard is
            // declared after `_running` so it drops first: this run's registration is stopped
            // before its place is given back, so the next run starts with nothing of this one left
            // registered.
            let _presence = inner.presence.as_ref().map(|presence| {
                let run = presence.start();
                PresenceRunning {
                    presence: Arc::clone(presence),
                    run,
                }
            });
            let connections = Arc::clone(&inner.connections);
            let endpoint = inner.endpoint.clone();
            let runtime = Arc::clone(&inner.runtime);
            let moment = Arc::clone(&inner.moment);
            let store = inner.store.clone();
            let rights = Arc::clone(&inner.rights);
            let messages = Arc::clone(&inner.messages);
            let actions = Arc::clone(&inner.actions);
            let transfers = Arc::clone(&inner.transfers);
            let trouble = Arc::clone(&inner.trouble);
            drop(inner);
            let accept = connections.serve(endpoint);
            let cadence = async move {
                loop {
                    crate::beacon::sleep(&*runtime, CADENCE).await;
                    let now = moment.now();
                    let record = store.prune_expired(now).err();
                    let expired = rights.end_expired(now).err();
                    let mut failed = cadence_trouble(record, expired);
                    // The sweep a live pair's reader makes for itself; a peer whose runner has
                    // ended — a withdrawn pair — has nobody else to expire its queue and its
                    // action memory, and its dropped-queue audit entry would never be written.
                    // The directory is the set of peers, not this handle's cache, so a record
                    // another process wrote is swept too — the prune above is the one exception,
                    // because an attempt another process started is that process's to end. One
                    // peer's refusal does not stop the round for the rest: the first is reported
                    // and the sweep goes on.
                    if let Err(error) = messages.sweep() {
                        failed.get_or_insert_with(|| Refusal::from(error));
                    }
                    // A transfer whose pair never came back would otherwise wait for ever, with
                    // its sink's unfinished bytes and its name held: the product's own view runs
                    // the same expiry, but a product that never looks still has its sink told.
                    transfers.sweep();
                    match store.listed() {
                        Ok(listed) => {
                            for peer in &listed {
                                if let Err(error) = actions.sweep(peer) {
                                    failed.get_or_insert_with(|| Refusal::from(error));
                                }
                            }
                        }
                        Err(error) => {
                            failed.get_or_insert_with(|| Refusal::from(error));
                        }
                    }
                    *trouble.lock().expect("the trouble slot is not poisoned") = failed;
                }
            };
            // The cadence never answers; the accept loop answers when the endpoint closes.
            crate::peer::stream::either(accept, cadence).await;
        }
    }

    /// The message layer, as the product holds it to enqueue and read.
    #[must_use]
    pub fn messages(&self) -> &Arc<Messages> {
        &self.inner.messages
    }

    /// The action layer, as the product holds it to ask and read.
    #[must_use]
    pub fn actions(&self) -> &Arc<Actions> {
        &self.inner.actions
    }

    /// The transfer layer, as the product holds it to offer and watch.
    #[must_use]
    pub fn transfers(&self) -> &Arc<Transfers> {
        &self.inner.transfers
    }

    /// The screen layer, as the product holds it to see the views this machine runs and to stop the
    /// view of its own screen that a peer runs. The product's start verb is [`Self::view`].
    #[must_use]
    pub fn views(&self) -> &Arc<Views> {
        &self.inner.views
    }

    /// The rights, as the product holds them to read and to issue a person's acts.
    #[must_use]
    pub fn rights(&self) -> &Arc<Rights> {
        &self.inner.rights
    }

    /// The audit log, as the product reads it: `entries()` for what it holds and `removed()` for
    /// how many entries each part has given way. The peer-driven part is a record of recent
    /// activity, and how far back it reaches depends on how busy the machine is.
    #[must_use]
    pub fn audit(&self) -> &AuditLog {
        &self.inner.audit
    }

    /// Run one acquaintance ceremony and answer the comparison through `person`.
    ///
    /// On a machine that has a [`MachineConfig::binding`], the pair is bound to it as part of the
    /// act and the default right is issued for it, so a finished ceremony leaves a pair that can
    /// speak without a second call — unless this machine's record already names a binding, because
    /// a ceremony does not move a pair to another assistant; [`Rights::bind`] is that act. A
    /// machine with no binding binds nothing and issues nothing: the pair stays unnamed until the
    /// far side's claim arrives, [`Self::claim`] is that read, and the default is issued for the
    /// pair the claim names. Where the act does run, it asks the record the ceremony itself wrote
    /// whether a binding is already there, and a fault of the moment on the record or on the bind
    /// surfaces as an error rather than a silent success.
    ///
    /// # Errors
    ///
    /// [`PairError`] when the ceremony cannot run or the record refuses.
    pub async fn pair<P: Person>(&self, opening: Opening, person: P) -> Result<Outcome, PairError> {
        let presence = self.inner.presence.as_ref().ok_or(PairError::NoBeacon)?;
        let outcome = crate::peer::pair::run(
            presence,
            &self.inner.identity,
            opening,
            &self.inner.store,
            &*self.inner.moment,
            person,
        )
        .await?;
        if let Outcome::Paired { peer, .. } | Outcome::AlreadyPaired { peer } = &outcome
            && let Some(binding) = self.inner.binding.clone()
        {
            // The act the product must not have to remember: the pair is bound to this machine's
            // assistant, and `bind` issues the default for it. A fault of the moment is retried
            // here, and the question "is there a binding already" is asked of the record the
            // ceremony produced, which this handle holds.
            let peer_id = *peer;
            if self.inner.store.binding(&peer_id).is_none() {
                crate::peer::pair::retry_record(
                    &*self.inner.runtime,
                    || self.inner.rights.bind(&peer_id, binding.clone()),
                    RightsError::deferrable,
                )
                .await
                .map_err(PairError::Rights)?;
            }
        }
        Ok(outcome)
    }

    /// The far side's claim about the pair, read fresh: the fact the peer's machine last sent,
    /// naming the assistant it decided this machine's pair is.
    ///
    /// `None` when no claim has arrived — a peer whose machine has recorded no binding sends
    /// nothing, and a peer this machine holds no record for has no claim either. A claim on file
    /// always reads: it is decoded before it is stored, so bytes this build cannot read are refused
    /// then rather than kept.
    ///
    /// # Errors
    ///
    /// [`Refusal`] when the peer's record cannot be read at this instant.
    pub fn claim(&self, peer: &Fingerprint) -> Result<Option<Claim>, Refusal> {
        match self.inner.store.reread(peer) {
            Ok(record) => Ok(record.and_then(|record| record.claim())),
            Err(error) => Err(Refusal::from(error)),
        }
    }

    /// Enqueue one message for `peer`.
    ///
    /// The machine stamps it with the moment its own clock reads.
    ///
    /// # Errors
    ///
    /// The message layer's refusal.
    pub fn send(&self, peer: &Fingerprint, body: &[u8]) -> Result<Envelope, MessageError> {
        self.inner.messages.send(peer, body)
    }

    /// Ask `peer` to run one action — one opaque command.
    ///
    /// A tool call names its tool and is [`Self::invoke`].
    ///
    /// # Errors
    ///
    /// The action layer's refusal.
    pub async fn request(
        &self,
        peer: &Fingerprint,
        id: ActionId,
        body: &[u8],
    ) -> Result<ActionAnswer, ActionError> {
        self.inner
            .actions
            .request(
                &self.inner.connections,
                &self.inner.endpoint,
                peer,
                id,
                body,
            )
            .await
    }

    /// Ask `peer` for the catalogue of tools it offers, and answer what became of it.
    ///
    /// A listing is a read: it spends no action, writes no journal entry and leaves no audit row
    /// of its own — a refused listing is recorded as a refusal, except a request with no record
    /// for the pair, which has no pair to record against. It reaches the peer the way an action
    /// does — it dials when the pair is down — and answers
    /// [`Listing::NotReached`] when the request or its answer did not come through whole. A peer
    /// this machine has no pair with fails locally with [`Refusal::NotPaired`], before any request
    /// leaves this machine, and a dial that names its own failure is that refusal rather than "not
    /// reached". `tools` states the closed answer set, the right the
    /// request runs under and the bounds a product plans around.
    ///
    /// # Errors
    ///
    /// The record's own refusals — [`Refusal::NotPaired`], [`Refusal::TrustWithdrawn`],
    /// [`Refusal::Closed`] and [`Refusal::RecordUnusable`] — a record whose read is still failing when
    /// its window ends ([`Refusal::Momentary`]), and the dial's own named failures, in the same
    /// vocabulary an action's request answers. The answer is a bare [`Refusal`] rather than a
    /// layer error of its own because that vocabulary is the whole of what a listing can fail
    /// with locally: there is nothing else for a wrapper to name.
    pub async fn list_tools(&self, peer: &Fingerprint) -> Result<Listing, Refusal> {
        self.inner
            .tools
            .list(&self.inner.connections, &self.inner.endpoint, peer)
            .await
    }

    /// Ask `peer` to run one of the tools it declared, by name.
    ///
    /// The action layer's guarantees hold: the identifier is the caller's and must be remembered
    /// before asking, a repeat of one that ran answers "already executed", and an unknown outcome
    /// is marked durably and never retried by this crate. The executor on the far machine is
    /// handed the tool's name and the body. A name the peer does not declare is answered
    /// [`ActionAnswer::NoSuchTool`] before anything runs and is not remembered; a name that
    /// cannot name a tool at all is refused here with [`ActionError::ToolName`].
    ///
    /// # Errors
    ///
    /// The action layer's refusal.
    pub async fn invoke(
        &self,
        peer: &Fingerprint,
        id: ActionId,
        name: &str,
        body: &[u8],
    ) -> Result<ActionAnswer, ActionError> {
        self.inner
            .actions
            .invoke(
                &self.inner.connections,
                &self.inner.endpoint,
                peer,
                id,
                name,
                body,
            )
            .await
    }

    /// Offer one whole file to `peer`.
    ///
    /// The name is a [`TransferName`], so a file whose name holds a path separator, a drive
    /// designator, a NUL or any other control character, or whose name is exactly `.` or `..`,
    /// cannot be offered at all: [`TransferName::new`] refuses it before there is an offer to
    /// make. A transfer's name is never a path, whatever sink the receiving machine uses.
    ///
    /// # Errors
    ///
    /// The transfer layer's refusal, [`TransferError::TooLarge`] when the file is larger than
    /// [`MAX_TRANSFER_BYTES`](crate::peer::MAX_TRANSFER_BYTES), or [`TransferError::NoSource`]
    /// when the machine was built without a source.
    pub fn offer(
        &self,
        peer: &Fingerprint,
        name: TransferName,
        length: u64,
        digest: Digest,
    ) -> Result<Transfer, TransferError> {
        let source = self.inner.source.clone().ok_or(TransferError::NoSource)?;
        self.inner.transfers.send(
            &self.inner.connections,
            &self.inner.endpoint,
            peer,
            Offering {
                name,
                length,
                digest,
                source,
            },
        )
    }

    /// Start one view of `peer`'s screen, and answer what happened: a handle that reads its
    /// frames, or that one was already running for this pair in this direction.
    ///
    /// The request goes on the pair's live connection and nowhere else: a pair with no connection
    /// is [`ViewRefusal::NotConnected`] at once, because a live picture is not a queue and a late
    /// one is worthless. The answer carries the size and the pace the watched machine applied, and
    /// the frames follow into [`MachineConfig::frames`] until one side ends the view. The right
    /// that allows it lives on the watched machine, so this asks no local rights question and
    /// cannot answer one for the far side.
    ///
    /// # Errors
    ///
    /// [`ViewRefusal`], which names the cause. [`ViewRefusal::NoSink`] is this machine's own
    /// configuration rather than anything the peer did.
    pub async fn view(&self, peer: &Fingerprint, want: Want) -> Result<ViewStart, ViewRefusal> {
        self.inner
            .views
            .start(&self.inner.connections, peer, want)
            .await
    }
}

/// One paired peer's runner: its connection, its recovery pacing and its reading service.
pub struct Peer {
    machine: Weak<Inner>,
    id: Fingerprint,
    /// Whether a runner is running for this peer now. One connection carries one keeper and one
    /// reader, so a second concurrent call answers `None` instead of starting a second of each,
    /// and the flag is cleared when a runner ends so a product may restart it after a decision.
    claimed: AtomicBool,
}

impl fmt::Debug for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Peer")
            .field("peer", &self.id)
            .finish_non_exhaustive()
    }
}

impl Peer {
    /// This peer's state, read now.
    ///
    /// `None` when the machine this runner belongs to has been dropped: there is no machine
    /// left to describe, and a fabricated state would be a lie about a machine that is gone.
    #[must_use]
    pub fn state(&self) -> Option<PeerState> {
        let machine = self.machine.upgrade()?;
        if machine.stopped.load(Ordering::SeqCst) {
            return None;
        }
        Some(Self::state_of(&machine, &self.id))
    }

    fn state_of(inner: &Inner, peer: &Fingerprint) -> PeerState {
        // One read of the policy gives the route and the recovery: `Connected` is the policy's own
        // answer for a live connection, so the two cannot disagree.
        let (recovery, route) = inner.connections.recovery_and_route(peer);
        let last = match &recovery {
            Pacing::Stopped { cause } => Some(crate::peer::refusal::from_stop(cause.clone())),
            // A tunnel's refusal describes the tunnel, not the pair: while a direct path carries
            // the pair, it is not what is wrong now, and a product reads `last` as current trouble.
            _ => inner
                .connections
                .last_failure(peer)
                .map(crate::peer::refusal::from_connect)
                .filter(|last| {
                    route != Some(Route::Direct)
                        || !matches!(last, Refusal::Tunnel { .. } | Refusal::TunnelLost { .. })
                }),
        };
        // One read of the peer's record, and the only value the fields below are derived from: a
        // missing record, an unreadable one and a record are three answers, not two plus a flag.
        let mut trouble = None;
        let looked = match inner.store.reread(peer) {
            Ok(Some(record)) => Looked::Found(Box::new(record)),
            Ok(None) => {
                trouble = Some(Refusal::NotPaired);
                Looked::Missing
            }
            Err(error) => {
                trouble = Some(Refusal::from(error));
                Looked::Unreadable
            }
        };
        let (rights, live_rights) = match &looked {
            Looked::Found(record) => (
                record.rights().to_vec(),
                crate::peer::rights::live_rows(
                    record.rights().iter(),
                    inner.supplies,
                    inner.moment.now(),
                ),
            ),
            Looked::Missing | Looked::Unreadable => (Vec::new(), Vec::new()),
        };
        let waiting = match inner.messages.pending_count(peer) {
            Ok(waiting) => waiting,
            Err(error) => {
                trouble.get_or_insert_with(|| Refusal::from(error));
                0
            }
        };
        let mut public = progress(
            &recovery,
            inner.connections.watched(peer),
            inner.runtime.now(),
        );
        // A stop whose cause a person has since removed is no longer a stop: nothing dials
        // until the product runs the runner again, and that is `Idle`, not a decision that
        // still holds.
        if let Recovery::Stopped { cause } = &public
            && !stop_still_holds(cause, &looked, inner.store.limits())
        {
            public = Recovery::Idle;
        }
        PeerState {
            peer: *peer,
            route,
            recovery: public,
            last,
            rights,
            live_rights,
            waiting,
            trouble,
        }
    }

    /// Run the peer: its keeper and its reading service, until a decision ends it.
    ///
    /// `Some` is the decision that ended the runner. `None` is nothing to report about the peer:
    /// the machine was dropped, or this runner was already running. A fault of the moment is
    /// retried inside. A runner that ends — on a decision, on the machine going away, or because
    /// the product dropped the future — closes the pair's connection and releases its claim, so
    /// the far side sees the connection go and a later run starts cleanly. The product does not
    /// restart a runner that ended with a decision — the reasons that end it would end it again —
    /// except where the machine runner's state says the person has since acted. A peer that
    /// refuses this machine's key is not one of those decisions: an address taken over by another
    /// machine can change, so it is a dial outcome the recovery policy retries.
    ///
    /// The future is [`Send`], so a product spawns it on any runtime it likes.
    #[allow(
        clippy::manual_async_fn,
        reason = "an `async fn` cannot say `Send`, and the product spawns this future"
    )]
    pub fn run(self: Arc<Self>) -> impl std::future::Future<Output = Option<Refusal>> + Send {
        async move {
            // One keeper and one reader per connection: a second concurrent call has nothing to
            // add and must not put a second reader inside `accept_bi`.
            if self.claimed.swap(true, Ordering::SeqCst) {
                return None;
            }
            let _running = Running(Arc::clone(&self));
            let peer = self.id;
            let decision = match self.machine.upgrade() {
                Some(machine) => {
                    let keeper_machine = Arc::clone(&machine);
                    let keeper = async move {
                        let stop = keeper_machine
                            .connections
                            .keep_connected(&keeper_machine.endpoint, &peer)
                            .await;
                        Some(crate::peer::refusal::from_stop(stop))
                    };
                    let reader_machine = Arc::clone(&machine);
                    let reader = async move {
                        let served = reader_machine
                            .inbox
                            .clone()
                            .serve(
                                Arc::clone(&reader_machine.connections),
                                reader_machine.endpoint.clone(),
                                peer,
                            )
                            .await;
                        Some(match served {
                            Err(error) => crate::peer::refusal::from_inbox(error),
                            Ok(never) => match never {},
                        })
                    };
                    // The two halves are boxed and joined here rather than spawned: each is a
                    // whole service loop, and the joined future is too large to keep on the
                    // runner's stack unboxed.
                    let service = async move {
                        crate::peer::stream::either(Box::pin(keeper), Box::pin(reader)).await
                    };
                    let stopped_machine = Arc::clone(&machine);
                    let stopped = async move {
                        loop {
                            if stopped_machine.stopped.load(Ordering::SeqCst) {
                                return None;
                            }
                            crate::beacon::sleep(
                                &*stopped_machine.runtime,
                                crate::peer::connect::TRUST_POLL,
                            )
                            .await;
                        }
                    };
                    crate::peer::stream::either(service, stopped).await
                }
                None => None,
            };
            // A decision that landed in the same poll as the stop is not one to report: the
            // machine is gone, and nothing it decided is still about the peer. `Running`'s drop has
            // already closed the connection and released the claim by the time the caller sees
            // this.
            let decision = decision?;
            if self
                .machine
                .upgrade()
                .is_none_or(|machine| machine.stopped.load(Ordering::SeqCst))
            {
                return None;
            }
            Some(decision)
        }
    }
}

/// Releases a peer's claim and closes its connection when the runner ends, however it ends.
///
/// A runner's future can be dropped at any await — the product cancels the task, the runtime
/// shuts down — and a claim left set would refuse every later run for the peer while the far
/// side kept talking into a service that is gone. Closing before releasing the claim is what
/// keeps a restart that begins after the claim clears from having its fresh connection closed
/// by the runner that just ended.
struct Running(Arc<Peer>);

impl Drop for Running {
    fn drop(&mut self) {
        let peer = &self.0;
        if let Some(machine) = peer.machine.upgrade()
            && !machine.stopped.load(Ordering::SeqCst)
        {
            machine.connections.disconnect(&peer.id);
        }
        peer.claimed.store(false, Ordering::SeqCst);
    }
}

/// Gives the machine runner's place back when its future ends, however it ends.
///
/// The future holds only a weak reference to the machine, so dropping the product's handle
/// stops the runner without this guard keeping the machine alive. A machine already gone needs
/// no flag: its `Inner` is dropped with it.
struct MachineRunning(Weak<Inner>);

impl Drop for MachineRunning {
    fn drop(&mut self) {
        if let Some(inner) = self.0.upgrade() {
            inner.running.store(false, Ordering::SeqCst);
        }
    }
}

/// Stops the beacon presence when the machine runner's future ends, however it ends.
///
/// The presence belongs to the run, not to the handle: a product that drops or aborts the future
/// while keeping the handle would otherwise leave the machine registered at the beacon with no
/// accept loop, so peers would dial a machine that answers nothing. The guard carries the id of
/// the run it started, so a run that replaced it is not stopped here. It is declared after the
/// guard that holds the runner's place, so it drops first: the registration goes before the place
/// is free.
struct PresenceRunning {
    presence: Arc<Presence>,
    run: u64,
}

impl Drop for PresenceRunning {
    fn drop(&mut self) {
        self.presence.stop(self.run);
    }
}

/// Map the internal policy's state to the one the product reads.
///
/// The policy's own type carries the dial's `ConnectFailure` because a layer that asks it
/// why a delivery was not made needs the dial's words. The product is shown the one
/// vocabulary instead, so this is the projection and not a second state machine.
///
/// Nothing watching means nothing dialling: the seam runs one runner per paired peer, so an
/// episode the policy still remembers for a pair with no runner reads as `Idle` rather than
/// promising a dial nothing will make. A live connection and a stop are what they are either way.
fn progress(recovery: &Pacing, watched: bool, now: std::time::Instant) -> Recovery {
    match recovery {
        Pacing::Connected => Recovery::Connected,
        Pacing::Stopped { cause } => Recovery::Stopped {
            cause: crate::peer::refusal::from_stop(cause.clone()),
        },
        Pacing::Unwatched => Recovery::Idle,
        Pacing::Dialling { .. } | Pacing::Waiting { .. } | Pacing::Exhausted { .. } if !watched => {
            Recovery::Idle
        }
        Pacing::Dialling { dial, .. } => Recovery::Dialling { dial: *dial },
        Pacing::Waiting { until, dial, last } => Recovery::Waiting {
            after: until.saturating_duration_since(now),
            dial: *dial,
            last: last.clone().map(crate::peer::refusal::from_connect),
        },
        Pacing::Exhausted { until, dials, last } => Recovery::Exhausted {
            after: until.saturating_duration_since(now),
            dials: *dials,
            last: last.clone().map(crate::peer::refusal::from_connect),
        },
    }
}

/// What a state read found of the peer's record: three answers, not two plus a flag.
///
/// The record is boxed because it dwarfs the two unit variants, and this value never leaves one
/// stack frame.
enum Looked {
    /// The record is there.
    Found(Box<crate::peer::record::PeerRecord>),
    /// The peer has no record.
    Missing,
    /// The record could not be read.
    Unreadable,
}

/// Whether a stop's cause still holds, read from the record this state just read.
///
/// Only the causes a person can remove are re-asked: a withdrawal, a closed attempt and a
/// missing pairing. A stop for nowhere to dial is not a person's act, and is left as the stop
/// it is.
///
/// A record that could not be read leaves every stop standing: the read failed, so nothing says
/// the cause has gone, and telling the product a person has acted would be a guess. The trouble
/// beside the state says why the record could not be read.
fn stop_still_holds(cause: &Refusal, looked: &Looked, limits: crate::peer::record::Limits) -> bool {
    let record = match looked {
        Looked::Unreadable => return true,
        Looked::Found(record) => Some(&**record),
        Looked::Missing => None,
    };
    match cause {
        Refusal::TrustWithdrawn => record.is_some_and(super::record::PeerRecord::is_withdrawn),
        Refusal::Closed => record.is_some_and(|record| record.is_closed(&limits)),
        Refusal::NotPaired => !record.is_some_and(crate::peer::record::PeerRecord::is_paired),
        _ => true,
    }
}

impl MachineError {
    /// Whether a person's act can change this: the one question every failure answers the same way.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Identity(error) => error.person_can_help(),
            Self::Root(error) => error.person_can_help(),
            Self::Limits(error) => error.person_can_help(),
            Self::Record(error) => error.person_can_help(),
            Self::Audit(error) => error.person_can_help(),
            Self::Messages(error) => error.person_can_help(),
            Self::Actions(error) => error.person_can_help(),
            Self::Catalogue(error) => error.person_can_help(),
            Self::Rights(error) => error.person_can_help(),
            Self::Transport(error) => error.person_can_help(),
        }
    }
}
