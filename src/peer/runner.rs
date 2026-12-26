//! The seam the product runs: one machine runner and one runner per paired peer. `Machine::run`
//! owns the accept loop, the beacon registration and the thirty-second cadence; the screen layer
//! keeps its own shared cadence for views. Dropping a runner's future ends it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use quinn::{AsyncUdpSocket, Endpoint, Runtime};

use crate::durable;
use crate::identity::access::{DirectoryKind, ResolvedDirectory, RootRefusal, resolve_judged};
use crate::identity::{Fingerprint, Identity, KeyFileError};
use crate::net::Transport;
use crate::peer::access::{Binding, Capability, Claim, Label, Right};
use crate::peer::actions::{ActionAnswer, ActionError, ActionId, Actions, Executor};
use crate::peer::audit::{AuditError, AuditLog};
use crate::peer::budget::Budget;
use crate::peer::connect::{Connections, MACHINE_GONE_CAUSE, OwnedConnection, RecordFault};
use crate::peer::folder::{
    Fetched, FileRead, Folder, FolderChange, FolderConfigError, FolderEntry, FolderError,
    FolderName, FolderPath, FolderSink, FolderSource, FolderWatch, Folders, MAX_FETCH_DESTINATIONS,
    MAX_FOLDERS, OnStale,
};
use crate::peer::held::HeldRight;
use crate::peer::inbox::Inbox;
use crate::peer::listings::Listings;
use crate::peer::messages::{Deliveries, Envelope, MessageError, Messages};
use crate::peer::moment::Moment;
use crate::peer::pair::{Opening, Outcome, PairError, Person};
use crate::peer::presence::{Presence, Registration};
use crate::peer::record::{Limits, LimitsError, PeerRecord, RecordError, RecordStore};
use crate::peer::recovery::Recovery as Pacing;
use crate::peer::refusal::Refusal;
use crate::peer::rights::{Floor, Rights, RightsError, Supplies};
use crate::peer::screen::{Capture, Frames, View, ViewRefusal, Views, Want, Watcher};
use crate::peer::streams::{Stream, StreamError, StreamHandler, Streams};
use crate::peer::tools::{Catalogue, Listing, ToolError, Tools};
use crate::peer::transfer::{
    Digest, Offering, Sink, Source, Transfer, TransferError, TransferName, Transfers,
};
use crate::peer::wake::Gate;
use crate::private::Staging;
use crate::retry::{Retry, io_retry};

/// How often the cadence runs: thirty seconds, so a stopped peer's queue and a lapsed right are
/// noticed within half a minute.
const CADENCE: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BeaconConfig {
    address: SocketAddr,
    pinned: Fingerprint,
}

impl BeaconConfig {
    #[must_use]
    pub const fn new(address: SocketAddr, pinned: Fingerprint) -> Self {
        Self { address, pinned }
    }

    #[must_use]
    pub const fn address(&self) -> SocketAddr {
        self.address
    }

    #[must_use]
    pub const fn pinned(&self) -> Fingerprint {
        self.pinned
    }
}

/// The supplies a machine cannot run without, plus a named method for everything else; the fields
/// are private, so a field added later breaks nobody and no host can forget a mandatory supply.
pub struct MachineConfig {
    root: PathBuf,
    temp_dir: Option<PathBuf>,
    socket: Arc<dyn AsyncUdpSocket>,
    runtime: Arc<dyn Runtime>,
    beacon: Option<BeaconConfig>,
    moment: Arc<dyn Moment>,
    deliveries: Option<Arc<dyn Deliveries>>,
    executor: Option<Arc<dyn Executor>>,
    tools: Catalogue,
    source: Option<Arc<dyn Source>>,
    sink: Option<Arc<dyn Sink>>,
    folders: Vec<(FolderName, Arc<dyn Folder>)>,
    fetch_sinks: Vec<(FolderName, Arc<dyn FolderSink>)>,
    streams: Option<Arc<dyn StreamHandler>>,
    capture: Option<Arc<dyn Capture>>,
    frames: Option<Arc<dyn Frames>>,
    watcher: Option<Arc<dyn Watcher>>,
    listings: Option<Arc<dyn Listings>>,
    floor: Arc<dyn Floor>,
    declared: Vec<SocketAddr>,
    limits: Limits,
    binding: Option<Binding>,
    transport: Transport,
}

impl MachineConfig {
    /// `root` must already exist — the crate never creates it — and no account but its owner may
    /// create, remove or rename what is inside it or the directory that holds it. A root that is a
    /// symbolic link is judged at its target. `Machine::open` resolves the path once and uses the
    /// resolved directory for the machine's life, so retargeting a symbolic link or renaming the
    /// resolved directory needs a restart. A configured temporary directory is validated at the
    /// same point, before anything is created or the key is minted.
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
            temp_dir: None,
            socket,
            runtime,
            beacon: None,
            moment,
            deliveries: None,
            executor: None,
            tools: Catalogue::new(Vec::new()),
            source: None,
            sink: None,
            folders: Vec::new(),
            fetch_sinks: Vec::new(),
            streams: None,
            capture: None,
            frames: None,
            watcher: None,
            listings: None,
            floor,
            declared: Vec::new(),
            limits: Limits::default(),
            binding: None,
            transport: Transport::default(),
        }
    }

    #[must_use]
    pub fn beacon(mut self, beacon: BeaconConfig) -> Self {
        self.beacon = Some(beacon);
        self
    }

    #[must_use]
    pub fn deliveries(mut self, deliveries: Arc<dyn Deliveries>) -> Self {
        self.deliveries = Some(deliveries);
        self
    }

    #[must_use]
    pub fn executor(mut self, executor: Arc<dyn Executor>) -> Self {
        self.executor = Some(executor);
        self
    }

    /// Machine-wide, fixed at `Machine::open` and in memory only, so two processes on one root may
    /// serve different catalogues.
    #[must_use]
    pub fn tools(mut self, tools: Catalogue) -> Self {
        self.tools = tools;
        self
    }

    #[must_use]
    pub fn source(mut self, source: Arc<dyn Source>) -> Self {
        self.source = Some(source);
        self
    }

    #[must_use]
    pub fn sink(mut self, sink: Arc<dyn Sink>) -> Self {
        self.sink = Some(sink);
        self
    }
    /// A folder this machine exposes to peers under `name`; names are unique per machine and at
    /// most [`MAX_FOLDERS`](crate::peer::MAX_FOLDERS) are accepted, and without any folder every
    /// folder operation is refused as unsupplied.
    #[must_use]
    pub fn folder(mut self, name: FolderName, folder: Arc<dyn Folder>) -> Self {
        self.folders.push((name, folder));
        self
    }
    /// A named destination where a file fetched from a peer lands; names are unique per machine
    /// and at most [`MAX_FETCH_DESTINATIONS`](crate::peer::MAX_FETCH_DESTINATIONS) are accepted,
    /// and without any destination `fetch` refuses locally.
    #[must_use]
    pub fn fetch_sink(mut self, name: FolderName, sink: Arc<dyn FolderSink>) -> Self {
        self.fetch_sinks.push((name, sink));
        self
    }

    /// The product's handler for streams peers open on this machine; without one every open is
    /// refused as unsupplied.
    #[must_use]
    pub fn streams(mut self, handler: Arc<dyn StreamHandler>) -> Self {
        self.streams = Some(handler);
        self
    }

    /// The product's refusal of a tool catalogue listing and a folder-name listing, asked per peer
    /// after the right and the floor; without one both are accepted.
    #[must_use]
    pub fn listings(mut self, listings: Arc<dyn Listings>) -> Self {
        self.listings = Some(listings);
        self
    }

    #[must_use]
    pub fn capture(mut self, capture: Arc<dyn Capture>) -> Self {
        self.capture = Some(capture);
        self
    }

    #[must_use]
    pub fn frames(mut self, frames: Arc<dyn Frames>) -> Self {
        self.frames = Some(frames);
        self
    }

    #[must_use]
    pub fn watcher(mut self, watcher: Arc<dyn Watcher>) -> Self {
        self.watcher = Some(watcher);
        self
    }

    #[must_use]
    pub fn declared(mut self, addresses: Vec<SocketAddr>) -> Self {
        self.declared = addresses;
        self
    }

    #[must_use]
    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    #[must_use]
    pub fn binding(mut self, binding: Binding) -> Self {
        self.binding = Some(binding);
        self
    }

    #[must_use]
    pub fn transport(mut self, transport: Transport) -> Self {
        self.transport = transport;
        self
    }

    /// The directory for the library's own temporary files — the identity key, peer records, the
    /// audit log, message queues and action memories. It must already exist (the crate never
    /// creates it), is resolved once with the storage root, is judged like the root, and must be
    /// on the same filesystem as the root, checked once at open by comparing the resolved
    /// directories' device identity. Resolution is of the pathname, so retargeting a link or
    /// renaming the resolved directory needs a restart. Absent means a temporary beside its
    /// destination. A directory shared by several roots is safe: staged names carry a token
    /// derived from the resolved root, and each open sweeps only its own.
    #[must_use]
    pub fn temp_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.temp_dir = Some(dir.into());
        self
    }
}

impl fmt::Debug for MachineConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MachineConfig")
            .field("root", &self.root)
            .field("temp_dir", &self.temp_dir)
            .field("beacon", &self.beacon)
            .field("declared", &self.declared)
            .finish_non_exhaustive()
    }
}

/// Why a configured temporary directory was refused at `Machine::open`; nothing was created or
/// minted when one of these is returned.
#[derive(Debug)]
#[non_exhaustive]
pub enum TempDirError {
    /// The directory does not exist or is not a directory; the crate never creates it.
    Missing { path: PathBuf },
    /// Judged like the storage root, and refused for the same reason.
    Refused(RootRefusal),
    /// One rename could not publish a finished write across the two directories.
    DifferentFilesystem { root: PathBuf, temporary: PathBuf },
    /// The directory or its filesystem identity could not be read.
    Io { path: PathBuf, source: io::Error },
}

impl fmt::Display for TempDirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing { path } => write!(
                f,
                "{}: the temporary directory does not exist or is not a directory; it is never \
                 created",
                path.display()
            ),
            Self::Refused(refusal) => refusal.fmt(f),
            Self::DifferentFilesystem { root, temporary } => write!(
                f,
                "the temporary directory {} is on a different filesystem from the storage root \
                 {}; a finished write could not be published there by one rename",
                temporary.display(),
                root.display()
            ),
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
        }
    }
}

impl std::error::Error for TempDirError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl TempDirError {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::Missing { .. } | Self::DifferentFilesystem { .. } => Retry::Never,
            Self::Refused(refusal) => refusal.retry(),
            Self::Io { source, .. } => io_retry(source),
        }
    }

    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Missing { .. } | Self::DifferentFilesystem { .. } => false,
            Self::Refused(refusal) => refusal.person_can_help(),
            Self::Io { .. } => matches!(self.retry(), Retry::Never),
        }
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum MachineError {
    Identity(KeyFileError),
    Root(RootRefusal),
    TempDir(TempDirError),
    Limits(LimitsError),
    Record(RecordError),
    Audit(AuditError),
    Messages(Box<MessageError>),
    Actions(Box<ActionError>),
    Catalogue(ToolError),
    Rights(RightsError),
    Transport(crate::net::TransportError),
    Folders(FolderConfigError),
}

impl fmt::Display for MachineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity(error) => error.fmt(f),
            Self::Root(error) => error.fmt(f),
            Self::TempDir(error) => error.fmt(f),
            Self::Limits(error) => error.fmt(f),
            Self::Record(error) => error.fmt(f),
            Self::Audit(error) => error.fmt(f),
            Self::Messages(error) => error.fmt(f),
            Self::Actions(error) => error.fmt(f),
            Self::Catalogue(error) => error.fmt(f),
            Self::Rights(error) => error.fmt(f),
            Self::Transport(error) => error.fmt(f),
            Self::Folders(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for MachineError {}

impl From<KeyFileError> for MachineError {
    fn from(error: KeyFileError) -> Self {
        // The root is judged at the start of the key step, before the key file is read or minted.
        match error {
            KeyFileError::Root(refusal) => Self::Root(refusal),
            other => Self::Identity(other),
        }
    }
}

impl From<TempDirError> for MachineError {
    fn from(error: TempDirError) -> Self {
        Self::TempDir(error)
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

impl From<FolderConfigError> for MachineError {
    fn from(error: FolderConfigError) -> Self {
        Self::Folders(error)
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

pub struct Machine {
    inner: Arc<Inner>,
}

#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct MachineState {
    pub registration: Option<Registration>,
    pub peers: Vec<PairedPeer>,
    /// What this machine's own work could not do; a record it could not read is also on the peer
    /// it belongs to. A damaged audit or badly named record file has no peer of its own and is
    /// reported here, naming the file and its repair, until the file is gone.
    pub trouble: Option<Refusal>,
    pub unread: Option<Refusal>,
}

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedPeer {
    pub peer: Fingerprint,
    pub assistant: Option<Label>,
    pub trouble: Option<Refusal>,
}

pub use crate::peer::connect::Route;

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Recovery {
    /// Nothing is dialling: no runner was started, the product cancelled one, or a stop's cause has
    /// since been removed.
    Idle,
    Connected,
    /// A dial is in flight.
    Dialling {
        dial: u32,
    },
    /// `after` is a duration to the next dial, never an instant; `last` is what the last dial met.
    Waiting {
        after: Duration,
        dial: u32,
        last: Option<Refusal>,
    },
    /// The episode is used up: the next dial is `after`, one per re-check, and `dials` counts them.
    Exhausted {
        after: Duration,
        dials: u32,
        last: Option<Refusal>,
    },
    /// A stop that still holds and that nothing dials past by itself; a stop whose cause has gone
    /// is reported as `Idle` and re-evaluated by the next keeper.
    Stopped {
        cause: Refusal,
    },
}

#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct PeerState {
    pub peer: Fingerprint,
    pub route: Option<Route>,
    pub recovery: Recovery,
    pub last: Option<Refusal>,
    pub rights: Vec<Right>,
    pub live_rights: Vec<Right>,
    /// The rights the peer granted to this machine, as the peer last reported them on the live
    /// connection; empty when no connection is live. Informational only: the granting machine
    /// still decides every request against its own record.
    pub held_rights: Vec<HeldRight>,
    pub waiting: usize,
    pub trouble: Option<Refusal>,
}

struct Inner {
    identity: Identity,
    endpoint: Endpoint,
    store: RecordStore,
    audit: AuditLog,
    rights: Arc<Rights>,
    supplies: Supplies,
    messages: Arc<Messages>,
    actions: Arc<Actions>,
    tools: Arc<Tools>,
    transfers: Arc<Transfers>,
    views: Arc<Views>,
    folders: Arc<Folders>,
    streams: Arc<Streams>,
    source: Option<Arc<dyn Source>>,
    connections: Arc<Connections>,
    presence: Option<Arc<Presence>>,
    binding: Option<Binding>,
    inbox: Arc<Inbox>,
    runtime: Arc<dyn Runtime>,
    moment: Arc<dyn Moment>,
    peers: Mutex<BTreeMap<Fingerprint, Weak<Peer>>>,
    /// What this machine's own work could not do, including damaged durable files with no peer of
    /// their own; kept across cadence rounds until the file is gone.
    trouble: Arc<Mutex<Option<Refusal>>>,
    stopped: AtomicBool,
    // One accept loop and one cadence per endpoint: a second concurrent run answers at once.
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
        // Every pair this machine holds ends with it, tunnels included, so no peer's runner can
        // keep a connection, or the beacon's place for it, past the machine.
        self.inner.connections.close_all();
        self.inner
            .endpoint
            .close(0u32.into(), MACHINE_GONE_CAUSE.as_bytes());
        if let Some(presence) = &self.inner.presence {
            presence.halt();
        }
    }
}

fn cadence_trouble(record: Option<RecordError>, expired: Option<RightsError>) -> Option<Refusal> {
    record
        .map(Refusal::from)
        .or_else(|| expired.map(Refusal::from))
}

fn join_trouble(previous: Option<Refusal>, error: Refusal) -> Refusal {
    let Some(previous) = previous else {
        return error;
    };
    let retry = previous.retry().merge(error.retry());
    let can_help = previous.person_can_help() || error.person_can_help();
    let detail = |refusal: Refusal| match refusal {
        Refusal::Layer { detail, .. } | Refusal::Momentary { detail, .. } => detail,
        other => other.to_string(),
    };
    let detail = format!("{}; {}", detail(previous), detail(error));
    crate::peer::refusal::split(retry, can_help, &detail)
}

fn audit_damage(audit: &AuditLog) -> impl Iterator<Item = Refusal> + '_ {
    audit
        .damage()
        .into_iter()
        .map(|error| Refusal::from(RightsError::Audit(error)))
}

fn join_reports(
    mut failed: Option<Refusal>,
    reports: impl IntoIterator<Item = Refusal>,
) -> Option<Refusal> {
    for report in reports {
        failed = Some(join_trouble(failed, report));
    }
    failed
}

/// A damaged durable file with no peer of its own: a badly named record or the audit. Each report
/// names the file and its repair, and is re-read so deleting the file clears it. The peers are
/// returned so the cadence sweeps their action memories without listing the directory twice.
fn file_damage(store: &RecordStore, audit: &AuditLog) -> (Vec<Fingerprint>, Option<Refusal>) {
    let (peers, failed) = match store.listing() {
        Ok(listing) => (
            listing.peers,
            join_reports(None, listing.malformed.into_iter().map(Refusal::from)),
        ),
        Err(error) => (Vec::new(), Some(Refusal::from(error))),
    };
    (peers, join_reports(failed, audit_damage(audit)))
}

/// A startup fault is shown in the machine's state rather than dropped: the cadence's first round
/// may be thirty seconds away. A later startup fault is joined to the earlier one, never hidden.
fn note_startup_fault(trouble: &Mutex<Option<Refusal>>, error: Refusal) {
    let mut slot = trouble.lock().expect("the trouble slot is not poisoned");
    *slot = Some(join_trouble(slot.take(), error));
}

fn sweep_trouble(failures: Vec<crate::private::SweepFailure>) -> Option<Refusal> {
    if failures.is_empty() {
        return None;
    }
    let retry = failures
        .iter()
        .map(crate::private::SweepFailure::retry)
        .fold(Retry::Now, Retry::merge);
    let can_help = failures
        .iter()
        .any(crate::private::SweepFailure::person_can_help);
    let detail = failures
        .into_iter()
        .map(|failure| failure.to_string())
        .collect::<Vec<_>>()
        .join("; ");
    Some(crate::peer::refusal::split(retry, can_help, &detail))
}

struct Layers {
    messages: Arc<Messages>,
    actions: Arc<Actions>,
    tools: Arc<Tools>,
    transfers: Arc<Transfers>,
    views: Arc<Views>,
    folders: Arc<Folders>,
    streams: Arc<Streams>,
    inbox: Arc<Inbox>,
}

fn validate_folders(
    folders: &[(FolderName, Arc<dyn Folder>)],
    fetch_sinks: &[(FolderName, Arc<dyn FolderSink>)],
) -> Result<(), FolderConfigError> {
    if folders.len() > MAX_FOLDERS {
        return Err(FolderConfigError::TooManyFolders { limit: MAX_FOLDERS });
    }
    let mut names = BTreeSet::new();
    for (name, _) in folders {
        if !names.insert(name) {
            return Err(FolderConfigError::DuplicateFolder { name: name.clone() });
        }
    }
    if fetch_sinks.len() > MAX_FETCH_DESTINATIONS {
        return Err(FolderConfigError::TooManyFetchDestinations {
            limit: MAX_FETCH_DESTINATIONS,
        });
    }
    let mut destinations = BTreeSet::new();
    for (name, _) in fetch_sinks {
        if !destinations.insert(name) {
            return Err(FolderConfigError::DuplicateFetchDestination { name: name.clone() });
        }
    }
    Ok(())
}

fn open_layers(
    config: &MachineConfig,
    store: &RecordStore,
    audit: &AuditLog,
    catalogue: Arc<Catalogue>,
    supplies: Supplies,
    staging: &Staging,
) -> Result<Layers, MachineError> {
    let budget = Arc::new(Budget::new());
    let messages = Arc::new(Messages::open_staged(
        &config.root,
        store.clone(),
        audit.clone(),
        Arc::clone(&config.floor),
        Arc::clone(&config.moment),
        config.deliveries.clone(),
        Arc::clone(&config.runtime),
        Arc::clone(&budget),
        staging,
    )?);
    let actions = Arc::new(Actions::open_staged(
        &config.root,
        store.clone(),
        audit.clone(),
        Arc::clone(&config.floor),
        Arc::clone(&config.moment),
        config.executor.clone(),
        Arc::clone(&catalogue),
        Arc::clone(&config.runtime),
        Arc::clone(&budget),
        staging,
    )?);
    let tools = Arc::new(Tools::open(
        store.clone(),
        audit.clone(),
        Arc::clone(&config.floor),
        Arc::clone(&config.moment),
        actions.serves_work(),
        catalogue,
        config.listings.clone(),
        Arc::clone(&config.runtime),
        Arc::clone(&budget),
    )?);
    let transfers = Arc::new(Transfers::open(
        store.clone(),
        audit.clone(),
        Arc::clone(&config.floor),
        Arc::clone(&config.moment),
        config.sink.clone(),
        Arc::clone(&config.runtime),
        Arc::clone(&budget),
    ));
    let mut inbox = Inbox::new(
        Arc::clone(&messages),
        Arc::clone(&actions),
        Arc::clone(&tools),
        Arc::clone(&config.runtime),
    );
    // The transfer layer is built even on a machine with no sink: the layer is what refuses an
    // offer at the floor.
    inbox = inbox.with_transfers(Arc::clone(&transfers));
    // The screen layer is built even on a machine that cannot capture: the layer is what a served
    // view runs on.
    let views = Arc::new(Views::open(
        store.clone(),
        audit.clone(),
        Arc::clone(&config.floor),
        Arc::clone(&config.moment),
        config.capture.clone(),
        config.frames.clone(),
        config.watcher.clone(),
        Arc::clone(&config.runtime),
        Arc::clone(&budget),
    ));
    inbox = inbox.with_screens(Arc::clone(&views));
    let folders = Arc::new(Folders::open(
        store.clone(),
        audit.clone(),
        Arc::clone(&config.floor),
        Arc::clone(&config.moment),
        config.folders.clone(),
        config.fetch_sinks.clone(),
        config.listings.clone(),
        Arc::clone(&config.runtime),
        Arc::clone(&budget),
    ));
    let streams = Arc::new(Streams::open(
        store.clone(),
        audit.clone(),
        Arc::clone(&config.floor),
        Arc::clone(&config.moment),
        config.streams.clone(),
        supplies,
        Arc::clone(&config.runtime),
    ));
    inbox = inbox.with_folders(Arc::clone(&folders));
    inbox = inbox.with_streams(Arc::clone(&streams));
    Ok(Layers {
        messages,
        actions,
        tools,
        transfers,
        views,
        folders,
        streams,
        inbox: Arc::new(inbox),
    })
}

fn identity_state(root: &Path) -> Result<Vec<String>, KeyFileError> {
    let mut found = Vec::new();
    let records_dir = RecordStore::dir_in(root);
    let records = probe(RecordStore::state_in(root), records_dir.clone())?;
    note_state(&mut found, records, "peer record(s) under", &records_dir);
    let audit_path = AuditLog::path_in(root);
    let audit = probe(AuditLog::state_in(root), audit_path.clone())?;
    if audit {
        found.push(format!("audit entries in {}", audit_path.display()));
    }
    let messages_dir = Messages::dir_in(root);
    let messages = probe(Messages::state_in(root), messages_dir.clone())?;
    note_state(
        &mut found,
        messages,
        "message queue file(s) with records under",
        &messages_dir,
    );
    let actions_dir = Actions::dir_in(root);
    let actions = probe(Actions::state_in(root), actions_dir.clone())?;
    note_state(
        &mut found,
        actions,
        "action memory file(s) with records under",
        &actions_dir,
    );
    Ok(found)
}

fn probe<T>(result: io::Result<T>, path: PathBuf) -> Result<T, KeyFileError> {
    result.map_err(|source| KeyFileError::Io { path, source })
}

fn note_state(found: &mut Vec<String>, count: usize, what: &str, path: &Path) {
    if count > 0 {
        found.push(format!("{count} {what} {}", path.display()));
    }
}

impl Machine {
    /// Builds the machine runner over `config` and answers the handle the product keeps: the only
    /// way into a machine. Every check that reads nothing but the configuration — catalogue,
    /// limits, transport, folders, root and temporary directory — comes first, so a machine
    /// refused for one leaves nothing behind. The storage root and a configured temporary
    /// directory are resolved once here and used for the machine's life.
    #[expect(
        clippy::too_many_lines,
        reason = "the one place the machine's startup order is written; splitting it would hide that order"
    )]
    pub fn open(mut config: MachineConfig) -> Result<Arc<Self>, MachineError> {
        config.tools.validate()?;
        config.limits.validate()?;
        config.transport.validate()?;
        validate_folders(&config.folders, &config.fetch_sinks)?;
        let root = match resolve_judged(&config.root, DirectoryKind::StorageRoot) {
            Ok(ResolvedDirectory::Directory(root)) => root,
            Ok(ResolvedDirectory::Missing) => {
                return Err(KeyFileError::RootMissing {
                    path: config.root.clone(),
                }
                .into());
            }
            Ok(ResolvedDirectory::Refused(refusal)) => return Err(MachineError::Root(refusal)),
            Err(source) => {
                return Err(KeyFileError::Io {
                    path: config.root.clone(),
                    source,
                }
                .into());
            }
        };
        config.root = root;
        if let Some(path) = config.temp_dir.clone() {
            let resolved = match resolve_judged(&path, DirectoryKind::Temporary) {
                Ok(ResolvedDirectory::Directory(resolved)) => resolved,
                Ok(ResolvedDirectory::Missing) => {
                    return Err(TempDirError::Missing { path: path.clone() }.into());
                }
                Ok(ResolvedDirectory::Refused(refusal)) => {
                    return Err(TempDirError::Refused(refusal).into());
                }
                Err(source) => {
                    return Err(TempDirError::Io {
                        path: path.clone(),
                        source,
                    }
                    .into());
                }
            };
            match durable::same_filesystem(&config.root, &resolved) {
                Ok(true) => {}
                Ok(false) => {
                    return Err(TempDirError::DifferentFilesystem {
                        root: config.root.clone(),
                        temporary: resolved,
                    }
                    .into());
                }
                Err(source) => {
                    return Err(TempDirError::Io {
                        path: resolved.clone(),
                        source,
                    }
                    .into());
                }
            }
            config.temp_dir = Some(resolved);
        }
        let staging = match &config.temp_dir {
            Some(dir) => Staging::in_dir(&config.root, dir.clone()),
            None => Staging::sibling(),
        };
        let trouble = Arc::new(Mutex::new(None));
        let mut sweep_failures = Vec::new();
        let identity = if let (Some(identity), failures) =
            crate::identity::keyfile::load_staged(&config.root, &staging)?
        {
            sweep_failures.extend(failures);
            identity
        } else {
            let found = identity_state(&config.root)?;
            if found.is_empty() {
                crate::identity::keyfile::create_staged(&config.root, &staging)?
            } else {
                match crate::identity::keyfile::load_staged(&config.root, &staging)? {
                    (Some(identity), failures) => {
                        sweep_failures.extend(failures);
                        identity
                    }
                    (None, _) => {
                        return Err(KeyFileError::StateWithoutKey {
                            root: config.root.clone(),
                            found,
                        }
                        .into());
                    }
                }
            }
        };
        let store = RecordStore::open_staged(&config.root, config.limits, &staging)?;
        sweep_failures.extend(store.take_sweep_failures());
        let now = config.moment.now();
        if let Err(error) = store.prune_expired(now) {
            if error.deferrable() {
                note_startup_fault(&trouble, Refusal::from(error));
            } else {
                return Err(error.into());
            }
        }
        let audit = AuditLog::open_staged(
            &config.root,
            crate::peer::audit::Budgets::default(),
            &staging,
        )?;
        sweep_failures.extend(audit.take_sweep_failures());
        let supplies = Supplies {
            write: config.deliveries.is_some(),
            take_files: !config.folders.is_empty(),
            put_files: config.sink.is_some() || !config.folders.is_empty(),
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
        let (_, reports) = file_damage(&store, &audit);
        if let Some(reports) = reports {
            note_startup_fault(&trouble, reports);
        }
        let catalogue = Arc::new(config.tools.clone());
        let Layers {
            messages,
            actions,
            tools,
            transfers,
            views,
            folders,
            streams,
            inbox,
        } = open_layers(&config, &store, &audit, catalogue, supplies, &staging)?;
        sweep_failures.extend(messages.take_sweep_failures());
        sweep_failures.extend(actions.take_sweep_failures());
        if let Some(sweep) = sweep_trouble(sweep_failures) {
            note_startup_fault(&trouble, sweep);
        }
        let endpoint = config.transport.endpoint(
            Arc::clone(&config.socket),
            Arc::clone(&config.runtime),
            &identity,
            Arc::new(store.clone()),
        )?;
        // Built, not started: the registration belongs to the run future, so a machine that is not
        // running is not findable at the beacon.
        let presence = config.beacon.map(|beacon| {
            Arc::new(Presence::build(
                crate::beacon::Beacon::new(
                    endpoint.clone(),
                    Arc::clone(&config.runtime),
                    beacon.address,
                    beacon.pinned,
                    identity.clone(),
                ),
                store.clone(),
                Arc::clone(&config.moment),
            ))
        });
        let manager = Connections::new(
            &identity,
            store.clone(),
            Arc::clone(&config.moment),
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
        // Every layer's rights reads the record through the manager, so a failed read is paced by
        // the pair's recovery policy wherever it is met.
        for layer in [
            &messages.rights,
            &actions.rights,
            &tools.rights,
            &transfers.rights,
            &views.rights,
            &folders.rights,
            &streams.rights,
        ] {
            layer.attach_connections(&connections);
        }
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
                folders,
                streams,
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

    /// How many connections are in the binding exchange now.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn exchanging(&self) -> usize {
        self.inner.connections.exchanging()
    }

    /// How many projection pushes this machine has prepared.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn projection_sends(&self) -> usize {
        self.inner.connections.projection_sends()
    }

    /// Reads the records directory rather than this handle's copy, so one record this machine
    /// cannot read is listed with its peer's trouble instead of hiding the peers after it, and a
    /// record another process wrote is seen here.
    #[must_use]
    pub fn state(&self) -> MachineState {
        let (listed, unread) = match self.inner.store.listed() {
            Ok(listed) => (listed, None),
            Err(error) => (Vec::new(), Some(Refusal::from(error))),
        };
        let mut peers = Vec::new();
        for peer in listed {
            match self.inner.connections.record(&peer) {
                Ok(Some(record)) if record.is_paired() => peers.push(PairedPeer {
                    peer,
                    assistant: record
                        .binding()
                        .map(|binding| binding.fact().assistant().clone()),
                    trouble: None,
                }),
                Ok(_) => {}
                Err(fault) => peers.push(PairedPeer {
                    peer,
                    assistant: None,
                    trouble: Some(fault.into()),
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
            trouble: self
                .inner
                .trouble
                .lock()
                .expect("the trouble slot is not poisoned")
                .clone(),
            unread,
        }
    }

    #[must_use]
    pub fn identity(&self) -> Fingerprint {
        self.inner.identity.fingerprint()
    }

    /// A trusted peer answers the same runner until it is dropped: re-binding it to the other
    /// assistant does not create a second one. A withdrawn, closed, unpaired or unreadable peer
    /// answers `Err` even while its runner is alive, so an `Err` does not mean a live runner stopped;
    /// the same peer answers that runner again once it is trusted.
    pub fn peer(&self, peer: &Fingerprint) -> Result<Arc<Peer>, Refusal> {
        let id = *peer;
        // One lock for the check and the insert: two callers cannot build two runners for one peer,
        // which would be two keepers, two readers and two pushers on one connection.
        let mut peers = self
            .inner
            .peers
            .lock()
            .expect("the peer map is not poisoned");
        if let Some(untrusted) = self.inner.connections.untrusted(&id)? {
            return Err(untrusted.into());
        }
        if let Some(existing) = peers.get(&id).and_then(Weak::upgrade) {
            return Ok(existing);
        }
        let runner = Arc::new(Peer {
            machine: Arc::downgrade(&self.inner),
            id,
            claimed: AtomicBool::new(false),
            released: Gate::default(),
        });
        peers.insert(id, Arc::downgrade(&runner));
        Ok(runner)
    }

    /// This machine's network changed: live connections close so the keeper dials again, and a
    /// pair stopped with nowhere to dial is re-evaluated (it re-opens only when it has somewhere
    /// to dial again). A beacon dial in flight when the change lands is closed unregistered, and
    /// the next round dials for the attempt that replaced it.
    pub fn network_changed(&self) {
        self.inner.connections.network_changed(&self.inner.endpoint);
    }

    /// Runs the accept loop, the beacon registration and the cadence; one of each per machine, so a
    /// second concurrent call starts nothing.
    ///
    /// The future holds no strong reference to the machine, so dropping the product's `Arc` closes
    /// the endpoint and stops the registration, and this future then ends.
    pub fn run(self: &Arc<Self>) -> impl std::future::Future<Output = ()> + Send + 'static {
        let machine = Arc::downgrade(&self.inner);
        async move {
            let Some(inner) = machine.upgrade() else {
                return;
            };
            if inner.running.swap(true, Ordering::SeqCst) {
                return;
            }
            let _running = MachineRunning(Arc::downgrade(&inner));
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
            let audit = inner.audit.clone();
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
                    // A peer whose runner ended has nobody else to expire its queue and its action
                    // memory; the directory is the set of peers, and one peer's refusal does not
                    // stop the round for the rest.
                    if let Err(error) = messages.sweep() {
                        failed.get_or_insert_with(|| Refusal::from(error));
                    }
                    // A transfer whose pair never came back would otherwise wait for ever, with its
                    // sink's unfinished bytes and its name held.
                    transfers.sweep();
                    let (peers, reports) = file_damage(&store, &audit);
                    for peer in &peers {
                        if let Err(error) = actions.sweep(peer) {
                            failed.get_or_insert_with(|| Refusal::from(error));
                        }
                    }
                    failed = join_reports(failed, reports);
                    *trouble.lock().expect("the trouble slot is not poisoned") = failed;
                }
            };
            crate::peer::stream::either(accept, cadence).await;
        }
    }

    #[must_use]
    pub fn messages(&self) -> &Arc<Messages> {
        &self.inner.messages
    }

    #[must_use]
    pub fn actions(&self) -> &Arc<Actions> {
        &self.inner.actions
    }

    #[must_use]
    pub fn transfers(&self) -> &Arc<Transfers> {
        &self.inner.transfers
    }

    #[must_use]
    pub fn views(&self) -> &Arc<Views> {
        &self.inner.views
    }

    #[must_use]
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn folders(&self) -> &Arc<Folders> {
        &self.inner.folders
    }

    #[must_use]
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn streams(&self) -> &Arc<Streams> {
        &self.inner.streams
    }

    #[must_use]
    pub fn rights(&self) -> &Arc<Rights> {
        &self.inner.rights
    }

    #[must_use]
    pub fn audit(&self) -> &AuditLog {
        &self.inner.audit
    }

    /// On a machine with a binding the pair is bound as part of the act and the default right
    /// issued; a ceremony does not move a pair to another assistant — `Rights::bind` is that act. A
    /// machine with no binding binds nothing and issues nothing: the far side's claim names it.
    pub async fn pair<P: Person>(&self, opening: Opening, person: P) -> Result<Outcome, PairError> {
        let presence = self.inner.presence.as_ref().ok_or(PairError::NoBeacon)?;
        let grants = |peer: &Fingerprint| {
            (self.inner.supplies.write
                && self.inner.binding.is_some()
                && self.inner.store.binding(peer).is_none())
            .then_some(Capability::WRITE)
        };
        let commit = self
            .inner
            .binding
            .clone()
            .map(|binding| (&*self.inner.rights, binding));
        let outcome = crate::peer::pair::run_commit(
            presence,
            &self.inner.identity,
            opening,
            &self.inner.store,
            &*self.inner.moment,
            person,
            grants,
            commit,
        )
        .await?;
        // A fresh pairing committed its binding with the pair; an already paired record binds now.
        if let Outcome::AlreadyPaired { peer } = &outcome
            && let Some(binding) = self.inner.binding.clone()
            && self.inner.store.binding(peer).is_none()
        {
            crate::peer::pair::retry_record(
                &*self.inner.runtime,
                || self.inner.rights.bind(peer, binding.clone()),
                RightsError::deferrable,
            )
            .await
            .map_err(PairError::Rights)?;
        }
        Ok(outcome)
    }

    /// `None` when no claim has arrived. A claim on file always reads: it is decoded before it is
    /// stored, so bytes this build cannot read are refused then rather than kept.
    pub fn claim(&self, peer: &Fingerprint) -> Result<Option<Claim>, Refusal> {
        match self.inner.connections.record(peer) {
            Ok(record) => Ok(record.and_then(|record| record.claim())),
            Err(fault) => Err(fault.into()),
        }
    }

    pub fn send(&self, peer: &Fingerprint, body: &[u8]) -> Result<Envelope, MessageError> {
        self.inner.messages.send(peer, body)
    }

    /// A tool call names its tool and is `Machine::invoke`.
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

    /// A listing is a read: it spends no action and writes no journal entry; an allowed listing
    /// writes no audit row, and a refusal is recorded as `Act::ListingRefused`. It dials when the
    /// pair is down. A peer this machine has no pair with fails locally with `Refusal::NotPaired`
    /// before any request leaves this machine.
    pub async fn list_tools(&self, peer: &Fingerprint) -> Result<Listing, Refusal> {
        self.inner
            .tools
            .list(&self.inner.connections, &self.inner.endpoint, peer)
            .await
    }

    /// A name the peer does not declare is answered `ActionAnswer::NoSuchTool` before anything runs
    /// and is not remembered; a name that cannot name a tool at all is `ActionError::ToolName`.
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

    /// The name is a `TransferName`, so a file whose name holds a path separator, a drive
    /// designator, a NUL or any other control character, or that is exactly `.` or `..`, cannot be
    /// offered. A transfer's name is never a path, whatever sink the receiving machine uses.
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

    /// The request goes on the pair's live connection and nowhere else: a pair with no connection
    /// is `ViewRefusal::NotConnected` at once, because a live picture is not a queue and a late one
    /// is worthless.
    pub async fn view(&self, peer: &Fingerprint, want: Want) -> Result<View, ViewRefusal> {
        self.inner
            .views
            .start(&self.inner.connections, peer, want)
            .await
    }

    /// Open one bidirectional byte stream to `peer` under the capability the product names.
    pub async fn stream(
        &self,
        peer: &Fingerprint,
        capability: Capability,
    ) -> Result<Stream, StreamError> {
        self.inner
            .streams
            .start(
                &self.inner.connections,
                &self.inner.endpoint,
                peer,
                capability,
            )
            .await
    }

    /// Ask `peer` which folder names it exposes.
    pub async fn list_folders(&self, peer: &Fingerprint) -> Result<Vec<FolderName>, FolderError> {
        self.inner
            .folders
            .list_names(&self.inner.connections, &self.inner.endpoint, peer)
            .await
    }

    /// Ask `peer` for the current listing of its exposed folder named `folder`.
    pub async fn list_folder(
        &self,
        peer: &Fingerprint,
        folder: &FolderName,
    ) -> Result<Vec<FolderEntry>, FolderError> {
        self.inner
            .folders
            .list(&self.inner.connections, &self.inner.endpoint, peer, folder)
            .await
    }

    /// Read at most `length` bytes of `name` from `offset` in `peer`'s folder named `folder`.
    pub async fn read_file(
        &self,
        peer: &Fingerprint,
        folder: &FolderName,
        name: &FolderPath,
        offset: u64,
        length: usize,
    ) -> Result<FileRead, FolderError> {
        self.inner
            .folders
            .read(
                &self.inner.connections,
                &self.inner.endpoint,
                peer,
                folder,
                name,
                offset,
                length,
            )
            .await
    }

    /// Push a whole file into the peer's folder; never overwrites an existing name.
    pub async fn write_file(
        &self,
        peer: &Fingerprint,
        folder: &FolderName,
        name: FolderPath,
        source: Arc<dyn FolderSource>,
        length: u64,
        digest: Digest,
    ) -> Result<(), FolderError> {
        self.inner
            .folders
            .write(
                &self.inner.connections,
                &self.inner.endpoint,
                peer,
                folder,
                name,
                source,
                length,
                digest,
                false,
            )
            .await
    }

    /// Push a whole file into the peer's folder, replacing an existing file of that name.
    pub async fn replace_file(
        &self,
        peer: &Fingerprint,
        folder: &FolderName,
        name: FolderPath,
        source: Arc<dyn FolderSource>,
        length: u64,
        digest: Digest,
    ) -> Result<(), FolderError> {
        self.inner
            .folders
            .write(
                &self.inner.connections,
                &self.inner.endpoint,
                peer,
                folder,
                name,
                source,
                length,
                digest,
                true,
            )
            .await
    }

    /// Delete `name` from `peer`'s exposed folder named `folder`.
    pub async fn delete_file(
        &self,
        peer: &Fingerprint,
        folder: &FolderName,
        name: &FolderPath,
    ) -> Result<(), FolderError> {
        self.inner
            .folders
            .delete(
                &self.inner.connections,
                &self.inner.endpoint,
                peer,
                folder,
                name,
            )
            .await
    }

    /// Rename `from` to `to` in `peer`'s exposed folder without overwriting another name.
    pub async fn rename_file(
        &self,
        peer: &Fingerprint,
        folder: &FolderName,
        from: &FolderPath,
        to: &FolderPath,
    ) -> Result<(), FolderError> {
        self.inner
            .folders
            .rename(
                &self.inner.connections,
                &self.inner.endpoint,
                peer,
                folder,
                from,
                to,
            )
            .await
    }

    /// Ask `peer` for a file its named folder holds; the bytes land in the named local destination.
    pub async fn fetch(
        &self,
        peer: &Fingerprint,
        folder: &FolderName,
        name: &FolderPath,
        destination: &FolderName,
        on_stale: OnStale,
    ) -> Result<Fetched, FolderError> {
        self.inner
            .folders
            .fetch(
                &self.inner.connections,
                &self.inner.endpoint,
                peer,
                folder,
                name,
                destination,
                on_stale,
            )
            .await
    }

    /// Watch `peer`'s folder named `folder` while the connection lives; changes are delivered by
    /// the handle.
    pub async fn watch_folder(
        &self,
        peer: &Fingerprint,
        folder: &FolderName,
    ) -> Result<FolderWatch, FolderError> {
        self.inner
            .folders
            .watch(&self.inner.connections, &self.inner.endpoint, peer, folder)
            .await
    }

    /// Report a change to this machine's exposed folder named `folder`; every open watch of that
    /// folder is told. An unknown folder is [`FolderError::UnknownFolder`].
    pub fn folder_changed(
        &self,
        folder: &FolderName,
        change: &FolderChange,
    ) -> Result<(), FolderError> {
        self.inner.folders.announce(folder, change)
    }
}

pub struct Peer {
    machine: Weak<Inner>,
    id: Fingerprint,
    // One connection carries one keeper, one reader and one pusher. A second call waits for the
    // claimed runner to finish and then runs instead of starting a second of each.
    claimed: AtomicBool,
    released: Gate,
}

impl fmt::Debug for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Peer")
            .field("peer", &self.id)
            .finish_non_exhaustive()
    }
}

impl Peer {
    /// `None` when the machine this runner belongs to has been dropped.
    #[must_use]
    pub fn state(&self) -> Option<PeerState> {
        let machine = self.machine.upgrade()?;
        if machine.stopped.load(Ordering::SeqCst) {
            return None;
        }
        Some(Self::state_of(&machine, &self.id))
    }

    fn state_of(inner: &Inner, peer: &Fingerprint) -> PeerState {
        let (recovery, route) = inner.connections.recovery_and_route(peer);
        let mut trouble = None;
        let looked = match inner.connections.record(peer) {
            Ok(Some(record)) if record.is_paired() => Looked::Paired(Box::new(record)),
            Ok(Some(record)) => {
                trouble = Some(Refusal::NotPaired);
                Looked::Unpaired(Box::new(record))
            }
            Ok(None) => {
                trouble = Some(Refusal::NotPaired);
                Looked::Missing
            }
            Err(fault) => {
                trouble = Some(fault.into());
                Looked::Unreadable
            }
        };
        let now = inner.moment.now();
        let (rights, live_rights) = match &looked {
            Looked::Paired(record) | Looked::Unpaired(record) => (
                record
                    .rights()
                    .iter()
                    .map(|right| right.clone().bounded(now))
                    .collect(),
                crate::peer::rights::live_rows(record.rights().iter(), inner.supplies, now),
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
        // A stop whose cause is gone is no longer a stop: an unreadable record that reads again,
        // a record removed or no longer paired (the peer is unpaired, a trouble and not a stop),
        // or a pair with somewhere to dial again. Nothing dials until the product runs the runner
        // again, and that is `Idle`.
        if let Recovery::Stopped { cause } = &public {
            let effective = stop_cause(cause, &looked, inner.store.limits(), |record| {
                inner.connections.reachable(Some(record), &inner.endpoint)
            });
            public = match effective {
                Some(cause) => Recovery::Stopped { cause },
                None => Recovery::Idle,
            };
        }
        let last = match &public {
            Recovery::Stopped { cause } => Some(cause.clone()),
            // A tunnel's refusal describes the tunnel, not the pair: while a direct path carries
            // the pair, it is not what is wrong now.
            _ => inner
                .connections
                .last_failure(peer)
                .map(crate::peer::refusal::from_connect)
                .filter(|last| {
                    route != Some(Route::Direct)
                        || !matches!(last, Refusal::Tunnel { .. } | Refusal::TunnelLost { .. })
                }),
        };
        let held_rights = inner.connections.held_rights(peer);
        PeerState {
            peer: *peer,
            route,
            recovery: public,
            last,
            rights,
            live_rights,
            held_rights,
            waiting,
            trouble,
        }
    }

    /// `Some` is the decision that ended the runner; `None` nothing to report about the peer. A
    /// runner started while another runner for this peer is still claimed waits for the old one to
    /// finish and then runs; when its turn comes and the peer is not eligible to run (withdrawn,
    /// closed, unreadable), it returns that refusal like any runner. A runner that ends releases its
    /// claim and closes the connection it was watching, or whatever connection is live for a pair
    /// that is no longer trusted or whose record is unreadable; a connection a concurrent request
    /// adopted after it stopped watching is left alone. A peer that refuses this machine's key is
    /// not a decision: an address taken over by another machine can change, so the recovery policy
    /// retries it.
    ///
    /// A runner that ends on a stop refusal — the record refused trust (`TrustWithdrawn`, `Closed`,
    /// `NotPaired`, `RecordUnusable`) or the pair had nowhere to dial (`Nowhere`) — names the
    /// cause. While it still holds the pair reads `Recovery::Stopped { cause }`; when the record
    /// became unreadable under a live runner, the reader half can end it with `RecordUnusable`
    /// while the projection reads `Idle` with `trouble: RecordUnusable`. A stop is re-evaluated
    /// when its cause is gone: `peer.state().recovery` no longer reads `Stopped` (it reads `Idle`
    /// when nothing is dialling; a removed record reads `Idle` with `trouble: NotPaired` and
    /// `machine.peer` answers `Err(NotPaired)` until the peer is paired again). Run the runner
    /// again when the named cause is gone and `machine.peer` answers the peer again; do not
    /// restart a runner on every non-stopped projection, and the crate restarts nothing itself.
    #[allow(
        clippy::manual_async_fn,
        reason = "an `async fn` cannot say `Send`, and the product spawns this future"
    )]
    pub fn run(self: Arc<Self>) -> impl std::future::Future<Output = Option<Refusal>> + Send {
        async move {
            self.released
                .wait_for(|| {
                    self.claimed
                        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                        .ok()
                })
                .await;
            let owned = Arc::new(Mutex::new(None));
            let mut running = Running {
                peer: Arc::clone(&self),
                owned: Arc::clone(&owned),
                close_live: false,
            };
            let peer = self.id;
            let decision = match self.machine.upgrade() {
                Some(machine) => {
                    let keeper_machine = Arc::clone(&machine);
                    let keeper = async move {
                        let stop = keeper_machine
                            .connections
                            .keep_connected_watched(&keeper_machine.endpoint, &peer, &owned)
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
                    let push_machine = Arc::clone(&machine);
                    let pusher = async move {
                        push_loop(
                            Arc::clone(&push_machine.runtime),
                            Arc::clone(&push_machine.connections),
                            Arc::clone(&push_machine.rights),
                            peer,
                        )
                        .await;
                        None
                    };
                    // Boxed and joined rather than spawned: each half is a whole service loop, and
                    // the joined future is too large to keep on the runner's stack unboxed.
                    let service = async move {
                        crate::peer::stream::either(
                            Box::pin(keeper),
                            Box::pin(crate::peer::stream::either(
                                Box::pin(reader),
                                Box::pin(pusher),
                            )),
                        )
                        .await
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
                    crate::peer::stream::either(Box::pin(service), Box::pin(stopped)).await
                }
                None => None,
            };
            // A decision that landed in the same poll as the stop is not one to report: the machine
            // is gone, and nothing it decided is still about the peer.
            let decision = decision?;
            if self
                .machine
                .upgrade()
                .is_none_or(|machine| machine.stopped.load(Ordering::SeqCst))
            {
                return None;
            }
            running.close_live = closes_pair(&decision);
            Some(decision)
        }
    }
}

/// Whether a runner ending on this refusal closes whatever connection is live for the peer: an
/// untrusted or unreadable pair never stays connected.
fn closes_pair(refusal: &Refusal) -> bool {
    matches!(
        refusal,
        Refusal::NotPaired
            | Refusal::TrustWithdrawn
            | Refusal::Closed
            | Refusal::RecordUnusable { .. }
    )
}

/// Releases a peer's claim and closes the connection the runner owned — or whatever connection is
/// live for an untrusted or unreadable pair — when the runner ends, however it ends. Closing before
/// releasing the claim keeps a restart that begins after the claim clears from having its fresh
/// connection closed by the runner that just ended.
struct Running {
    peer: Arc<Peer>,
    owned: Arc<Mutex<Option<OwnedConnection>>>,
    close_live: bool,
}

/// Push this machine's projection whenever the pair's granted set changes or a live term ends,
/// while the pair's connection is live; a live term's countdown alone opens no push. A connection's
/// exchange already carries the projection, a change made while no connection was live is settled
/// when one is adopted, and a lost push is made good by the next change or the next connection.
async fn push_loop(
    runtime: Arc<dyn Runtime>,
    connections: Arc<Connections>,
    rights: Arc<Rights>,
    peer: Fingerprint,
) {
    let signal = rights.changes().signal(&peer);
    loop {
        let projection = rights.projection(&peer);
        let mut wait = projection
            .as_ref()
            .and_then(crate::peer::held::Projection::next_ending);
        if let Some(projection) = projection
            && let Some(traffic) = connections.traffic(&peer)
        {
            connections
                .push_projection(&peer, &traffic, projection)
                .await;
            if wait.is_some() {
                wait = rights
                    .projection(&peer)
                    .and_then(|fresh| fresh.next_ending());
            }
        }
        match wait {
            Some(after) => {
                crate::peer::stream::either(signal.wait(), crate::beacon::sleep(&*runtime, after))
                    .await;
            }
            None => signal.wait().await,
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let peer = &self.peer;
        if let Some(machine) = peer.machine.upgrade()
            && !machine.stopped.load(Ordering::SeqCst)
        {
            let close_live = self.close_live
                || match machine.connections.record(&peer.id) {
                    Ok(record) => machine.store.verdict(&peer.id, record).is_some(),
                    // A fault of the moment leaves a connection a request adopted alone; a
                    // record this machine cannot read is a decision and closes it.
                    Err(RecordFault::Deferred(_)) => false,
                    Err(RecordFault::Unusable(_)) => true,
                };
            if close_live {
                machine.connections.disconnect(&peer.id);
            } else {
                let owned = self
                    .owned
                    .lock()
                    .expect("the runner's connection cell is not poisoned")
                    .clone();
                machine
                    .connections
                    .disconnect_owned(&peer.id, owned.as_ref());
            }
        }
        peer.claimed.store(false, Ordering::SeqCst);
        peer.released.open();
    }
}

struct MachineRunning(Weak<Inner>);

impl Drop for MachineRunning {
    fn drop(&mut self) {
        if let Some(inner) = self.0.upgrade() {
            inner.running.store(false, Ordering::SeqCst);
        }
    }
}

/// Stops the beacon presence when the machine runner's future ends, however it ends: a machine with
/// no accept loop must not stay registered at the beacon. It carries the id of the run it started,
/// so a run that replaced it is not stopped here.
struct PresenceRunning {
    presence: Arc<Presence>,
    run: u64,
}

impl Drop for PresenceRunning {
    fn drop(&mut self) {
        self.presence.stop(self.run);
    }
}

/// Nothing watching means nothing dialling: an episode the policy still remembers for a pair with
/// no runner reads as `Idle` rather than promising a dial nothing will make.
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

enum Looked {
    Paired(Box<PeerRecord>),
    Unpaired(Box<PeerRecord>),
    Missing,
    Unreadable,
}

/// The stop that still holds once the record is re-read, or `None` when its cause is gone. An
/// unreadable record leaves the stop standing because nothing then says the cause has gone; a
/// missing or unpaired record is a fact about the pair, not a stop; a readable record that is
/// withdrawn or closed is stopped by that untrusted state whatever the old cause was; and a
/// trusted record has lost every untrusted cause, so only a `Nowhere` stop is re-asked against the
/// address it holds now.
fn stop_cause(
    cause: &Refusal,
    looked: &Looked,
    limits: Limits,
    reachable: impl FnOnce(&PeerRecord) -> bool,
) -> Option<Refusal> {
    let record = match looked {
        Looked::Unreadable => return Some(cause.clone()),
        Looked::Missing | Looked::Unpaired(_) => return None,
        Looked::Paired(record) => &**record,
    };
    if let Some(untrusted) = record.untrusted(&limits) {
        return Some(Refusal::from(untrusted));
    }
    match cause {
        Refusal::TrustWithdrawn
        | Refusal::Closed
        | Refusal::NotPaired
        | Refusal::RecordUnusable { .. } => None,
        Refusal::Nowhere => (!reachable(record)).then_some(Refusal::Nowhere),
        _ => Some(cause.clone()),
    }
}

impl MachineError {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::Identity(error) => error.retry(),
            Self::Root(error) => error.retry(),
            Self::TempDir(error) => error.retry(),
            Self::Limits(error) => error.retry(),
            Self::Record(error) => error.retry(),
            Self::Audit(error) => error.retry(),
            Self::Messages(error) => error.retry(),
            Self::Actions(error) => error.retry(),
            Self::Catalogue(error) => error.retry(),
            Self::Rights(error) => error.retry(),
            Self::Transport(error) => error.retry(),
            Self::Folders(error) => error.retry(),
        }
    }

    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Identity(error) => error.person_can_help(),
            Self::Root(error) => error.person_can_help(),
            Self::TempDir(error) => error.person_can_help(),
            Self::Limits(error) => error.person_can_help(),
            Self::Record(error) => error.person_can_help(),
            Self::Audit(error) => error.person_can_help(),
            Self::Messages(error) => error.person_can_help(),
            Self::Actions(error) => error.person_can_help(),
            Self::Catalogue(error) => error.person_can_help(),
            Self::Rights(error) => error.person_can_help(),
            Self::Transport(error) => error.person_can_help(),
            Self::Folders(error) => error.person_can_help(),
        }
    }
}
