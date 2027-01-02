//! The seam the product runs: one machine runner and one runner per paired peer. `Machine::run`
//! owns the accept loop, the beacon registration and the thirty-second cadence. Dropping a
//! runner's future ends it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use quinn::{AsyncUdpSocket, Endpoint, Runtime};

use crate::identity::access::DirectoryKind;
use crate::identity::{Fingerprint, Identity, KeyFileError};
use crate::net::Transport;
use crate::peer::access::{Binding, Claim, Label, Right};
use crate::peer::actions::{ActionAnswer, ActionError, ActionId, Actions, Executor};
use crate::peer::budget::Budget;
use crate::peer::connect::{
    Connections, MACHINE_GONE_CAUSE, OwnedConnection, RecordFault, Traffic,
};
use crate::peer::file::Digest;
use crate::peer::folder::{
    Fetched, FileRead, Folder, FolderConfigError, FolderEntry, FolderError, FolderName, FolderPath,
    FolderSink, FolderSource, Folders, MAX_FETCH_DESTINATIONS, MAX_FOLDERS, OnStale,
};
use crate::peer::forget::{Epoch, Forgetting};
use crate::peer::held::HeldRight;
use crate::peer::inbox::Inbox;
use crate::peer::keys;
use crate::peer::listings::Listings;
use crate::peer::messages::{
    Deliveries, Envelope, MessageError, MessageProvider, Messages, Outcomes,
};
use crate::peer::moment::Moment;
use crate::peer::pair::{Invitation, Opening, Outcome, PairError, Person};
use crate::peer::presence::{Presence, Registration};
use crate::peer::record::{Limits, LimitsError, PeerRecord, RecordError, RecordStore};
use crate::peer::recovery::Recovery as Pacing;
use crate::peer::refusal::{Failure, FailureId, Refusal, merge_sightings};
use crate::peer::rights::{Floor, Rights, RightsConfig, RightsConfigError, RightsError, Supplies};
use crate::peer::storage::{DirectoryError, Storage, StorageFinding, resolve_configured_directory};
use crate::peer::streams::{Stream, StreamError, StreamHandler, Streams};
use crate::peer::wake::Gate;
use crate::retry::Retry;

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
    storage: Arc<dyn Storage>,
    attachments: Option<PathBuf>,
    socket: Arc<dyn AsyncUdpSocket>,
    runtime: Arc<dyn Runtime>,
    beacon: Option<BeaconConfig>,
    moment: Arc<dyn Moment>,
    deliveries: Option<Arc<dyn Deliveries>>,
    outcomes: Option<Arc<dyn Outcomes>>,
    provider: Option<Arc<dyn MessageProvider>>,
    executor: Option<Arc<dyn Executor>>,
    folders: Vec<(FolderName, Arc<dyn Folder>)>,
    fetch_sinks: Vec<(FolderName, Arc<dyn FolderSink>)>,
    streams: Option<Arc<dyn StreamHandler>>,
    listings: Option<Arc<dyn Listings>>,
    floor: Arc<dyn Floor>,
    rights: RightsConfig,
    declared: Vec<SocketAddr>,
    limits: Limits,
    binding: Option<Binding>,
    transport: Transport,
}

impl MachineConfig {
    /// The storage supplies every durable record the machine keeps: the identity, one record per
    /// peer, the message queue and its taken identifiers, and the action memories. One storage
    /// belongs to one running machine at a time. The library holds no lifetime lock over it, but
    /// it does hold its own per-peer locks and the storage's exclusive section around storage
    /// calls, and calls [`Storage`] synchronously on whatever thread runs the library's work; a
    /// configured attachments directory is validated at open, before the identity is minted.
    #[must_use]
    pub fn new(
        storage: Arc<dyn Storage>,
        socket: Arc<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
        moment: Arc<dyn Moment>,
        floor: Arc<dyn Floor>,
    ) -> Self {
        Self {
            storage,
            attachments: None,
            socket,
            runtime,
            beacon: None,
            moment,
            deliveries: None,
            outcomes: None,
            provider: None,
            executor: None,
            folders: Vec::new(),
            fetch_sinks: Vec::new(),
            streams: None,
            listings: None,
            floor,
            rights: RightsConfig::default(),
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

    /// Where a queued message's terminal outcome goes; without one outcomes stay tracing events.
    #[must_use]
    pub fn outcomes(mut self, outcomes: Arc<dyn Outcomes>) -> Self {
        self.outcomes = Some(outcomes);
        self
    }

    /// The product's provider of a queued message's fields; a host that sends supplies one, and
    /// without it `Machine::send` refuses.
    #[must_use]
    pub fn provider(mut self, provider: Arc<dyn MessageProvider>) -> Self {
        self.provider = Some(provider);
        self
    }

    #[must_use]
    pub fn executor(mut self, executor: Arc<dyn Executor>) -> Self {
        self.executor = Some(executor);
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

    /// The product's refusal of a folder-name listing, asked per peer after the right and the
    /// floor; without one it is accepted.
    #[must_use]
    pub fn listings(mut self, listings: Arc<dyn Listings>) -> Self {
        self.listings = Some(listings);
        self
    }

    /// The right names the product declares and which of them each guarded operation needs;
    /// without one no right is declared and every guarded operation is refused.
    #[must_use]
    pub fn rights(mut self, rights: RightsConfig) -> Self {
        self.rights = rights;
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

    /// The one directory where received message attachments land. It must already exist (the
    /// crate never creates it), is resolved once at open before the identity is minted or any state
    /// is written, and is judged like a storage root. Resolution is of the pathname, so retargeting
    /// a link or renaming the resolved directory needs a restart. Absent means this machine takes
    /// no message attachments.
    #[must_use]
    pub fn attachments(mut self, dir: impl Into<PathBuf>) -> Self {
        self.attachments = Some(dir.into());
        self
    }
}

impl fmt::Debug for MachineConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MachineConfig")
            .field("attachments", &self.attachments)
            .field("beacon", &self.beacon)
            .field("declared", &self.declared)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum MachineError {
    Identity(KeyFileError),
    Attachments(DirectoryError),
    Limits(LimitsError),
    Record(RecordError),
    Messages(Box<MessageError>),
    Actions(Box<ActionError>),
    Rights(RightsError),
    RightsConfig(RightsConfigError),
    Transport(crate::net::TransportError),
    Folders(FolderConfigError),
}

impl fmt::Display for MachineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity(error) => error.fmt(f),
            Self::Attachments(error) => error.fmt_named(f, "attachments directory"),
            Self::Limits(error) => error.fmt(f),
            Self::Record(error) => error.fmt(f),
            Self::Messages(error) => error.fmt(f),
            Self::Actions(error) => error.fmt(f),
            Self::Rights(error) => error.fmt(f),
            Self::RightsConfig(error) => error.fmt(f),
            Self::Transport(error) => error.fmt(f),
            Self::Folders(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for MachineError {}

impl From<KeyFileError> for MachineError {
    fn from(error: KeyFileError) -> Self {
        Self::Identity(error)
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

impl From<RightsConfigError> for MachineError {
    fn from(error: RightsConfigError) -> Self {
        Self::RightsConfig(error)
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
    /// What belongs to the machine rather than one peer: a failure without a peer's record key or
    /// peer-scoped prefix — an unknown record key (including a badly named peer-record key), a
    /// storage finding, a store failure naming no peer, or a root listing failure. Peer-owned
    /// failures and damage are on that peer's own `trouble`; a peer-family listing failure is on
    /// `unread`.
    pub trouble: Option<Refusal>,
    /// The peer records could not be listed: the peer-family listing failure.
    pub unread: Option<Refusal>,
}

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedPeer {
    pub peer: Fingerprint,
    pub label: Option<Label>,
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

pub(crate) struct Inner {
    identity: Identity,
    endpoint: Endpoint,
    storage: Arc<dyn Storage>,
    store: RecordStore,
    rights: Arc<Rights>,
    messages: Arc<Messages>,
    actions: Arc<Actions>,
    folders: Arc<Folders>,
    streams: Arc<Streams>,
    budget: Arc<Budget>,
    connections: Arc<Connections>,
    presence: Option<Arc<Presence>>,
    binding: Option<Binding>,
    inbox: Arc<Inbox>,
    runtime: Arc<dyn Runtime>,
    moment: Arc<dyn Moment>,
    peers: Mutex<BTreeMap<Fingerprint, Weak<Peer>>>,
    /// What this machine's own work could not do — a cadence round's failed sweep or expiry —
    /// beside the damage and findings `Machine::state` recomputes from storage. A peer-owned fault
    /// is cached under that peer and joins its trouble; everything else joins the machine's.
    trouble: Arc<Mutex<CachedTrouble>>,
    stopped: AtomicBool,
    // One accept loop and one cadence per endpoint: a second concurrent run answers at once.
    running: AtomicBool,
}

impl Inner {
    /// Forget one pair across every layer this machine owns; the caller holds the peer's forget
    /// gate, so work that started before it is stale and work that starts after it is fresh.
    fn forget_layers(&self, peer: &Fingerprint) -> Result<(), RightsError> {
        let mut found = false;
        let mut first_error = None;
        for outcome in [
            self.store.erase_peer(peer).map_err(RightsError::Record),
            self.actions.forget(peer).map_err(RightsError::from),
            self.messages.forget(peer).map_err(RightsError::from),
        ] {
            match outcome {
                Ok(any) => found |= any,
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        found |= self.connections.forget(peer);
        if let Some(presence) = &self.presence {
            found |= presence.forget(peer);
        }
        found |= self.folders.forget(peer);
        found |= self.streams.forget(peer);
        found |= self.budget.forget(peer);
        {
            let mut trouble = self
                .trouble
                .lock()
                .expect("the cached trouble is not poisoned");
            found |= trouble.forget_peer(peer);
        }
        found |= self
            .peers
            .lock()
            .expect("the peer map is not poisoned")
            .remove(peer)
            .is_some_and(|held| held.strong_count() > 0);
        if !found {
            if let Some(error) = first_error {
                return Err(error);
            }
            return Err(RightsError::Refused(Refusal::NotPaired));
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(())
    }
}

impl Forgetting for Inner {
    fn forget_pair(&self, peer: &Fingerprint) -> Result<(), RightsError> {
        self.forget_layers(peer)
    }
}

impl fmt::Debug for Inner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Machine")
            .field("fingerprint", &self.identity.fingerprint())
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

/// What the cadence and startup keep from the last failure round: the machine's failures and
/// each peer's own. A failure is identified by its source, so one reported twice is kept once with
/// the conservative classification merged; a peer-owned failure is shown on that peer, never
/// repeated at the machine level.
#[derive(Clone, Default)]
pub(crate) struct CachedTrouble {
    machine: Trouble,
    peers: BTreeMap<Fingerprint, Trouble>,
}

impl CachedTrouble {
    fn add(&mut self, owner: Option<Fingerprint>, failure: Failure) {
        match owner {
            Some(peer) => self.peers.entry(peer).or_default().add(failure),
            None => self.machine.add(failure),
        }
    }

    /// Drop the cached trouble under `peer`, answering whether one existed.
    pub(crate) fn forget_peer(&mut self, peer: &Fingerprint) -> bool {
        self.peers.remove(peer).is_some()
    }
}

/// The failures one trouble surface gathers by source identity, merged conservatively and rendered
/// in canonical text order when the state is read.
#[derive(Clone, Default)]
struct Trouble {
    failures: BTreeMap<FailureId, Refusal>,
}

impl Trouble {
    fn add(&mut self, failure: Failure) {
        match self.failures.entry(failure.id) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(failure.refusal);
            }
            std::collections::btree_map::Entry::Occupied(mut slot) => {
                let merged = merge_sightings(slot.get(), &failure.refusal);
                slot.insert(merged);
            }
        }
    }

    fn extend(&mut self, other: Self) {
        for (id, refusal) in other.failures {
            self.add(Failure { id, refusal });
        }
    }

    fn remove(&mut self, id: &FailureId) -> Option<Refusal> {
        self.failures.remove(id)
    }

    fn is_empty(&self) -> bool {
        self.failures.is_empty()
    }

    fn into_refusal(self) -> Option<Refusal> {
        Refusal::several(self.failures.into_values().collect())
    }
}

/// A failure and the peer its record key or listing prefix names, if any.
type Fault = (Option<Fingerprint>, Failure);

/// A record failure worth caching: damage is reported live by the state scan and in-process
/// contention clears on the next round, so neither is cached.
fn record_fault(error: RecordError) -> Option<Fault> {
    if error.is_damage() || matches!(error, RecordError::Busy { .. }) {
        return None;
    }
    let owner = error.peer();
    Some((owner, Failure::from(error)))
}

fn rights_fault(error: RightsError) -> Option<Fault> {
    match error {
        RightsError::Paced(_) => None,
        RightsError::Record(record) => record_fault(record),
        other => Some((None, Failure::from(other))),
    }
}

fn message_fault(error: MessageError) -> Option<Fault> {
    match error {
        MessageError::Malformed { .. } => None,
        MessageError::Record(record) => record_fault(record),
        MessageError::Rights(rights) => rights_fault(rights),
        other => {
            let owner = other.owner();
            Some((owner, Failure::from(other)))
        }
    }
}

fn action_fault(error: ActionError) -> Option<Fault> {
    match error {
        ActionError::Malformed { .. } => None,
        ActionError::Record(record) => record_fault(record),
        ActionError::Rights(rights) => rights_fault(rights),
        other => {
            let owner = other.owner();
            Some((owner, Failure::from(other)))
        }
    }
}

/// A startup fault is shown in the state rather than dropped: the cadence's first round may be
/// thirty seconds away. A later startup fault is joined to the earlier one, never hidden, and is
/// routed by its owner exactly as a cadence fault is.
fn note_startup_fault(
    trouble: &Mutex<CachedTrouble>,
    owner: Option<Fingerprint>,
    failure: Failure,
) {
    let mut slot = trouble
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    slot.add(owner, failure);
}

fn findings_trouble(findings: Vec<StorageFinding>) -> Trouble {
    let mut trouble = Trouble::default();
    for finding in findings {
        trouble.add(Failure::from(finding));
    }
    trouble
}

/// Records whose keys this build does not recognise are reported as trouble, each naming its own
/// key, and count as state for the identity check.
fn unknown_trouble(storage: &dyn Storage) -> Trouble {
    let mut trouble = Trouble::default();
    let keys = match storage.list("") {
        Ok(keys) => keys,
        Err(error) => {
            trouble.add(Failure::from(error));
            return trouble;
        }
    };
    for key in keys {
        if keys::recognised(&key) {
            continue;
        }
        trouble.add(Failure::unknown_record(
            key.clone(),
            crate::peer::refusal::split(
                Retry::Never,
                true,
                &format!(
                    "the record `{key}` is not one this build recognises; the repair is deleting \
                     the record `{key}` to clear it"
                ),
            ),
        ));
    }
    trouble
}

/// The live family scans: unknown keys and per-peer message and action record trouble routed to
/// the peer they belong to.
fn record_scans(inner: &Inner, listed: &mut BTreeMap<Fingerprint, Trouble>, machine: &mut Trouble) {
    machine.extend(unknown_trouble(&*inner.storage));
    match inner.messages.damage() {
        Ok(damage) => {
            for damage in damage {
                let peer = keys::peer_of(&damage.key);
                route_failure(listed, machine, peer, Failure::from(damage));
            }
        }
        Err(error) => {
            let owner = error.owner();
            route_failure(listed, machine, owner, Failure::from(error));
        }
    }
    match inner.actions.damage() {
        Ok(damage) => {
            for damage in damage {
                let peer = keys::peer_of(&damage.key);
                route_failure(listed, machine, peer, Failure::from(damage));
            }
        }
        Err(error) => {
            let owner = error.owner();
            route_failure(listed, machine, owner, Failure::from(error));
        }
    }
}

/// One failure joins `owner`'s own trouble when that peer is listed here, and the machine's
/// otherwise.
fn route_failure(
    listed: &mut BTreeMap<Fingerprint, Trouble>,
    machine: &mut Trouble,
    owner: Option<Fingerprint>,
    failure: Failure,
) {
    match owner.and_then(|peer| listed.get_mut(&peer)) {
        Some(entry) => entry.add(failure),
        None => machine.add(failure),
    }
}

struct Layers {
    messages: Arc<Messages>,
    actions: Arc<Actions>,
    folders: Arc<Folders>,
    streams: Arc<Streams>,
    budget: Arc<Budget>,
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

/// What each guarded operation has behind it on this machine: a delivery sink, an executor,
/// folders, or a stream handler.
fn machine_supplies(config: &MachineConfig) -> Supplies {
    Supplies::messages(config.deliveries.is_some(), config.attachments.is_some())
        .union(Supplies::actions(config.executor.is_some()))
        .union(Supplies::folders(!config.folders.is_empty()))
        .union(Supplies::streams(config.streams.is_some()))
}

fn open_layers(config: &MachineConfig, store: &RecordStore, storage: &Arc<dyn Storage>) -> Layers {
    let budget = Arc::new(Budget::new());
    let rights = config.rights.clone();
    let messages = Arc::new(Messages::open(
        Arc::clone(storage),
        store.clone(),
        Arc::clone(&config.floor),
        Arc::clone(&config.moment),
        config.deliveries.clone(),
        config.outcomes.clone(),
        config.provider.clone(),
        config.attachments.clone(),
        Arc::clone(&config.runtime),
        Arc::clone(&budget),
        rights.clone(),
    ));
    let actions = Arc::new(Actions::open(
        Arc::clone(storage),
        store.clone(),
        Arc::clone(&config.floor),
        Arc::clone(&config.moment),
        config.executor.clone(),
        Arc::clone(&config.runtime),
        Arc::clone(&budget),
        rights.clone(),
    ));
    let mut inbox = Inbox::new(
        Arc::clone(&messages),
        Arc::clone(&actions),
        Arc::clone(&config.runtime),
    );
    let folders = Arc::new(Folders::open(
        store.clone(),
        Arc::clone(&config.floor),
        Arc::clone(&config.moment),
        config.folders.clone(),
        config.fetch_sinks.clone(),
        config.listings.clone(),
        Arc::clone(&config.runtime),
        Arc::clone(&budget),
        rights.clone(),
    ));
    let streams = Arc::new(Streams::open(
        store.clone(),
        Arc::clone(&config.floor),
        Arc::clone(&config.moment),
        config.streams.clone(),
        rights,
        Arc::clone(&config.runtime),
    ));
    inbox = inbox.with_folders(Arc::clone(&folders));
    inbox = inbox.with_streams(Arc::clone(&streams));
    Layers {
        messages,
        actions,
        folders,
        streams,
        budget,
        inbox: Arc::new(inbox),
    }
}

fn identity_state(storage: &dyn Storage) -> Result<Vec<String>, KeyFileError> {
    let mut keys = storage
        .list("")
        .map_err(|source| KeyFileError::Listing { source })?;
    keys.sort_unstable();
    let mut peers = 0usize;
    let mut messages = 0usize;
    let mut actions = 0usize;
    let mut unknown = Vec::new();
    for key in keys {
        if key == keys::IDENTITY {
            continue;
        }
        match keys::kind(&key) {
            Some(keys::Kind::Peer) => peers += 1,
            Some(keys::Kind::Message) => messages += 1,
            Some(keys::Kind::Action) => actions += 1,
            None => unknown.push(format!("record `{key}`")),
        }
    }
    let mut found = Vec::new();
    if peers > 0 {
        found.push(format!("{peers} peer record(s)"));
    }
    if messages > 0 {
        found.push(format!("{messages} message record(s)"));
    }
    if actions > 0 {
        found.push(format!("{actions} action record(s)"));
    }
    found.extend(unknown);
    Ok(found)
}

impl Machine {
    /// The pair's live connection handle, for a rig observing the far side's close cause.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn traffic(&self, peer: &crate::identity::PeerId) -> Option<Traffic> {
        self.inner.connections.traffic(peer)
    }

    /// The record store this machine uses, for a rig driving its generation directly.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn records(&self) -> RecordStore {
        self.inner.store.clone()
    }

    /// Builds the machine runner over `config` and answers the handle the product keeps: the only
    /// way into a machine. Every check that reads nothing but the configuration — limits,
    /// transport, folders and the attachments directory — comes first, so a machine refused for
    /// one leaves nothing behind. The storage supplies every durable record; a configured
    /// attachments directory is resolved once here and used for the machine's life.
    #[expect(
        clippy::too_many_lines,
        reason = "the one place the machine's startup order is written; splitting it would hide that order"
    )]
    pub fn open(mut config: MachineConfig) -> Result<Arc<Self>, MachineError> {
        config.limits.validate()?;
        config.transport.validate()?;
        config.rights.validate()?;
        validate_folders(&config.folders, &config.fetch_sinks)?;
        if let Some(path) = config.attachments.clone() {
            config.attachments = Some(
                resolve_configured_directory(&path, DirectoryKind::Attachments)
                    .map_err(MachineError::Attachments)?,
            );
        }
        let trouble = Arc::new(Mutex::new(CachedTrouble::default()));
        let storage = Arc::clone(&config.storage);
        let identity = if let Some(identity) = crate::identity::keyfile::load(&*storage)? {
            identity
        } else {
            let found = identity_state(&*storage)?;
            if found.is_empty() {
                crate::identity::keyfile::create(&*storage)?
            } else {
                return Err(KeyFileError::StateWithoutKey { found }.into());
            }
        };
        let store = RecordStore::open(Arc::clone(&storage), config.limits)?;
        let now = config.moment.now();
        if let Err(error) = store.prune_expired(now) {
            if error.deferrable() {
                if let Some((owner, failure)) = record_fault(error) {
                    note_startup_fault(&trouble, owner, failure);
                }
            } else {
                return Err(error.into());
            }
        }
        let supplies = machine_supplies(&config);
        let rights = Arc::new(Rights::new(
            store.clone(),
            supplies,
            config.rights.clone(),
            Arc::clone(&config.moment),
        ));
        // A term that passed while the machine was off is marked ended now, so a person's grant
        // cannot outlive its term across a restart.
        if let Err(error) = rights.end_expired(now) {
            if !error.deferrable() {
                return Err(error.into());
            }
            if let Some((owner, failure)) = rights_fault(error) {
                note_startup_fault(&trouble, owner, failure);
            }
        }
        let Layers {
            messages,
            actions,
            folders,
            streams,
            budget,
            inbox,
        } = open_layers(&config, &store, &storage);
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
            &folders.rights,
            &streams.rights,
        ] {
            layer.attach_connections(&connections);
        }
        let inner = Arc::new_cyclic(|weak| {
            let machine: Weak<dyn Forgetting> = weak.clone();
            rights.attach_machine(machine);
            Inner {
                identity,
                endpoint,
                storage,
                store,
                rights,
                messages,
                actions,
                folders,
                streams,
                budget,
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
            }
        });
        Ok(Arc::new(Self { inner }))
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

    /// Reads the storage rather than this handle's copy, so one record this machine cannot read
    /// is listed with its peer's trouble instead of hiding the peers after it, and a record
    /// written since the last round is seen here.
    #[must_use]
    pub fn state(&self) -> MachineState {
        let (listed, unread_failure) = match self.inner.store.listed() {
            Ok(listed) => (listed, None),
            Err(error) => (Vec::new(), Some(Failure::from(error))),
        };
        let mut unread = unread_failure
            .as_ref()
            .map(|failure| failure.refusal.clone());
        let mut peers = Vec::new();
        let mut listed_trouble: BTreeMap<Fingerprint, Trouble> = BTreeMap::new();
        for peer in listed {
            match self.inner.connections.record(&peer) {
                Ok(Some(record)) if record.is_paired() => {
                    peers.push(PairedPeer {
                        peer,
                        label: record
                            .binding()
                            .map(|binding| binding.fact().label().clone()),
                        trouble: None,
                    });
                    listed_trouble.insert(peer, Trouble::default());
                }
                Ok(_) => {}
                Err(fault) => {
                    let mut trouble = Trouble::default();
                    trouble.add(Failure::from(fault));
                    listed_trouble.insert(peer, trouble);
                    peers.push(PairedPeer {
                        peer,
                        label: None,
                        trouble: None,
                    });
                }
            }
        }
        let CachedTrouble {
            machine,
            peers: cached_peers,
        } = self
            .inner
            .trouble
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut trouble = machine;
        for (peer, cached) in cached_peers {
            match listed_trouble.get_mut(&peer) {
                Some(entry) => entry.extend(cached),
                None => trouble.extend(cached),
            }
        }
        trouble.extend(findings_trouble(self.inner.storage.findings()));
        // Each record scan lists its own family and the root independently: a failure to list the
        // peer records does not hide damage under another prefix, and a failure with the same
        // source identity as `unread` is merged into it below.
        record_scans(&self.inner, &mut listed_trouble, &mut trouble);
        // The live listing names a root failure the cached cadence or a storage finding may still
        // hold under the same source identity; the conservative classification from every sighting
        // stays on `unread` and the earlier sighting leaves the machine's trouble.
        if let Some(failure) = unread_failure
            && let Some(earlier) = trouble.remove(&failure.id)
        {
            unread = Some(merge_sightings(&earlier, &failure.refusal));
        }
        for entry in &mut peers {
            if let Some(entry_trouble) = listed_trouble.remove(&entry.peer) {
                entry.trouble = entry_trouble.into_refusal();
            }
        }
        MachineState {
            registration: self
                .inner
                .presence
                .as_ref()
                .map(|presence| presence.state()),
            peers,
            trouble: trouble.into_refusal(),
            unread,
        }
    }

    #[must_use]
    pub fn identity(&self) -> Fingerprint {
        self.inner.identity.fingerprint()
    }

    /// A trusted peer answers the same runner until it is dropped: re-binding it to another label
    /// does not create a second one. A withdrawn, closed, unpaired or unreadable peer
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
        // Capture the generation under the same lock as the insert: a forget that has begun or
        // finished leaves a stale capture here, so no runner is inserted after the erase.
        let epoch = self.inner.store.epoch(&id);
        if epoch.stale() {
            return Err(Refusal::NotPaired);
        }
        if let Some(untrusted) = self.inner.connections.untrusted(&id)? {
            return Err(untrusted.into());
        }
        if let Some(existing) = peers.get(&id).and_then(Weak::upgrade) {
            return Ok(existing);
        }
        let runner = Arc::new(Peer {
            machine: Arc::downgrade(&self.inner),
            id,
            epoch,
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
            let rights = Arc::clone(&inner.rights);
            let messages = Arc::clone(&inner.messages);
            let actions = Arc::clone(&inner.actions);
            let trouble = Arc::clone(&inner.trouble);
            drop(inner);
            let accept = connections.serve(endpoint);
            let cadence = async move {
                loop {
                    crate::beacon::sleep(&*runtime, CADENCE).await;
                    let now = moment.now();
                    let mut failed = CachedTrouble::default();
                    if let Some((owner, failure)) =
                        store.prune_expired(now).err().and_then(record_fault)
                    {
                        failed.add(owner, failure);
                    }
                    if let Some((owner, failure)) =
                        rights.end_expired(now).err().and_then(rights_fault)
                    {
                        failed.add(owner, failure);
                    }
                    // A peer whose runner ended has nobody else to expire its queue and its action
                    // memory; the directory is the set of peers, and one peer's refusal does not
                    // stop the round for the rest.
                    if let Some((owner, failure)) = messages.sweep().err().and_then(message_fault) {
                        failed.add(owner, failure);
                    }
                    let peers = match store.listed() {
                        Ok(peers) => peers,
                        Err(error) => {
                            failed.add(None, Failure::from(error));
                            Vec::new()
                        }
                    };
                    for peer in &peers {
                        if let Some((owner, failure)) =
                            actions.sweep(peer).err().and_then(action_fault)
                        {
                            failed.add(owner, failure);
                        }
                    }
                    *trouble
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = failed;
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
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn budget(&self) -> &Arc<Budget> {
        &self.inner.budget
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

    /// Shows the machine's one-time invitation for another machine to pair through, creating it
    /// when none is already waiting. The invitation is held in memory only, expires after
    /// [`crate::peer::INVITATION_LIFETIME`], and is consumed by one pairing attempt; the machine
    /// runner must be running, because its handle rides the machine's beacon registration.
    pub async fn invitation(&self) -> Result<Invitation, PairError> {
        let presence = self.inner.presence.as_ref().ok_or(PairError::NoBeacon)?;
        presence.invitation().await
    }

    /// `Opening::Initiate(invitation)` enters another machine's invitation;
    /// `Opening::Respond(invitation)` waits on this machine's own invitation. The machine runner
    /// must be running, because the ceremony rides its beacon registration. On a machine with a
    /// binding the pair is bound as part of the act; a ceremony does not move a pair to another
    /// label — `Rights::bind` is that act. A machine with no binding binds nothing: the far side's
    /// claim names it. A ceremony grants nothing; the product grants what it wants afterwards.
    pub async fn pair<P: Person>(&self, opening: Opening, person: P) -> Result<Outcome, PairError> {
        let presence = self.inner.presence.as_ref().ok_or(PairError::NoBeacon)?;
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

    /// `None` when no claim has arrived. A claim in the record always reads: it is decoded before
    /// it is stored, so bytes this build cannot read are refused then rather than kept.
    pub fn claim(&self, peer: &Fingerprint) -> Result<Option<Claim>, Refusal> {
        match self.inner.connections.record(peer) {
            Ok(record) => Ok(record.and_then(|record| record.claim())),
            Err(fault) => Err(fault.into()),
        }
    }

    /// Queue one message for `peer` by the product's reference and answer its envelope. The wire id
    /// is minted here and the fields are read from the provider only when the message is about to
    /// be offered; a full queue, an unknown or untrusted peer, a missing provider or an over-long
    /// reference refuses the call.
    pub fn send(
        &self,
        peer: &Fingerprint,
        reference: impl Into<String>,
    ) -> Result<Envelope, MessageError> {
        self.inner.messages.send(peer, reference)
    }

    /// Ask `peer` to run one action: the identifier is the caller's and the body is opaque.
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

    /// Open one bidirectional byte stream to `peer` under the right the product mapped to
    /// opening a byte stream.
    pub async fn stream(&self, peer: &Fingerprint) -> Result<Stream, StreamError> {
        self.inner
            .streams
            .start(&self.inner.connections, &self.inner.endpoint, peer)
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
}

pub struct Peer {
    machine: Weak<Inner>,
    id: Fingerprint,
    /// The pair epoch this runner was handed out under: a forget after it makes the runner stale,
    /// so a later run starts nothing and closes no connection of a re-paired pair.
    epoch: Epoch,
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

/// Peer-owned message and action record trouble: the damage scans' reports and a store failure
/// on that peer's own record keys or prefixes. A family-wide store failure names no peer and is
/// reported by the machine's own state instead.
fn peer_damage_trouble(inner: &Inner, peer: &Fingerprint) -> Trouble {
    let mut trouble = Trouble::default();
    let add = |damage: crate::peer::store::Damage, trouble: &mut Trouble| {
        // A key under the peer's prefix that is not a recognised record key belongs to the
        // machine's unknown-key scan, not to this peer.
        if keys::peer_of(&damage.key) == Some(*peer) {
            trouble.add(Failure::from(damage));
        }
    };
    match inner.messages.damage_for(peer) {
        Ok(damage) => {
            for entry in damage {
                add(entry, &mut trouble);
            }
        }
        Err(error) if error.owner() == Some(*peer) => trouble.add(Failure::from(error)),
        Err(_) => {}
    }
    match inner.actions.damage_for(peer) {
        Ok(damage) => {
            for entry in damage {
                add(entry, &mut trouble);
            }
        }
        Err(error) if error.owner() == Some(*peer) => trouble.add(Failure::from(error)),
        Err(_) => {}
    }
    trouble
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
        let mut trouble = Trouble::default();
        let looked = match inner.connections.record(peer) {
            Ok(Some(record)) if record.is_paired() => Looked::Paired(Box::new(record)),
            Ok(Some(record)) => {
                trouble.add(Failure::peer(*peer, "not-paired", Refusal::NotPaired));
                Looked::Unpaired(Box::new(record))
            }
            Ok(None) => {
                trouble.add(Failure::peer(*peer, "not-paired", Refusal::NotPaired));
                Looked::Missing
            }
            Err(fault) => {
                trouble.add(Failure::from(fault));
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
                inner.rights.live_rows(record.rights().iter(), now),
            ),
            Looked::Missing | Looked::Unreadable => (Vec::new(), Vec::new()),
        };
        let waiting = match inner.messages.pending_count(peer) {
            Ok(waiting) => waiting,
            // A store failure on this peer's queue prefix is this peer's own trouble; a failure
            // naming no peer is reported by the machine's state instead.
            Err(error) if error.owner() == Some(*peer) => {
                trouble.add(Failure::from(error));
                0
            }
            Err(_) => 0,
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
        trouble.extend(peer_damage_trouble(inner, peer));
        if let Some(cached) = inner
            .trouble
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .peers
            .get(peer)
            .cloned()
        {
            trouble.extend(cached);
        }
        if trouble.is_empty()
            && let Some(refusal) = inner
                .presence
                .as_ref()
                .and_then(|presence| presence.peer_trouble(peer))
        {
            trouble.add(Failure::peer(*peer, "presence", refusal));
        }
        PeerState {
            peer: *peer,
            route,
            recovery: public,
            last,
            rights,
            live_rights,
            held_rights,
            waiting,
            trouble: trouble.into_refusal(),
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
            let decision = if self.epoch.stale() {
                Some(Refusal::NotPaired)
            } else {
                match self.machine.upgrade() {
                    Some(machine) => {
                        let keeper_machine = Arc::clone(&machine);
                        let keeper_epoch = self.epoch.clone();
                        let keeper = async move {
                            let stop = keeper_machine
                                .connections
                                .keep_connected_watched(
                                    &keeper_machine.endpoint,
                                    &owned,
                                    &keeper_epoch,
                                )
                                .await;
                            Some(crate::peer::refusal::from_stop(stop))
                        };
                        let reader_machine = Arc::clone(&machine);
                        let reader_epoch = self.epoch.clone();
                        let reader = async move {
                            let served = Box::pin(reader_machine.inbox.clone().serve(
                                Arc::clone(&reader_machine.connections),
                                reader_machine.endpoint.clone(),
                                reader_epoch,
                            ))
                            .await;
                            Some(match served {
                                Err(error) => crate::peer::refusal::from_inbox(error),
                                Ok(never) => match never {},
                            })
                        };
                        let push_machine = Arc::clone(&machine);
                        let push_epoch = self.epoch.clone();
                        let pusher = async move {
                            push_loop(
                                Arc::clone(&push_machine.runtime),
                                Arc::clone(&push_machine.connections),
                                Arc::clone(&push_machine.rights),
                                push_epoch,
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
                }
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
    epoch: Epoch,
) {
    let peer = *epoch.peer();
    if epoch.stale() || !rights.present(&peer) {
        return;
    }
    let Some(signal) = rights.changes().signal(&epoch) else {
        return;
    };
    loop {
        if epoch.stale() {
            return;
        }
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
            let stale = peer.epoch.stale();
            let untrusted_now = match machine.connections.record(&peer.id) {
                Ok(record) => machine.store.verdict(&peer.id, record).is_some(),
                // A fault of the moment leaves a connection a request adopted alone; a
                // record this machine cannot read is a decision and closes it.
                Err(RecordFault::Deferred(..)) => false,
                Err(RecordFault::Unusable(_)) => true,
            };
            let close_live = untrusted_now || (self.close_live && !stale);
            let owned = self
                .owned
                .lock()
                .expect("the runner's connection cell is not poisoned")
                .clone();
            if close_live {
                machine
                    .connections
                    .disconnect_scoped(&peer.id, owned.as_ref(), &peer.epoch);
            } else {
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
            Self::Attachments(error) => error.retry(),
            Self::Limits(error) => error.retry(),
            Self::Record(error) => error.retry(),
            Self::Messages(error) => error.retry(),
            Self::Actions(error) => error.retry(),
            Self::Rights(error) => error.retry(),
            Self::RightsConfig(error) => error.retry(),
            Self::Transport(error) => error.retry(),
            Self::Folders(error) => error.retry(),
        }
    }

    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Identity(error) => error.person_can_help(),
            Self::Attachments(error) => error.person_can_help(),
            Self::Limits(error) => error.person_can_help(),
            Self::Record(error) => error.person_can_help(),
            Self::Messages(error) => error.person_can_help(),
            Self::Actions(error) => error.person_can_help(),
            Self::Rights(error) => error.person_can_help(),
            Self::RightsConfig(error) => error.person_can_help(),
            Self::Transport(error) => error.person_can_help(),
            Self::Folders(error) => error.person_can_help(),
        }
    }
}
