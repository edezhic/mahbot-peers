//! The per-machine connection manager: dialling, accepting, one connection per pair, and the punch.
//! One dial tries: every address the record remembers within [`ADDRESS_FRESH`] — proved by a
//! handshake or learned from a successful pairing (every accepted address when there is no
//! beacon) — all at once; the beacon, asked only when nothing above worked and
//! dialled beside the record's stale addresses; and last the tunnel, inside the same dial, only
//! when every direct address failed.
//! Freshness decides the order, never whether an address is dialled: a beacon that is down must not
//! take a pair with it.
//!
//! An address is written to the record only when a handshake proved it or a successful pairing
//! reported it as the far side's hint — never any other claim, and a tunnelled connection writes
//! none; a connection is adopted only after the opening exchange is read and the pair's record
//! still vouches for it at the adoption moment, and a withdrawn trust is refused, never adopted.
//! The tunnel is a fallback: it never outranks a live direct connection, is never converted into
//! one, and ends with the pair's connection so the beacon frees the pair's slot.

// The manager's reading surface — the vanish bound, what a connection carried, the keeper's watch —
// is what the rig reaches through `internals`; a default build runs none of it.
#![cfg_attr(not(feature = "internals"), allow(dead_code))]

use std::collections::BTreeMap;
use std::fmt;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use quinn::{Connection, ConnectionError, Endpoint, Incoming, Runtime};
use rustls::pki_types::CertificateDer;

use crate::beacon::{BEACON_REQUEST_TIMEOUT, Beacon, BeaconError, Session, sleep, timeout};
use crate::identity::{Fingerprint, Identity, PeerId, PublicKey};
use crate::net::{InFlight, SERVER_NAME, Transport, TransportError};
use crate::peer::binding;
use crate::peer::forget::Epoch;
use crate::peer::held::{self, HeldRight, HeldStatus, Projection};
use crate::peer::presence::{Looked, Presence};
use crate::peer::rate::Rate;
use crate::peer::record::{
    PeerRecord, RecordError, RecordStore, RecordTrouble, RecordTroubleKind, Timestamp, Untrusted,
};
use crate::peer::recovery::{
    ConnectFailure, NotTrustedCause, RECOVERY_FIRST_GAP, Recovery, StopCause, recheck,
};
use crate::peer::refusal::{FailureId, Refusal};
use crate::peer::rights::Rights;
use crate::peer::stream::{self, either};
use crate::peer::traverse::{self, Candidates, PUNCH_DIAL_BUDGET, PUNCH_REARM, PUNCH_WINDOW};
use crate::peer::tunnel::{self, Tunnelled};
use crate::peer::wake::Gate;
use crate::peer::{Fact, Moment};
use crate::tls::PeerPolicy;

/// How long one dial or one handshake may take before it is reported as no path.
pub(crate) const DEFAULT_CONNECT_BUDGET: Duration = Duration::from_secs(10);

/// The least time an accepted connection's opening exchange is given, whatever the handshake and
/// the record read before it cost: what is left of the budget is floored here rather than spent to
/// zero, and the floor bounds this machine's own spend only.
const EXCHANGE_FLOOR: Duration = Duration::from_secs(2);

// The floor is part of the exchange's own budget: a floor above it would make `clamp` panic on the
// accept path.
const _: () =
    assert!(EXCHANGE_FLOOR.as_nanos() <= crate::peer::binding::EXCHANGE_BUDGET.as_nanos());

/// The longest one dial can take before it answers: the stages are the module's order, and the
/// paths through the last of them are alternatives rather than additions. A failed direct attempt
/// cannot eat the fallback's budget and the fallback cannot extend the direct attempt; the opening
/// exchange is added once per stage that can complete one, and a set dialled together runs its
/// exchanges concurrently under one budget. The two direct budgets are the fresh address set and
/// the stale one, dialled in turn.
pub const DIAL_BUDGET: Duration = Duration::from_secs(
    (2 * DEFAULT_CONNECT_BUDGET.as_secs())
        + (2 * BEACON_REQUEST_TIMEOUT.as_secs())
        + PUNCH_WINDOW.as_secs()
        + PUNCH_DIAL_BUDGET.as_secs()
        + crate::peer::tunnel::STAGE_BUDGET.as_secs()
        + (4 * crate::peer::binding::EXCHANGE_BUDGET.as_secs()),
);

// The bound is a promise a caller plans against: a stage added without re-arguing the sum fails the
// build here.
const _: () = assert!(DIAL_BUDGET.as_secs() == 155);

// The wait for the peer's list covers the two dials of its own earlier stages, strictly, so a stage
// added to either side fails the build.
const _: () = assert!(PUNCH_WINDOW.as_secs() > 2 * DEFAULT_CONNECT_BUDGET.as_secs());

/// How long a connection must stay up before the keeper counts it as one the peer keeps: one the
/// keeper dialled that ends inside this window without carrying anything is a strike, one that
/// outlives it is paced as a stall instead. It is the keeper's own window, not the transport's.
pub const KEEPER_SETTLE: Duration = Duration::from_secs(10);

/// How long a remembered address is preferred over asking the beacon for the peer: a preference and
/// never an expiry, because a beacon that is down must not take a pair with it.
pub const ADDRESS_FRESH: Duration = Duration::from_secs(300);

/// How long a connection may go without a sign of life from the peer before this machine treats it
/// as gone. It is the floor, not the rule: a keep-alive slower than half of it raises the bound to
/// twice the keep-alive, and without a keep-alive the bound is the transport's idle timeout plus
/// one keeper round to notice it.
pub const VANISH_BOUND: Duration = Duration::from_secs(20);

/// How many incoming connections may be in a handshake at once: a public address flooded with
/// half-finished handshakes costs at most this many, and an attempt past the cap is refused before
/// its handshake runs. It is not what throttles a punch.
pub const ACCEPT_IN_FLIGHT: usize = 64;

/// The coarse global handshake limit: this many new handshakes may start in a burst, refilled at
/// `HANDSHAKE_RATE` per second, and one past it is shed before the handshake runs.
pub const HANDSHAKE_BURST: u32 = 64;

pub const HANDSHAKE_RATE: u32 = 16;

/// One source's share of the global limit, so a flood from one address leaves tokens for another.
pub const HANDSHAKE_SOURCE_BURST: u32 = 8;

pub const HANDSHAKE_SOURCE_RATE: u32 = 2;

/// How many sources keep a bucket: the table is bounded, and its oldest entry goes first.
pub const MAX_TRACKED_SOURCES: usize = 64;

/// The one handshake rate both endpoints build: a coarse global limit with a bounded per-source
/// share.
#[must_use]
pub fn handshake_rate(now: Instant) -> Rate<IpAddr> {
    Rate::new(
        HANDSHAKE_BURST,
        HANDSHAKE_RATE,
        MAX_TRACKED_SOURCES,
        HANDSHAKE_SOURCE_BURST,
        HANDSHAKE_SOURCE_RATE,
        now,
    )
}

/// How often a keeper re-reads the pair's trust while a connection is up: a withdrawal leaves no
/// trace on the wire, so the wait is cut into rounds of this length.
pub const TRUST_POLL: Duration = Duration::from_secs(5);

/// How often the manager's own reader samples whether each live connection's peer is still
/// answering; shorter than a keeper round, which is what makes [`Connections::vanish_bound`]'s two
/// rounds cover it.
const LIVENESS_POLL: Duration = Duration::from_secs(1);

/// How long a pair's dial bookkeeping is kept after the last time anything asked about it: longer
/// than the slowest keeper wait, and what keeps the map from growing with every peer ever dialled.
pub const RECOVERY_FORGET: Duration = Duration::from_secs(600);

/// How often the manager walks its two maps to release what [`RECOVERY_FORGET`] left behind: one
/// walk a round rather than one a call.
const RECOVERY_SWEEP: Duration = TRUST_POLL;

/// How long a caller's record read may take before a request starts: the window in which a
/// transient fault of the moment is waited for rather than reported.
pub const REQUEST_RECORD_READ: Duration = Duration::from_secs(30);

/// How long reaching the pair may take: the record read's window and one dial share it.
pub const REACH_BUDGET: Duration =
    Duration::from_secs(REQUEST_RECORD_READ.as_secs() + DIAL_BUDGET.as_secs());

// The dial is one half of the reach budget: a stage added to either without re-arguing it fails here.
const _: () = assert!(
    DIAL_BUDGET.as_nanos() < REACH_BUDGET.as_nanos(),
    "the reach budget is not longer than the dial its record read reserves"
);

/// How long a caller waits between rounds while a dial is in progress.
pub(crate) const REQUEST_POLL: Duration = Duration::from_secs(1);

/// The TLS exporter label the same-starter tie-break reads; both sides of one connection derive the
/// same bytes under it.
const TIE_BREAK_LABEL: &[u8] = b"mahbot-peers connection tie-break v1";

/// Which machine started a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Started {
    Here,
    There,
}

struct Exchanging<'a>(&'a AtomicUsize);

impl<'a> Exchanging<'a> {
    fn new(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(counter)
    }
}

impl Drop for Exchanging<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// One live connection, who started it, and what the keeper judges its use by.
struct Live {
    connection: Connection,
    started_by: Started,
    /// Made once per connection and shared with every handle on it: two handles are the same
    /// connection exactly when they share this cell.
    watch: Arc<Watch>,
    /// The rights projection exchanged on this connection and updated by pushes; it belongs to
    /// this connection and is dropped with it.
    projection: Arc<Mutex<ProjectionState>>,
}

struct ProjectionState {
    /// What the peer last said; `at` is unused here because it is only set on a local snapshot and
    /// never on the wire.
    held: Projection,
    /// The instant this machine received `held`.
    received_at: Instant,
    /// What this machine last sent, so a signal that changed nothing opens no stream.
    last_sent: Projection,
}

impl ProjectionState {
    fn new(theirs: Projection, ours: &Projection, now: Instant) -> Self {
        Self {
            held: theirs,
            received_at: now,
            last_sent: ours.clone(),
        }
    }

    /// The entries as this machine shows them now: a live term counts down on this machine's own
    /// clock and reads ended the instant it reaches zero.
    fn view(&self, now: Instant) -> Vec<HeldRight> {
        let elapsed = now.saturating_duration_since(self.received_at);
        self.held
            .entries
            .iter()
            .map(|entry| {
                let mut shown = entry.clone();
                if entry.status == HeldStatus::Live
                    && let Some(remaining) = entry.remaining
                {
                    if elapsed >= remaining {
                        shown.status = HeldStatus::Ended;
                        shown.remaining = None;
                    } else {
                        shown.remaining = Some(remaining.saturating_sub(elapsed));
                    }
                }
                shown
            })
            .collect()
    }
}

struct Carriage {
    route: Route,
    /// The link a tunnelled connection is carried on, which is where the beacon's reason for ending
    /// it is recorded; a connection's own close reason cannot carry it.
    link: Option<Arc<tunnel::Socket>>,
}

impl Carriage {
    const fn direct() -> Self {
        Self {
            route: Route::Direct,
            link: None,
        }
    }

    fn tunnel(link: Arc<tunnel::Socket>) -> Self {
        Self {
            route: Route::Beacon,
            link: Some(link),
        }
    }
}

/// Whether the pair's connection is direct or carried by the beacon, as a product shows it: a
/// tunnelled connection is a fallback, never converted into a direct one while it lives, and it
/// stops when the beacon does.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Direct,
    Beacon,
}

/// What the keeper reads to tell the pair's use from the manager's own handshake: the frame
/// counters at adoption and the frames written since the last round.
#[derive(Debug)]
struct Watch {
    /// The epoch this connection was adopted under; work for it stops once a forget overtook it.
    epoch: Epoch,
    carried_from: Frames,
    /// When the manager adopted this connection: the moment [`KEEPER_SETTLE`] is measured from.
    adopted: Instant,
    /// How the connection is carried, so a loss can name the beacon instead of an address a tunnel
    /// does not have.
    route: Route,
    link: Option<Arc<tunnel::Socket>>,
    /// How many accepted answers this connection has carried.
    taken: AtomicU64,
    /// The frames up to the end of the last round; `None` before one ran.
    quiet: Mutex<Option<Frames>>,
    /// How many service rounds are in flight now.
    rounds: AtomicU32,
    life: Mutex<Life>,
    /// Whether the keeper has folded this connection's death into the pair's recovery; a connection
    /// is judged once.
    judged: AtomicBool,
}

struct Reader {
    started: bool,
    pass: Option<Instant>,
}

/// The peer's last sign of life on one connection: a datagram the peer has sent, sampled by the
/// manager's own reader so the answer is the same whoever asks.
#[derive(Clone, Copy, Debug)]
struct Life {
    datagrams: u64,
    at: Instant,
}

impl Life {
    fn sample(&mut self, connection: &Connection, now: Instant) {
        let received = connection.stats().udp_rx.datagrams;
        if received > self.datagrams {
            self.datagrams = received;
            self.at = now;
        }
    }

    /// True while the connection shows life: a datagram arrived within `bound`, or the manager's
    /// reader cannot be heard from (a machine that cannot measure silence must not conclude
    /// silence, or every healthy connection would read as vanished and the pair would redial a
    /// working peer for ever).
    fn shows_life(&self, now: Instant, bound: Duration, heard: bool) -> bool {
        !heard || now.saturating_duration_since(self.at) < bound
    }
}

impl Live {
    fn new(
        connection: Connection,
        started_by: Started,
        now: Instant,
        carriage: Carriage,
        theirs: Projection,
        ours: &Projection,
        epoch: Epoch,
    ) -> Self {
        let datagrams = connection.stats().udp_rx.datagrams;
        let watch = Arc::new(Watch {
            epoch,
            carried_from: Frames::of(&connection),
            adopted: now,
            route: carriage.route,
            link: carriage.link,
            taken: AtomicU64::new(0),
            quiet: Mutex::new(None),
            rounds: AtomicU32::new(0),
            life: Mutex::new(Life { datagrams, at: now }),
            judged: AtomicBool::new(false),
        });
        Self {
            connection,
            started_by,
            watch,
            projection: Arc::new(Mutex::new(ProjectionState::new(theirs, ours, now))),
        }
    }
}

impl Watch {
    fn end(&self) -> Option<String> {
        self.link
            .as_ref()
            .and_then(|link| link.end())
            .map(str::to_owned)
    }
}

/// The four QUIC frame counters the keeper's "carried anything" test reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Frames {
    datagrams_out: u64,
    datagrams_in: u64,
    streams_out: u64,
    streams_in: u64,
}

impl Frames {
    fn of(connection: &Connection) -> Self {
        let stats = connection.stats();
        Self {
            datagrams_out: stats.frame_tx.datagram,
            datagrams_in: stats.frame_rx.datagram,
            streams_out: stats.frame_tx.stream,
            streams_in: stats.frame_rx.stream,
        }
    }

    fn delta(self, later: Self) -> Self {
        Self {
            datagrams_out: later.datagrams_out.saturating_sub(self.datagrams_out),
            datagrams_in: later.datagrams_in.saturating_sub(self.datagrams_in),
            streams_out: later.streams_out.saturating_sub(self.streams_out),
            streams_in: later.streams_in.saturating_sub(self.streams_in),
        }
    }

    /// Whether the connection carried anything the pair used: a datagram frame beyond the adoption
    /// counters, or a stream frame beyond those and the last round's.
    fn beyond(self, from: Self, quiet: Self) -> bool {
        self.datagrams_out > from.datagrams_out
            || self.datagrams_in > from.datagrams_in
            || self.streams_out > from.streams_out.saturating_add(quiet.streams_out)
            || self.streams_in > from.streams_in.saturating_add(quiet.streams_in)
    }
}

/// One connection a runner's keeper was last watching, so a stop closes only what it owned.
#[derive(Clone)]
pub(crate) struct OwnedConnection(Arc<Watch>);

/// One pair's live connection, as the service layers see it: a handle that knows whether it is
/// still the pair's.
#[derive(Clone)]
pub struct Traffic {
    connection: Connection,
    watch: Arc<Watch>,
}

impl fmt::Debug for Traffic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Traffic")
            .field("connection", &self.connection.stable_id())
            .field("taken", &self.watch.taken.load(Ordering::SeqCst))
            .field("rounds", &self.watch.rounds.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl Traffic {
    #[must_use]
    pub const fn connection(&self) -> &Connection {
        &self.connection
    }

    #[must_use]
    pub(crate) fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.watch, &other.watch)
    }

    #[must_use]
    pub(crate) fn route(&self) -> Route {
        self.watch.route
    }

    /// How many answers this connection has carried that the peer accepted.
    #[doc(hidden)]
    #[must_use]
    pub fn taken(&self) -> u64 {
        self.watch.taken.load(Ordering::SeqCst)
    }

    /// How many rounds are in flight now.
    #[doc(hidden)]
    #[must_use]
    pub fn rounds(&self) -> u32 {
        self.watch.rounds.load(Ordering::SeqCst)
    }

    /// Mark one round as started, ended when the returned guard drops.
    pub(crate) fn round(&self) -> Round<'_> {
        self.watch.rounds.fetch_add(1, Ordering::SeqCst);
        Round { traffic: self }
    }

    /// Record that the peer accepted this connection's answer, which is what makes it a used
    /// connection.
    pub(crate) fn took(&self) {
        self.watch.taken.fetch_add(1, Ordering::SeqCst);
    }

    /// Mark the round as finished, keeping where the frames stood when it ended.
    fn end_round(&self) {
        *self
            .watch
            .quiet
            .lock()
            .expect("the round's frame mark is not poisoned") =
            Some(self.watch.carried_from.delta(Frames::of(&self.connection)));
        self.watch.rounds.fetch_sub(1, Ordering::SeqCst);
    }
}

/// One round in flight, ended when it drops.
pub(crate) struct Round<'a> {
    traffic: &'a Traffic,
}

impl Drop for Round<'_> {
    fn drop(&mut self) {
        self.traffic.end_round();
    }
}

fn open<'a>(pairs: &'a BTreeMap<PeerId, Live>, peer: &PeerId) -> Option<&'a Live> {
    let live = pairs.get(peer)?;
    live.connection.close_reason().is_none().then_some(live)
}

/// Where the beacon stage speaks: the machine's one registration, or a session the manager opened
/// for this dial.
enum Leg<'a> {
    Presence(&'a Presence),
    Session(Session),
}

/// One beacon stage's lookup and introduction request.
struct BeaconAsk<'a> {
    leg: &'a Leg<'a>,
    recipient: Option<PublicKey>,
    payload: Option<&'a [u8]>,
    may_send: bool,
    now: u64,
    epoch: &'a Epoch,
}

/// One introduction request's supplies, grouped for the two legs.
struct Introduce<'a> {
    store: &'a RecordStore,
    me: &'a Fingerprint,
    payload: &'a [u8],
    recipient: &'a PublicKey,
    now: u64,
    epoch: &'a Epoch,
}

impl Leg<'_> {
    async fn lookup(
        &self,
        store: &RecordStore,
        me: &Fingerprint,
        now: u64,
        epoch: &Epoch,
    ) -> Result<Option<Looked>, BeaconError> {
        let id = epoch.peer();
        match self {
            Self::Presence(presence) => presence.lookup(id, now, epoch).await,
            Self::Session(session) => {
                crate::peer::presence::lookup_on(session, store, me, id, now, epoch).await
            }
        }
    }

    async fn introduce(&self, request: Introduce<'_>) -> Result<(), BeaconError> {
        let Introduce {
            store,
            me,
            payload,
            recipient,
            now,
            epoch,
        } = request;
        match self {
            Self::Presence(presence) => presence.introduce_to(recipient, payload, now, epoch).await,
            Self::Session(session) => {
                crate::peer::presence::introduce_pair_on(crate::peer::presence::PairIntroduction {
                    session,
                    store,
                    me,
                    recipient,
                    payload,
                    now,
                    epoch,
                })
                .await
            }
        }
    }
}

/// Why a paced read of the pair's record did not answer the record; see [`Connections::record`].
pub(crate) enum RecordFault {
    /// A read that failed in a way that may pass, or a read the policy says is not due yet: the
    /// fault to answer until the next read is due, carrying its own source identity.
    Deferred(ConnectFailure),
    /// A record a person must look at: it never becomes trust, and it is not a network state.
    Unusable(RecordError),
}

/// What one read of the pair's record answers; see [`Connections::standing`].
#[allow(clippy::large_enum_variant)]
pub(crate) enum RecordRead {
    /// A person paired the two and nothing has taken it away.
    Trusted(PeerRecord),
    /// The read failed in a way that may pass; it is paced like any other failure and does not
    /// stop the pair.
    Deferred(ConnectFailure),
    /// A record a person must look at: it never becomes trust, and it is not a network state.
    Unusable(RecordError),
    Refused(NotTrustedCause),
}

impl RecordRead {
    /// This read as a dial sees it: the record when it is trust, and otherwise the failure it
    /// answers.
    fn dialled(self, peer: Fingerprint) -> Result<PeerRecord, ConnectFailure> {
        match self {
            Self::Trusted(record) => Ok(record),
            Self::Deferred(failure) => Err(failure),
            Self::Unusable(error) => Err(ConnectFailure::NotTrusted {
                peer,
                cause: unreadable(&error),
            }),
            Self::Refused(cause) => Err(ConnectFailure::NotTrusted { peer, cause }),
        }
    }
}

fn unreadable(error: &RecordError) -> NotTrustedCause {
    NotTrustedCause::Unreadable {
        detail: error.to_string(),
        retry: error.retry(),
    }
}

/// What one punch stage sends and waits past, computed before the beacon is asked.
struct PreparedPunch {
    may_send: bool,
    stored: Option<(Candidates, u64)>,
    generation: u64,
    payload: Option<Vec<u8>>,
    now: u64,
    recipient: Option<PublicKey>,
}

/// One adoption's projections and the epoch that bounds it.
struct Adoption<'a> {
    theirs: Projection,
    ours: &'a Projection,
    epoch: &'a Epoch,
}

/// The failure a dial answers when a forget overtook its captured epoch.
fn forgotten(peer: &Fingerprint) -> ConnectFailure {
    ConnectFailure::NotTrusted {
        peer: *peer,
        cause: NotTrustedCause::NoRecord,
    }
}

/// Whether a dial failure is the adoption moment's trust decision rather than a network state that
/// lets the dial move on to its next stage.
fn adoption_refused(failure: &ConnectFailure) -> bool {
    matches!(
        failure,
        ConnectFailure::NotTrusted { .. }
            | ConnectFailure::Deferred { .. }
            | ConnectFailure::RecordUnreadable { .. }
    )
}

/// The close reason a newcomer carries when the record read at adoption did not vouch for the pair.
fn record_cause(failure: &ConnectFailure) -> &'static [u8] {
    match failure {
        ConnectFailure::NotTrusted { cause, .. } => cause_text(cause),
        ConnectFailure::Deferred { .. } => DEFERRED_CAUSE.as_bytes(),
        ConnectFailure::RecordUnreadable { .. } => UNREADABLE_CAUSE.as_bytes(),
        _ => unreachable!("only a record read failure reaches adoption"),
    }
}

/// Why a request's record read ended without a record that vouches for the pair.
pub(crate) enum Unvouched {
    /// A record this build cannot read, in the read's own words.
    Unusable(RecordError),
    Refused(Refusal),
}

/// Wait `for_at_most`, and never longer than one keeper round.
async fn pause(connections: &Connections, for_at_most: Duration) {
    sleep(&*connections.runtime, for_at_most.min(TRUST_POLL)).await;
}

/// How long this machine takes to notice that a peer has gone silent, and whether that bound is
/// measured or inherited.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vanish {
    /// The bound holds: this machine pings, and its own reader samples the peer's answers.
    Measured { bound: Duration },
    /// Nothing here measures the peer's silence, so the bound is the transport's idle timeout plus
    /// one keeper round to notice it.
    Unmeasured { bound: Duration },
}

impl Vanish {
    #[must_use]
    pub const fn bound(self) -> Duration {
        match self {
            Self::Measured { bound } | Self::Unmeasured { bound } => bound,
        }
    }

    #[must_use]
    pub const fn measured(self) -> bool {
        matches!(self, Self::Measured { .. })
    }
}

impl fmt::Display for Vanish {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Measured { bound } => write!(f, "a vanished peer is noticed within {bound:?}"),
            Self::Unmeasured { bound } => write!(
                f,
                "a vanished peer is noticed within {bound:?}, after the transport's idle timeout \
                 plus a keeper round: this machine does not measure the silence itself"
            ),
        }
    }
}

/// Why a caller could not vouch the pair's record or reach its live connection.
pub(crate) enum ReachFault {
    /// A record this build cannot read, in the read's own words.
    Unusable(RecordError),
    Refused(Refusal),
    /// No connection became ready within [`REACH_BUDGET`], and the manager names no reason.
    NotReached,
}

/// Why a caller's wait for the pair's live connection ended without one.
pub(crate) enum Unreached {
    Named(ConnectFailure),
    /// No connection became ready within the wait, and the manager names no reason.
    Unprepared,
}

impl Unreached {
    pub(crate) fn refusal(self) -> Option<Refusal> {
        match self {
            Self::Named(failure) => Some(crate::peer::refusal::from_connect(failure)),
            Self::Unprepared => None,
        }
    }
}

/// The machine's connection manager as the rights layer sees it: a weak link filled once the
/// machine is built, so a record read goes through the one owner of the recovery policy. A
/// `Rights` built without a machine reads the record directly.
#[derive(Clone, Default)]
pub(crate) struct ConnectionsLink {
    connections: Arc<Mutex<Option<Weak<Connections>>>>,
}

impl ConnectionsLink {
    pub(crate) fn attach(&self, connections: &Arc<Connections>) {
        *self
            .connections
            .lock()
            .expect("the connections link is not poisoned") = Some(Arc::downgrade(connections));
    }

    #[must_use]
    pub(crate) fn get(&self) -> Option<Arc<Connections>> {
        self.connections
            .lock()
            .expect("the connections link is not poisoned")
            .as_ref()
            .and_then(Weak::upgrade)
    }
}

/// The connection manager of one machine.
pub struct Connections {
    me: PeerId,
    /// This machine's key, which a tunnel's own endpoint presents.
    identity: Identity,
    store: RecordStore,
    /// The clock this manager stamps a remembered address with.
    moment: Arc<dyn Moment>,
    beacon: Option<Beacon>,
    /// The machine's one presence, when the machine runner attached one: the punch carries
    /// candidates through it.
    presence: Option<Arc<Presence>>,
    /// Addresses the product declares this machine has; never read from anywhere else.
    declared: Arc<Mutex<Vec<SocketAddr>>>,
    runtime: Arc<dyn Runtime>,
    /// The transport a tunnel's endpoint is built from.
    transport: Transport,
    /// How this machine's transport bounds a silent connection.
    idle_timeout: Duration,
    keep_alive: Option<Duration>,
    /// The slow re-check this machine waits before dialling again, spread by its own key.
    recheck: Duration,
    pairs: Arc<Mutex<BTreeMap<PeerId, Live>>>,
    /// Opened when a live connection for a pair is adopted, waking every request waiting for one.
    arrivals: Mutex<BTreeMap<PeerId, Arc<Gate>>>,
    /// How each pair's recovery stands, and whether a dial is in flight for it.
    retry: Mutex<BTreeMap<PeerId, Watched>>,
    /// Per pair, bumped under the connection lock when a trust stop closes it, so an adoption's
    /// record read cannot interleave with one; see [`Connections::adopt`].
    trust_stops: Mutex<BTreeMap<PeerId, u64>>,
    /// The manager's own liveness reader; see [`Self::start_liveness`].
    reader: Arc<Mutex<Reader>>,
    /// When the two maps were last walked for what [`RECOVERY_FORGET`] left behind.
    swept: Mutex<Option<Instant>>,
    /// How many incoming connections are in a handshake now; see [`ACCEPT_IN_FLIGHT`].
    in_flight: Arc<AtomicUsize>,
    /// How many connections are in the binding exchange now, for a rig that waits for the
    /// accepting side to reach it.
    exchanges: AtomicUsize,
    /// How many projection pushes this machine has prepared, for a rig that watches a non-event.
    projection_sends: AtomicUsize,
    /// The coarse limit on new handshakes; see [`HANDSHAKE_BURST`].
    handshake_rate: Mutex<Rate<IpAddr>>,
    /// The seam's rights, so the binding exchange can carry the held-rights projection and settle
    /// a change made while the exchange was in flight.
    rights: Mutex<Option<Arc<crate::peer::rights::Rights>>>,
}

impl fmt::Debug for Connections {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connections")
            .field("me", &self.me)
            .field("beacon", &self.beacon.is_some())
            .field("presence", &self.presence.is_some())
            .finish_non_exhaustive()
    }
}

impl Connections {
    /// Build the manager for `me`, trusting what `store`'s root records, over the transport the
    /// endpoint will be built from: the endpoint handed to the dial and
    /// [`Self::serve`] must be built from the same `transport`, a contract the manager cannot
    /// check. `moment` must be the same [`Moment`] every layer is opened with.
    ///
    /// # Errors
    ///
    /// [`TransportError::IdleTimeoutTooShort`] when the idle timeout is not longer than
    /// [`KEEPER_SETTLE`], [`TransportError::KeepAliveNotPositive`] when the keep-alive is zero,
    /// and [`TransportError::KeepAliveNotBelowIdle`] when the keep-alive is not shorter than the
    /// idle timeout.
    pub fn new(
        me: &Identity,
        store: RecordStore,
        moment: Arc<dyn Moment>,
        beacon: Option<Beacon>,
        runtime: Arc<dyn Runtime>,
        transport: &Transport,
    ) -> Result<Self, TransportError> {
        transport.validate()?;
        let now = runtime.now();
        Ok(Self {
            me: me.fingerprint(),
            identity: me.clone(),
            store,
            moment,
            beacon,
            presence: None,
            declared: Arc::new(Mutex::new(Vec::new())),
            runtime,
            transport: *transport,
            idle_timeout: transport.idle_timeout(),
            keep_alive: transport.keep_alive(),
            recheck: recheck(&me.fingerprint()),
            pairs: Arc::new(Mutex::new(BTreeMap::new())),
            arrivals: Mutex::new(BTreeMap::new()),
            retry: Mutex::new(BTreeMap::new()),
            trust_stops: Mutex::new(BTreeMap::new()),
            reader: Arc::new(Mutex::new(Reader {
                started: false,
                pass: None,
            })),
            swept: Mutex::new(None),
            in_flight: Arc::new(AtomicUsize::new(0)),
            exchanges: AtomicUsize::new(0),
            projection_sends: AtomicUsize::new(0),
            handshake_rate: Mutex::new(handshake_rate(now)),
            rights: Mutex::new(None),
        })
    }

    /// Hand this manager the machine's one presence, so the punch can carry candidates both ways.
    #[must_use]
    pub fn with_presence(mut self, presence: Arc<Presence>) -> Self {
        self.presence = Some(presence);
        self
    }

    /// Hand the manager the rights the binding exchange reads the held-rights projection from, and
    /// point those rights at this manager so every record read they make is paced by the pair's
    /// recovery policy.
    pub(crate) fn attach_rights(self: &Arc<Self>, rights: Arc<Rights>) {
        rights.attach_connections(self);
        *self.rights.lock().expect("the rights slot is not poisoned") = Some(rights);
    }

    /// The rights handle attached to this machine, when one is.
    fn attached_rights(&self) -> Option<Arc<Rights>> {
        self.rights
            .lock()
            .expect("the rights slot is not poisoned")
            .clone()
    }

    /// Capture `peer`'s current epoch for an operation that may race a forget.
    #[must_use]
    pub(crate) fn epoch(&self, peer: &PeerId) -> Epoch {
        self.store.epoch(peer)
    }

    /// How many connections are in the binding exchange now.
    pub(crate) fn exchanging(&self) -> usize {
        self.exchanges.load(Ordering::SeqCst)
    }

    pub(crate) fn projection_sends(&self) -> usize {
        self.projection_sends.load(Ordering::SeqCst)
    }

    /// The last refusal this pair met, kept after a connection comes up.
    pub(crate) fn last_failure(&self, peer: &PeerId) -> Option<ConnectFailure> {
        self.retry()
            .get(peer)
            .and_then(|watched| watched.last.clone())
    }

    /// Declare addresses this machine has, beyond the socket's own: the product's knowledge, never
    /// enumerated by the crate. They admit a private candidate and travel in this machine's list.
    pub fn declares(&self, addresses: impl IntoIterator<Item = SocketAddr>) {
        // The ceiling and the deduplication are [`Candidates`]'s, so a declared set is bounded the
        // same way.
        let declared = Candidates::new(
            addresses
                .into_iter()
                .filter(|address| !address.ip().is_unspecified()),
        );
        *self
            .declared
            .lock()
            .expect("the declared addresses are not poisoned") = declared.addresses().to_vec();
    }

    /// The addresses the product declared this machine has: unspecified addresses dropped,
    /// deduplicated and capped at [`traverse::MAX_CANDIDATES`].
    fn declared(&self) -> Vec<SocketAddr> {
        self.declared
            .lock()
            .expect("the declared addresses are not poisoned")
            .clone()
    }

    /// How long this machine takes to notice that a peer has gone silent, and whether it can
    /// measure it. With a keep-alive: [`VANISH_BOUND`] or twice the keep-alive, whichever is
    /// longer, plus the two keeper rounds that cover the reader's poll; without one, the
    /// transport's idle timeout plus one keeper round to notice it.
    #[must_use]
    pub fn vanish_bound(&self) -> Vanish {
        match self.vanished_after() {
            Some(bound) if self.reader_heard(self.runtime.now()) => Vanish::Measured {
                bound: bound + 2 * TRUST_POLL,
            },
            _ => Vanish::Unmeasured {
                bound: self.idle_timeout + TRUST_POLL,
            },
        }
    }

    /// Whether the manager's own reader has been heard from: its last pass is at most two polls
    /// ago.
    fn reader_heard(&self, now: Instant) -> bool {
        self.reader
            .lock()
            .expect("the reader state is not poisoned")
            .pass
            .is_some_and(|pass| {
                now.saturating_duration_since(pass) <= LIVENESS_POLL.saturating_mul(2)
            })
    }

    /// How long a connection may go without a sign of life from the peer before this machine calls
    /// it gone, or `None` when it cannot measure silence.
    fn vanished_after(&self) -> Option<Duration> {
        self.keep_alive
            .map(|keep_alive| VANISH_BOUND.max(keep_alive.saturating_mul(2)))
    }

    /// Whether `connection` has shown no sign of life for longer than this machine's liveness
    /// bound.
    fn vanished(&self, watch: &Watch, now: Instant) -> bool {
        self.vanished_after().is_some_and(|bound| {
            !watch
                .life
                .lock()
                .expect("the life count is not poisoned")
                .shows_life(now, bound, self.reader_heard(now))
        })
    }

    /// How this machine's recovery of `peer` stands, readable at any time; reading it is asking
    /// about the pair, which keeps the episode alive.
    #[must_use]
    pub fn recovery(&self, peer: &PeerId) -> Recovery {
        self.recovery_and_route(peer).0
    }

    /// The pair's recovery and how its live connection is carried, from one read of the maps.
    #[must_use]
    pub fn recovery_and_route(&self, peer: &PeerId) -> (Recovery, Option<Route>) {
        let now = self.runtime.now();
        // Reading the state is asking about the pair: a product that shows it keeps the episode.
        self.touch(peer, now);
        self.release(now);
        if let Some(route) = self.route(peer) {
            return (Recovery::Connected, Some(route));
        }
        self.settle_stale(peer);
        (self.policy(peer), None)
    }

    /// Whether a keeper is running for `peer` now.
    #[must_use]
    pub fn watched(&self, peer: &PeerId) -> bool {
        let now = self.runtime.now();
        self.touch(peer, now);
        self.release(now);
        self.retry()
            .get(peer)
            .is_some_and(|watched| watched.keepers > 0)
    }

    /// What the retry policy says about `peer`, with the live connection not in front of it.
    fn policy(&self, peer: &PeerId) -> Recovery {
        match self.retry().get(peer) {
            Some(watched) => watched.report(),
            None => Recovery::Unwatched,
        }
    }

    /// A failed record read whose backoff has not elapsed: the moment the policy reads the record
    /// again, and the fault to answer until then. A read is due when this is `None`.
    pub(crate) fn record_wait(&self, peer: &PeerId) -> Option<(Instant, ConnectFailure)> {
        let now = self.runtime.now();
        let retry = self.retry();
        retry.get(peer)?.record_wait(now)
    }

    /// The wait a recorded record fault leaves, or `fallback` when the policy holds none.
    pub(crate) fn record_pause(&self, peer: &PeerId, fallback: Duration) -> Duration {
        self.record_wait(peer).map_or(fallback, |(until, _)| {
            until.saturating_duration_since(self.runtime.now())
        })
    }

    /// The pair's record, read only when the recovery policy says the next read is due.
    ///
    /// This is the one place the record is read for the pair: a failed read is folded into the
    /// pair's episode, so a fault that persists backs off with the episode and is retried at the
    /// sparse re-check, and a read the policy says is not due yet answers the recorded fault without
    /// touching the storage and without moving the episode. A pair stopped by a decision has no
    /// episode, so its record is read on demand.
    pub(crate) fn record(&self, peer: &PeerId) -> Result<Option<PeerRecord>, RecordFault> {
        if let Some((_, failure)) = self.record_wait(peer) {
            return Err(RecordFault::Deferred(failure));
        }
        let epoch = self.store.epoch(peer);
        match self.store.reread(peer) {
            Ok(record) => Ok(record),
            Err(error) if error.deferrable() => {
                let failure = self.record_failure(&error, &epoch);
                Err(RecordFault::Deferred(failure))
            }
            Err(error) => Err(RecordFault::Unusable(error)),
        }
    }

    /// Whether the pair's record vouches for `peer`, from the one paced read: `None` when it does.
    pub(crate) fn untrusted(&self, peer: &PeerId) -> Result<Option<Untrusted>, Refusal> {
        let record = self.record(peer)?;
        Ok(self.store.verdict(peer, record))
    }

    /// This round's answer to whether [`Self::ensure_at`] has anything to do now: updates the watch
    /// bookkeeping and reports whether the dial is due, while [`Self::ensure_at`] takes the
    /// dialling claim.
    fn take_due(&self, peer: &PeerId, now: Instant) -> bool {
        let mut retry = self.retry();
        let Some(watched) = retry.get_mut(peer) else {
            return true;
        };
        watched.touched = now;
        let state = watched.report();
        (now >= watched.earliest(now) && state.due(now))
            || match state {
                // The projection re-evaluates a `Nowhere` stop against the record at once, so a
                // keeper started for an address written by another handle must not be answered the
                // old stop by a throttled check.
                Recovery::Stopped {
                    cause: StopCause::Nowhere,
                } => true,
                Recovery::Stopped { .. } => watched.stop_due(now),
                _ => false,
            }
    }

    /// A reason to dial again arrived for `peer` — a fresh address, a caller asking, a person's act
    /// — so a waiting or used-up episode's next dial is pulled forward, but never closer than
    /// `RECOVERY_FIRST_GAP` after the last dial began.
    pub fn wake(&self, peer: &PeerId) {
        let epoch = self.store.epoch(peer);
        self.wake_at(&epoch);
    }

    fn wake_at(&self, epoch: &Epoch) {
        let peer = epoch.peer();
        if epoch.stale() || !self.store.present(peer) {
            return;
        }
        // A dial nobody finished is settled first: a reason to dial cannot be weighed against a
        // dial still in flight.
        self.settle_stale(peer);
        let now = self.runtime.now();
        // A person's act is news, so a stop's cause is asked about at once rather than after a
        // round.
        self.adjust(now, epoch, |watched| {
            watched.checked = None;
            watched.wake(now);
        });
    }

    /// Something wants `peer` up now — a message waiting, a folder operation starting — so a waiting or
    /// exhausted episode's next dial is pulled forward, but never closer than the floor; it dials
    /// nothing itself, and a record fault keeps its own backoff.
    pub(crate) fn hurry(&self, epoch: &Epoch) {
        let peer = epoch.peer();
        if epoch.stale() || !self.store.present(peer) {
            return;
        }
        self.settle_stale(peer);
        let now = self.runtime.now();
        self.adjust(now, epoch, |watched| watched.hurry(now));
    }

    #[must_use]
    pub fn live(&self, peer: &PeerId) -> Option<Connection> {
        self.current(peer).map(|(connection, _)| connection)
    }

    /// The gate that opens when a live connection for `peer` is adopted. A peer with no record has
    /// no gate to keep, so a forgotten pair leaves nothing behind here.
    fn arrival(&self, peer: &PeerId) -> Arc<Gate> {
        let mut arrivals = self
            .arrivals
            .lock()
            .expect("the arrival gates are not poisoned");
        if !self.store.present(peer) {
            return Arc::new(Gate::default());
        }
        Arc::clone(arrivals.entry(*peer).or_default())
    }

    /// A live connection was adopted for `peer`: every request waiting on reachability wakes,
    /// without touching the recovery state or its pace.
    fn arrived(&self, peer: &PeerId) {
        self.arrival(peer).open();
    }

    #[must_use]
    pub fn started_by(&self, peer: &PeerId) -> Option<Started> {
        self.current(peer).map(|(_, started_by)| started_by)
    }

    #[must_use]
    pub fn route(&self, peer: &PeerId) -> Option<Route> {
        let pairs = self.pairs();
        open(&pairs, peer).map(|live| live.watch.route)
    }

    /// The pair's live connection as the service layers take it.
    #[must_use]
    pub fn traffic(&self, peer: &PeerId) -> Option<Traffic> {
        let pairs = self.pairs();
        let live = open(&pairs, peer)?;
        Some(Traffic {
            connection: live.connection.clone(),
            watch: live.watch.clone(),
        })
    }

    /// Whether `traffic` is the pair's live connection now.
    #[must_use]
    pub(crate) fn is_live(&self, peer: &PeerId, traffic: &Traffic) -> bool {
        let pairs = self.pairs();
        open(&pairs, peer).is_some_and(|live| Arc::ptr_eq(&live.watch, &traffic.watch))
    }

    /// The rights the peer granted to this machine, as last reported on the pair's live
    /// connection; empty when no connection is live.
    pub(crate) fn held_rights(&self, peer: &PeerId) -> Vec<HeldRight> {
        let pairs = self.pairs();
        let Some(live) = open(&pairs, peer) else {
            return Vec::new();
        };
        let now = self.runtime.now();
        live.projection
            .lock()
            .expect("the projection is not poisoned")
            .view(now)
    }

    /// Keep a push's complete projection on the live connection. Every push is the complete
    /// current projection and arrives in order on the pair's connection, so the most recent push
    /// received replaces what was held.
    pub(crate) fn receive_projection(
        &self,
        peer: &PeerId,
        traffic: &Traffic,
        projection: Projection,
    ) {
        let now = self.runtime.now();
        let pairs = self.pairs();
        let Some(live) = open(&pairs, peer) else {
            return;
        };
        if !Arc::ptr_eq(&live.watch, &traffic.watch) {
            return;
        }
        let mut state = live
            .projection
            .lock()
            .expect("the projection is not poisoned");
        state.held = projection;
        state.received_at = now;
    }

    /// Push the current projection over the pair's live connection, when its granted set differs
    /// from what this connection last sent. A lost push leaves the old projection until the next
    /// change or the next connection.
    pub(crate) async fn push_projection(
        &self,
        peer: &PeerId,
        traffic: &Traffic,
        projection: Projection,
    ) {
        let Some(bytes) = self.prepare_push(peer, traffic, &projection) else {
            return;
        };
        let Some(Ok((mut send, _recv))) = timeout(
            &*self.runtime,
            stream::REQUEST_BUDGET,
            traffic.connection().open_bi(),
        )
        .await
        else {
            return;
        };
        if stream::write_whole(&*self.runtime, &mut send, &bytes, stream::REQUEST_BUDGET).await {
            let _ = send.finish();
        }
    }

    fn prepare_push(
        &self,
        peer: &PeerId,
        traffic: &Traffic,
        projection: &Projection,
    ) -> Option<Vec<u8>> {
        let pairs = self.pairs();
        let live = open(&pairs, peer)?;
        if !Arc::ptr_eq(&live.watch, &traffic.watch) {
            return None;
        }
        let mut state = live
            .projection
            .lock()
            .expect("the projection is not poisoned");
        if state.last_sent.same_grants_as(projection) {
            return None;
        }
        state.last_sent.clone_from(projection);
        drop(state);
        drop(pairs);
        self.projection_sends.fetch_add(1, Ordering::SeqCst);
        Some(held::encode_push(projection))
    }

    /// The last connection the manager adopted for `peer`, with the cell the keeper judges it by.
    fn judgeable(&self, peer: &PeerId) -> Option<(Connection, Arc<Watch>)> {
        let pairs = self.pairs();
        let live = pairs.get(peer)?;
        Some((live.connection.clone(), Arc::clone(&live.watch)))
    }

    fn current(&self, peer: &PeerId) -> Option<(Connection, Started)> {
        let pairs = self.pairs();
        let live = open(&pairs, peer)?;
        Some((live.connection.clone(), live.started_by))
    }

    /// One try at reaching `peer`, in the module's order, before it is folded into the policy.
    async fn try_peer(
        &self,
        endpoint: &Endpoint,
        record: PeerRecord,
        epoch: &Epoch,
    ) -> Result<Connection, ConnectFailure> {
        let peer = epoch.peer();
        if epoch.stale() {
            return Err(forgotten(peer));
        }
        let declared = self.declared();
        let local = local_address(endpoint);
        // One read of the record answers everything the order below asks it: the addresses and
        // their ages, after the same filter every unproved candidate passes.
        let remembered = Remembered::of(
            &record,
            self.beacon().is_some(),
            self.moment.now(),
            &declared,
            local,
        );
        let mut attempt = Dialled {
            epoch: epoch.clone(),
            tried: Vec::new(),
            completed: false,
        };
        // The first step of the order: every address the record remembers within [`ADDRESS_FRESH`]
        // at once — they are equally authenticated, so their order says nothing.
        let answer = match self
            .dial_and_adopt(
                endpoint,
                peer,
                remembered.fresh.iter().copied(),
                DEFAULT_CONNECT_BUDGET,
                &mut attempt,
            )
            .await
        {
            Ok(Some(connection)) => Ok(connection),
            Err(failure) => Err(failure),
            Ok(None) => {
                // Boxed because the punch is the dial's largest state, not because it is optional.
                match Box::pin(self.punch(
                    endpoint,
                    peer,
                    &remembered,
                    &declared,
                    local,
                    &mut attempt,
                ))
                .await
                {
                    Ok(connection) => Ok(connection),
                    // An adoption refusal ends the dial here: no later stage runs.
                    Err(failure) if adoption_refused(&failure) => Err(failure),
                    // The fallback: the beacon carries the pair when no direct address does.
                    Err(failure) => self.tunnel_stage(peer, failure, &mut attempt).await,
                }
            }
        };
        // An adoption refusal is the record's decision, not a network fact: no wrong-key answer
        // outranks it.
        if let Err(failure) = &answer
            && adoption_refused(failure)
        {
            self.forget_wrong_keys(&attempt.tried, &attempt.epoch);
            return Err(failure.clone());
        }
        // A wrong key met on the way out is reported even when the dial also reached the peer: the
        // address proved another key, while the connection the dial made stays live and `answer`
        // reports `WrongPeer` beside `Connected`.
        if let Some(failure) = wrong_key(peer, &attempt.tried) {
            self.forget_wrong_keys(&attempt.tried, &attempt.epoch);
            return Err(failure);
        }
        answer
    }

    /// Dial a whole set at once, record every fault it met, and adopt whatever completed. An empty
    /// set still answers the pair's live connection: an accept may have connected the pair while
    /// this dial was trying its known addresses.
    async fn dial_and_adopt(
        &self,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        addresses: impl IntoIterator<Item = SocketAddr>,
        budget: Duration,
        attempt: &mut Dialled,
    ) -> Result<Option<Connection>, ConnectFailure> {
        if attempt.epoch.stale() {
            return Err(forgotten(peer));
        }
        let dials = addresses
            .into_iter()
            .map(|address| (address, self.dial_to(endpoint, address, peer, budget)))
            .collect();
        let (reached, failures) = traverse::dial_all(dials).await;
        attempt.completed |= !reached.is_empty();
        for (address, error) in failures {
            note(&mut attempt.tried, address, error);
        }
        if attempt.epoch.stale() {
            for (_, connection) in reached {
                connection.close(0u32.into(), CONNECTION_ENDED_CAUSE.as_bytes());
            }
            return Err(forgotten(peer));
        }
        self.adopt_all(peer, reached, attempt).await
    }

    /// The lookup and the coordination payload: when the record carries the peer's key both go
    /// out at once, and otherwise the lookup answers the key first.
    async fn ask_beacon(
        &self,
        ask: BeaconAsk<'_>,
    ) -> (Result<Option<Looked>, BeaconError>, Result<(), BeaconError>) {
        let BeaconAsk {
            leg,
            recipient,
            payload,
            may_send,
            now,
            epoch,
        } = ask;
        if let Some(key) = recipient {
            let introduce = async {
                match (payload, may_send) {
                    (Some(payload), true) => {
                        leg.introduce(Introduce {
                            store: &self.store,
                            me: &self.me,
                            payload,
                            recipient: &key,
                            now,
                            epoch,
                        })
                        .await
                    }
                    _ => Ok(()),
                }
            };
            return Box::pin(traverse::join2(
                leg.lookup(&self.store, &self.me, now, epoch),
                introduce,
            ))
            .await;
        }
        let lookup = leg.lookup(&self.store, &self.me, now, epoch).await;
        let introduced = match (&lookup, payload, may_send) {
            (Ok(Some(found)), Some(payload), true) if !epoch.stale() => {
                leg.introduce(Introduce {
                    store: &self.store,
                    me: &self.me,
                    payload,
                    recipient: &found.public_key,
                    now,
                    epoch,
                })
                .await
            }
            _ => Ok(()),
        };
        (lookup, introduced)
    }

    /// The candidates and payload one punch stage offers, and the generation it waits past.
    fn prepare_punch(
        &self,
        peer: &Fingerprint,
        declared: &[SocketAddr],
        local: Option<SocketAddr>,
    ) -> PreparedPunch {
        let presence = self.presence.as_ref();
        // A ceremony with this peer is running here: the ceremony has the peer's attention, so no
        // list is sent.
        let may_send = presence.is_none_or(|presence| !presence.busy_with(peer));
        // The address the beacon last observed for this machine comes first: the list is signed,
        // and the peer dials an address this machine vouched for.
        let observed = presence.and_then(|presence| presence.last_observed());
        let ours = Candidates::new(
            observed
                .into_iter()
                .chain(declared.iter().copied().chain(local)),
        );
        // Our candidates, and the generation to wait past. The generation is read before the
        // payload is stored, so a list that arrives in between is not waited for.
        let stored = if may_send {
            presence.and_then(|presence| presence.candidates(peer))
        } else {
            None
        };
        let generation = stored.as_ref().map_or(0, |(_, generation)| *generation);
        // An empty list encodes to nothing — the format refuses a count of zero — so a machine that
        // knows no address of its own sends nothing.
        let payload = ours.encode();
        let now = self.moment.now().unix_seconds();
        let recipient = crate::peer::presence::record_key(&self.store, peer);
        PreparedPunch {
            may_send,
            stored,
            generation,
            payload,
            now,
            recipient,
        }
    }

    /// The peer's candidate list stored before the punch, waiting for a fresh payload when none was.
    async fn punch_theirs(
        &self,
        peer: &Fingerprint,
        may_send: bool,
        stored: Option<(Candidates, u64)>,
        generation: u64,
    ) -> Option<Candidates> {
        if !may_send {
            // A ceremony with this peer is running here, so the punch steps aside.
            return None;
        }
        match stored {
            Some((candidates, _)) => Some(candidates),
            None => match self.presence.as_ref() {
                Some(presence) => {
                    presence
                        .wait_for_candidates(peer, generation, PUNCH_WINDOW)
                        .await
                }
                None => None,
            },
        }
    }

    /// The second stage of the dial order: the beacon, the punch it asks for, and the failures it
    /// can answer with.
    async fn punch(
        &self,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        remembered: &Remembered,
        declared: &[SocketAddr],
        local: Option<SocketAddr>,
        attempt: &mut Dialled,
    ) -> Result<Connection, ConnectFailure> {
        if attempt.epoch.stale() {
            return Err(forgotten(peer));
        }
        let PreparedPunch {
            may_send,
            stored,
            generation,
            payload,
            now,
            recipient,
        } = self.prepare_punch(peer, declared, local);
        // Neither request may abort the other: an introduction the beacon refused does not turn a
        // lookup that answered into a failure. A paired record carries the key the payload is
        // sealed to; without one the lookup answers it first. The connect, lookup and introduction
        // together stay within the two request timeouts the dial budget accounts.
        let stage = Box::pin(timeout(&*self.runtime, 2 * BEACON_REQUEST_TIMEOUT, async {
            let leg = self.beacon_leg(peer, &attempt.tried).await?;
            if attempt.epoch.stale() {
                return Err(forgotten(peer));
            }
            Ok::<_, ConnectFailure>(
                self.ask_beacon(BeaconAsk {
                    leg: &leg,
                    recipient,
                    payload: payload.as_deref(),
                    may_send,
                    now,
                    epoch: &attempt.epoch,
                })
                .await,
            )
        }))
        .await;
        let (lookup, introduced) = match stage {
            Some(Ok(answers)) => answers,
            stage => {
                let failure = match stage {
                    Some(Err(failure)) => failure,
                    _ => beacon_failure(*peer, &attempt.tried, &BeaconError::Unavailable),
                };
                return self
                    .beside_a_dead_beacon(endpoint, peer, remembered, failure, attempt)
                    .await;
            }
        };
        if attempt.epoch.stale() {
            return Err(forgotten(peer));
        }
        // Where the beacon says the peer is: the beacon's word and not the peer's, so it is a hint
        // and not a record write.
        let observed_lookup = match lookup {
            Ok(found) => found.map(|found| found.address),
            Err(error) => {
                let failure = beacon_failure(*peer, &attempt.tried, &error);
                return self
                    .beside_a_dead_beacon(endpoint, peer, remembered, failure, attempt)
                    .await;
            }
        };
        if attempt.epoch.stale() {
            return Err(forgotten(peer));
        }
        let theirs = self.punch_theirs(peer, may_send, stored, generation).await;
        let set = punch_set(
            observed_lookup,
            theirs.as_ref(),
            &remembered.stale,
            declared,
            local,
        );
        if set.is_empty() {
            return Err(nothing_to_dial(peer, &attempt.tried, observed_lookup));
        }
        match self
            .dial_and_adopt(
                endpoint,
                peer,
                set.iter().copied(),
                PUNCH_DIAL_BUDGET,
                attempt,
            )
            .await
        {
            Ok(Some(connection)) => Ok(connection),
            Err(failure) => Err(failure),
            Ok(None) => Err(no_path(
                peer,
                &attempt.tried,
                attempt.completed,
                Some(&introduced),
            )),
        }
    }

    /// Dial the addresses the record remembers but last proved longer ago than [`ADDRESS_FRESH`],
    /// beside a beacon that cannot be asked: a beacon that is down must not take a pair with it.
    async fn beside_a_dead_beacon(
        &self,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        remembered: &Remembered,
        failure: ConnectFailure,
        attempt: &mut Dialled,
    ) -> Result<Connection, ConnectFailure> {
        if attempt.epoch.stale() {
            return Err(forgotten(peer));
        }
        if remembered.stale.is_empty() {
            return Err(failure);
        }
        match self
            .dial_and_adopt(
                endpoint,
                peer,
                remembered.stale.iter().copied(),
                DEFAULT_CONNECT_BUDGET,
                attempt,
            )
            .await
        {
            Ok(Some(connection)) => Ok(connection),
            Err(failure) => Err(failure),
            Ok(None) if attempt.completed => Err(no_path(peer, &attempt.tried, true, None)),
            Ok(None) => Err(failure),
        }
    }

    /// The fallback: ask the beacon to carry the pair, when no direct address worked. It runs last,
    /// never outranks a live direct connection, and a tunnelled connection writes no address.
    async fn tunnel_stage(
        &self,
        peer: &Fingerprint,
        failure: ConnectFailure,
        attempt: &mut Dialled,
    ) -> Result<Connection, ConnectFailure> {
        if attempt.epoch.stale() {
            return Err(forgotten(peer));
        }
        // An accept may have connected the pair while the punch was failing, and the tunnel is not
        // needed.
        if let Some(connection) = self.live(peer) {
            return Ok(connection);
        }
        let Some(beacon) = self.beacon() else {
            return Err(failure);
        };
        let policy = Arc::new(self.store.clone()) as Arc<dyn PeerPolicy>;
        let request = tunnel::TunnelRequest {
            peer,
            me: &self.identity,
            store: &self.store,
            runtime: &self.runtime,
            policy,
            transport: &self.transport,
            moment: &*self.moment,
        };
        match tunnel::open_scoped(beacon, request, &attempt.epoch).await {
            Ok(Some(tunnelled)) => self.here_tunnelled(tunnelled, &attempt.epoch).await,
            Ok(None) => Err(forgotten(peer)),
            Err(_) if attempt.epoch.stale() => Err(forgotten(peer)),
            // The addresses the direct attempt tried are named before the beacon's own words.
            Err(tunnel::Unavailable::Beacon(detail)) => Err(ConnectFailure::BeaconUnreachable {
                peer: *peer,
                cause: cause(&attempt.tried, &detail),
            }),
            Err(tunnel::Unavailable::Full(detail)) => Err(ConnectFailure::BeaconFull {
                peer: *peer,
                cause: cause(&attempt.tried, &detail),
            }),
            Err(tunnel::Unavailable::Refused(reason)) => Err(ConnectFailure::TunnelRefused {
                peer: *peer,
                reason,
            }),
            Err(tunnel::Unavailable::Record(error)) => Err(record_trouble_failure(
                *peer,
                &RecordTrouble::of(&error),
                crate::peer::refusal::record_failure_id(&error),
            )),
            Err(tunnel::Unavailable::Carried) => Err(ConnectFailure::Carried),
        }
    }

    /// Adopt every connection a set of dials completed, and answer the pair's one connection. Every
    /// connection one of them completes is handed back rather than dropped, and each reached
    /// connection runs its own opening exchange concurrently under one budget, so a set that
    /// answers and then says nothing costs one budget.
    async fn adopt_all(
        &self,
        peer: &Fingerprint,
        reached: Vec<(SocketAddr, Connection)>,
        attempt: &mut Dialled,
    ) -> Result<Option<Connection>, ConnectFailure> {
        let stops = self.trust_stop_generation(peer);
        let epoch = attempt.epoch.clone();
        let exchanges = reached
            .into_iter()
            .map(|(address, connection)| {
                Box::pin(async move {
                    let settled = self
                        .agreed(peer, &connection, Started::Here, binding::EXCHANGE_BUDGET)
                        .await;
                    (address, connection, settled)
                })
            })
            .collect();
        let mut refusal: Option<ConnectFailure> = None;
        for (address, connection, greeting) in traverse::join_all(exchanges).await {
            if let Some(refused) = &refusal {
                // Every other connection this dial completed is closed, not left to clones.
                connection.close(
                    0u32.into(),
                    Self::cause_or_neutral(&epoch, record_cause(refused)),
                );
                continue;
            }
            match greeting {
                binding::Greeting::Fact(greeting) => {
                    if let Err(refused) = self.here(connection, greeting, &epoch) {
                        refusal = Some(refused);
                    }
                }
                binding::Greeting::Unfinished => {
                    note(&mut attempt.tried, address, AddressError::Unfinished);
                }
            }
        }
        if let Some(refused) = refusal {
            return Err(refused);
        }
        // A dial the tie-break dropped is not the answer when the pair holds one.
        let live = self.live(peer);
        // A trust stop that closed an adoption just before this point ends the dial here too,
        // rather than letting a later stage run for a pair that is now stopped.
        if live.is_none()
            && self.trust_stop_generation(peer) != stops
            && let Err(failure) = self.standing(peer).dialled(*peer)
        {
            return Err(failure);
        }
        Ok(live)
    }

    /// The session the beacon stage speaks on: the machine's one registration when there is one,
    /// and a session of the manager's own otherwise.
    async fn beacon_leg<'a>(
        &'a self,
        peer: &Fingerprint,
        tried: &[(SocketAddr, AddressError)],
    ) -> Result<Leg<'a>, ConnectFailure> {
        if let Some(presence) = &self.presence {
            return Ok(Leg::Presence(presence));
        }
        let Some(beacon) = self.beacon() else {
            return Err(if tried.is_empty() {
                ConnectFailure::Nowhere { peer: *peer }
            } else {
                ConnectFailure::BeaconUnreachable {
                    peer: *peer,
                    cause: cause(tried, "no beacon is configured"),
                }
            });
        };
        match beacon.connect().await {
            Ok(session) => Ok(Leg::Session(session)),
            Err(error) => Err(beacon_failure(*peer, tried, &error)),
        }
    }

    /// One address's dial, boxed for a set that is polled together.
    fn dial_to<'a>(
        &'a self,
        endpoint: &'a Endpoint,
        address: SocketAddr,
        peer: &'a Fingerprint,
        budget: Duration,
    ) -> traverse::Dial<'a, Connection, AddressError> {
        Box::pin(async move { self.try_address(endpoint, address, peer, budget).await })
    }

    /// Adopt this machine's own dial and answer the pair's connection.
    fn here(
        &self,
        connection: Connection,
        exchanged: binding::Exchanged,
        epoch: &Epoch,
    ) -> Result<(), ConnectFailure> {
        let peer = epoch.peer();
        if epoch.stale() {
            connection.close(0u32.into(), CONNECTION_ENDED_CAUSE.as_bytes());
            return Err(forgotten(peer));
        }
        let binding::Exchanged { fact, theirs, ours } = exchanged;
        if let Some((kept, kept_this)) = self.adopt(
            *peer,
            connection,
            Started::Here,
            Carriage::direct(),
            Adoption {
                theirs,
                ours: &ours,
                epoch,
            },
        )? && kept_this
        {
            self.note_address(kept.remote_address(), epoch);
            self.claim(&fact, epoch);
        }
        Ok(())
    }

    /// Run the opening exchange with the peer; a greeting this build cannot read is not adopted.
    async fn agreed(
        &self,
        peer: &PeerId,
        connection: &Connection,
        started: Started,
        budget: Duration,
    ) -> binding::Greeting {
        let projection = || {
            self.attached_rights()
                .and_then(|rights| rights.projection(peer))
                .unwrap_or_else(Projection::empty)
        };
        let _exchanging = Exchanging::new(&self.exchanges);
        let greeting = binding::exchange(
            connection,
            self.local_fact(peer),
            projection,
            started,
            budget,
            &*self.runtime,
        )
        .await;
        if matches!(&greeting, binding::Greeting::Unfinished) {
            connection.close(0u32.into(), UNFINISHED_CAUSE.as_bytes());
        }
        greeting
    }

    /// Adopt a connection carried by the beacon, from either side of the tunnel. The record is read
    /// again here, as an accepted connection reads it: the handshake proved the key, not the trust.
    async fn here_tunnelled(
        &self,
        tunnelled: Tunnelled,
        epoch: &Epoch,
    ) -> Result<Connection, ConnectFailure> {
        let peer = epoch.peer();
        let started_by = self.preferred_starter(peer);
        let Tunnelled {
            endpoint,
            connection,
            link,
            closing: mut guard,
        } = tunnelled;
        if epoch.stale() {
            connection.close(0u32.into(), CONNECTION_ENDED_CAUSE.as_bytes());
            link.close(CONNECTION_ENDED_CAUSE);
            return Err(forgotten(peer));
        }
        if let Err(refused) = self.standing(peer).dialled(*peer) {
            connection.close(
                0u32.into(),
                Self::cause_or_neutral(epoch, record_cause(&refused)),
            );
            link.close(CONNECTION_ENDED_CAUSE);
            return Err(refused);
        }
        // The opening exchange is read before adoption, as on a direct connection.
        let binding::Exchanged { fact, theirs, ours } = match self
            .agreed(peer, &connection, started_by, binding::EXCHANGE_BUDGET)
            .await
        {
            binding::Greeting::Fact(exchanged) => exchanged,
            // Nothing was read, so nothing is assumed: a peer that does not answer the exchange is
            // not adopted.
            binding::Greeting::Unfinished => {
                link.close(CONNECTION_ENDED_CAUSE);
                return Err(ConnectFailure::TunnelEnded {
                    peer: *peer,
                    cause: AddressError::Unfinished.to_string(),
                });
            }
        };
        if epoch.stale() {
            connection.close(0u32.into(), CONNECTION_ENDED_CAUSE.as_bytes());
            link.close(CONNECTION_ENDED_CAUSE);
            return Err(forgotten(peer));
        }
        let endpoint = Arc::new(endpoint);
        // Whichever end goes first closes the other: the beacon going away ends the pair's
        // connection, and the connection ending frees the beacon's place.
        let watched = Arc::clone(&link);
        let carried = connection.clone();
        let closing = Arc::clone(&endpoint);
        self.runtime.spawn(Box::pin(async move {
            either(watched.finished(), async {
                let _ = carried.closed().await;
            })
            .await;
            let cause = watched.end().unwrap_or(CONNECTION_ENDED_CAUSE);
            // The link is marked ended before the connection is closed: closing the endpoint wakes
            // the tasks that would read the end as the beacon's.
            watched.close(CONNECTION_ENDED_CAUSE);
            closing.close(0u32.into(), cause.as_bytes());
        }));
        // The tunnel can end between completing its handshake and reaching here: the beacon may
        // have closed it already.
        let ended = Arc::clone(&link);
        let died = connection.clone();
        match self.adopt(
            *peer,
            connection,
            started_by,
            Carriage::tunnel(link),
            Adoption {
                theirs,
                ours: &ours,
                epoch,
            },
        ) {
            Ok(Some((connection, kept_this))) => {
                if kept_this {
                    self.claim(&fact, epoch);
                    guard.disarm();
                }
                Ok(connection)
            }
            Err(failure) => {
                ended.close(CONNECTION_ENDED_CAUSE);
                Err(failure)
            }
            // A direct connection reached the peer while the tunnel was being made, and the tunnel
            // is dropped for it; a tunnel that closed before adoption is not adopted either.
            Ok(None) => self.live(peer).ok_or_else(|| ConnectFailure::TunnelEnded {
                peer: *peer,
                cause: ended
                    .end()
                    .map(str::to_owned)
                    .or_else(|| died.close_reason().map(|error| close_cause(&error)))
                    .unwrap_or_else(|| "the tunnel ended before it carried anything".to_owned()),
            }),
        }
    }

    /// Take one incoming connection. A record this machine could not read just now is not a
    /// refusal: the connection is closed with that failure's cause; one whose record is unreadable
    /// is closed with that refusal's cause.
    async fn accept(&self, incoming: Incoming) {
        let started = self.runtime.now();
        let Some(Ok(connection)) = timeout(&*self.runtime, DEFAULT_CONNECT_BUDGET, async move {
            incoming.await
        })
        .await
        else {
            return;
        };
        let Some(presented) = presented(&connection) else {
            connection.close(0u32.into(), b"the handshake proved no key");
            return;
        };
        let peer = presented.fingerprint();
        let epoch = self.store.epoch(&peer);
        if let Err(failure) = self.standing(&peer).dialled(peer) {
            connection.close(
                0u32.into(),
                Self::cause_or_neutral(&epoch, record_cause(&failure)),
            );
            return;
        }
        // The opening exchange is read before adoption, as on a dial, under what the handshake and
        // the record read left of the budget.
        let left = DEFAULT_CONNECT_BUDGET
            .saturating_sub(self.runtime.now().saturating_duration_since(started))
            .clamp(EXCHANGE_FLOOR, binding::EXCHANGE_BUDGET);
        let binding::Exchanged { fact, theirs, ours } =
            match self.agreed(&peer, &connection, Started::There, left).await {
                binding::Greeting::Fact(exchanged) => exchanged,
                binding::Greeting::Unfinished => return,
            };
        // The tie-break runs before the address write: the write is a hint that would outlive a
        // connection that loses.
        match self.adopt(
            peer,
            connection,
            Started::There,
            Carriage::direct(),
            Adoption {
                theirs,
                ours: &ours,
                epoch: &epoch,
            },
        ) {
            Ok(Some((kept, kept_this))) => {
                if kept_this {
                    self.note_address(kept.remote_address(), &epoch);
                    self.claim(&fact, &epoch);
                    // An authenticated connection from the peer is a reason to stop waiting: the
                    // pair is up. The reopen clamps like every other, so the wait never sits below
                    // the floor.
                    let now = self.runtime.now();
                    self.adjust(now, &epoch, |watched| {
                        watched.state.adopted();
                        watched.state.located(now);
                        watched.clamp(now);
                    });
                }
            }
            Err(ConnectFailure::NotTrusted { cause, .. }) => {
                self.refused(cause, &epoch);
            }
            Ok(None) | Err(_) => {}
        }
    }

    /// Serve incoming connections on `endpoint` until it closes: each is handed to a task of its
    /// own, so a stalled handshake never blocks the next accept. An attempt past the in-flight cap
    /// or the coarse handshake limit is refused before its handshake runs rather than left queued.
    pub async fn serve(self: Arc<Self>, endpoint: Endpoint) {
        loop {
            let Some(incoming) = endpoint.accept().await else {
                return;
            };
            let Some(place) = InFlight::take(&self.in_flight, ACCEPT_IN_FLIGHT) else {
                incoming.refuse();
                continue;
            };
            let now = self.runtime.now();
            let source = incoming.remote_address().ip();
            if !self.admit_handshake(source, now) {
                incoming.refuse();
                continue;
            }
            let this = Arc::clone(&self);
            self.runtime.spawn(Box::pin(async move {
                // The place is given back however the task ends, including an abort.
                let _place = place;
                this.accept(incoming).await;
            }));
        }
    }

    /// One coarse global handshake limit with a bounded per-source share, so a flood from one
    /// address leaves tokens for a legitimate connection that arrives after it.
    fn admit_handshake(&self, source: IpAddr, now: Instant) -> bool {
        self.handshake_rate
            .lock()
            .expect("the handshake rate is not poisoned")
            .admit(source, now)
    }

    /// Keep the pair with `peer` connected until nothing can dial it again by itself. A pair that
    /// stays up is never re-dialled: the keeper watches it in rounds of [`TRUST_POLL`], asking the
    /// record each round, and dials again once the connection is gone. A pair that is down is
    /// dialled in episodes whose gaps grow, capped, and then once a `RECOVERY_RECHECK`; no dial
    /// starts sooner than `RECOVERY_FIRST_GAP` after the last one began.
    ///
    /// It returns at a stop — [`StopCause::NotTrusted`] or [`StopCause::Nowhere`]; everything else
    /// is a state that can pass. A connection that carried anything and then died is a link failure
    /// whose next dial still respects the floor. One that ends before the pair carried anything,
    /// inside [`KEEPER_SETTLE`] and not by a timeout, is a strike, bounded by `RECOVERY_DIALS`; a
    /// timeout is a stall, paced by the growing stall gap.
    pub async fn keep_connected(&self, endpoint: &Endpoint, peer: &Fingerprint) -> StopCause {
        let owned = Mutex::new(None);
        let epoch = self.store.epoch(peer);
        self.keep_connected_watched(endpoint, &owned, &epoch).await
    }

    /// As [`Self::keep_connected`], recording the connection the keeper is watching in `owned` so a
    /// stopping runner closes only what it owned, and holding the runner's own `epoch` so a
    /// preempted runner cannot start a second keeper after a forget and re-pairing.
    pub(crate) async fn keep_connected_watched(
        &self,
        endpoint: &Endpoint,
        owned: &Mutex<Option<OwnedConnection>>,
        epoch: &Epoch,
    ) -> StopCause {
        // For as long as this future lives the pair has a keeper, and a state that says a dial is
        // coming is one somebody will dial.
        let peer = epoch.peer();
        if epoch.stale() || !self.store.present(peer) {
            // The loop's first sweep is what lets an expired episode go; keep it even when this
            // keeper has nothing to hold.
            self.release(self.runtime.now());
            return StopCause::NotTrusted(NotTrustedCause::NoRecord);
        }
        let Some(_kept) = Kept::new(self, self.runtime.now(), epoch) else {
            self.release(self.runtime.now());
            return StopCause::NotTrusted(NotTrustedCause::NoRecord);
        };
        loop {
            if epoch.stale() {
                return StopCause::NotTrusted(NotTrustedCause::NoRecord);
            }
            // The keeper is what a peer's runner runs for every pair, so the bound on its life is
            // the runner's.
            self.release(self.runtime.now());
            // Read before the trust check, so a coordination payload that arrives while this round
            // runs is not missed.
            let generation = self.coordination_generation(peer);
            // A pair whose trust is gone is not one to keep: close what is live and stop. A read
            // that failed backs off like any other failure, so the record is not read again until
            // the policy's wait is over; a live connection is still watched in the meantime.
            let mut record_fault = self.record_wait(peer).is_some();
            let mut trusted = None;
            if !record_fault {
                match self.standing(peer) {
                    RecordRead::Trusted(record) => trusted = Some(record),
                    RecordRead::Deferred(_) => record_fault = true,
                    RecordRead::Unusable(error) => {
                        return self.refused(unreadable(&error), epoch);
                    }
                    RecordRead::Refused(cause) => {
                        return self.refused(cause, epoch);
                    }
                }
            }
            if let Some((connection, watch)) = self.judgeable(peer)
                && (!watch.judged.load(Ordering::SeqCst) || connection.close_reason().is_none())
            {
                note_owned(owned, &watch, epoch);
                self.watch(peer, &connection, &watch).await;
                continue;
            }
            if !record_fault && !self.somewhere_to_dial(trusted.as_ref(), endpoint) {
                // Nothing to dial and nothing that could tell this machine where the peer is: the
                // pair stops.
                self.transition(epoch, |state| state.stop(StopCause::Nowhere));
                return StopCause::Nowhere;
            }
            let (state, _) = self.ensure_at(endpoint, epoch).await;
            if let Some((connection, watch)) = self.judgeable(peer)
                && connection.close_reason().is_none()
            {
                note_owned(owned, &watch, epoch);
            }
            let wait = match state {
                // A dial is running — this call's, or one another caller took — and the round waits
                // for it.
                Recovery::Dialling { .. } | Recovery::Connected | Recovery::Unwatched => TRUST_POLL,
                // One timer, and it is the sooner of the policy's moment and the round that
                // watches for a payload.
                Recovery::Waiting { until, .. } | Recovery::Exhausted { until, .. } => {
                    until.saturating_duration_since(self.runtime.now())
                }
                // A stop is answered here rather than dialled through; the keeper's own rounds
                // re-ask its cause.
                Recovery::Stopped { cause } => return cause,
            };
            self.pause_or_punch(epoch, generation, wait).await;
        }
    }

    /// Close what is live for `peer`, stop the pair for a refusal the record answered, and mark the
    /// connection judged: a close a trust stop causes is not a failed dial when trust is restored.
    fn refused(&self, cause: NotTrustedCause, epoch: &Epoch) -> StopCause {
        self.stop_refused(cause, None, epoch)
    }

    /// As [`Self::refused`], also giving back the dial that met the refusal in one recovery step.
    fn stop_refused(
        &self,
        cause: NotTrustedCause,
        dialing: Option<&Dialling<'_>>,
        epoch: &Epoch,
    ) -> StopCause {
        let peer = epoch.peer();
        {
            let pairs = self.pairs();
            if let Some(live) = pairs.get(peer)
                && live.watch.epoch.same(epoch)
            {
                live.watch.judged.store(true, Ordering::SeqCst);
                if live.connection.close_reason().is_none() {
                    live.connection.close(
                        0u32.into(),
                        Self::cause_or_neutral(epoch, cause_text(&cause)),
                    );
                }
            }
            if !epoch.stale() {
                self.note_trust_stop(peer);
            }
        }
        let stop = StopCause::NotTrusted(cause);
        let now = self.runtime.now();
        self.adjust(now, epoch, |watched| {
            if let Some(dialing) = dialing
                && watched.dialing == Some(dialing.token)
            {
                watched.dialing = None;
            }
            watched.state.stop(stop.clone());
            watched.stalls = 0;
        });
        stop
    }

    /// A fresh top-level dial for a caller with no operation epoch of its own: captures the peer's
    /// current epoch and runs the dial under it.
    pub async fn ensure(
        &self,
        endpoint: &Endpoint,
        peer: &Fingerprint,
    ) -> (Recovery, Option<ConnectFailure>) {
        let epoch = self.epoch(peer);
        self.ensure_at(endpoint, &epoch).await
    }

    /// Make one dial to `peer`, if the retry policy says one is due: how a service with something
    /// to deliver dials without a keeper, and how the keeper dials. It is paced by the same policy,
    /// so a call that finds the pair connected, dialling or waiting makes no dial and answers the
    /// state.
    ///
    /// A pair that is up is answered [`Recovery::Connected`], and the one failure reported beside
    /// it is [`ConnectFailure::WrongPeer`]: the pair's own connection says nothing about an address
    /// that proved another key. A record that refuses trust stops the pair with the cause the read
    /// found. The caller's captured `epoch` makes a forget overtake this dial.
    pub(crate) async fn ensure_at(
        &self,
        endpoint: &Endpoint,
        epoch: &Epoch,
    ) -> (Recovery, Option<ConnectFailure>) {
        let peer = epoch.peer();
        if epoch.stale() {
            return (Recovery::Unwatched, None);
        }
        let now = self.runtime.now();
        // A manager that is used keeps itself bounded, and asking is what keeps a pair: the state
        // is read and the pair touched.
        self.touch(peer, now);
        self.release(now);
        if self.live(peer).is_some() {
            return (Recovery::Connected, None);
        }
        // A dial whose connection died before anybody judged it is settled first.
        self.settle_stale(peer);
        // Nothing is due and nothing has to be decided: answer from the policy without asking the
        // record.
        if !self.take_due(peer, now) {
            return self.answer(peer, None);
        }
        // One read of the record answers both questions: whether this machine trusts the peer, and
        // where it is.
        let standing = self.standing(peer);
        let record = match standing {
            RecordRead::Trusted(record) => {
                let reachable = self.somewhere_to_dial(Some(&record), endpoint);
                // A stop whose cause has gone is not a stop: a person restored trust, or an address
                // arrived.
                self.adjust(now, epoch, |watched| {
                    watched.state.trust_restored(now);
                    if reachable {
                        watched.state.located(now);
                    }
                    watched.clamp(now);
                });
                record
            }
            RecordRead::Deferred(_) => {
                // `standing` already folded the failed read into the state, so nothing is written
                // here.
                return self.state_and_reason(peer);
            }
            RecordRead::Unusable(error) => {
                // A refusal is a decision and not a network state that passes: nothing will dial it
                // again by itself.
                self.refused(unreadable(&error), epoch);
                return self.answer(peer, None);
            }
            RecordRead::Refused(cause) => {
                self.refused(cause, epoch);
                return self.answer(peer, None);
            }
        };
        // Beginning the dial and marking it in flight are one step under the one lock.
        let started = {
            let now = self.runtime.now();
            let mut retry = self.retry();
            if epoch.stale() {
                None
            } else {
                let watched = retry
                    .entry(*peer)
                    .or_insert_with(|| Watched::unwatched(now));
                watched.touched = now;
                if watched.dialing.is_some() || now < watched.earliest(now) {
                    None
                } else {
                    watched.state.begin(now, self.recheck).map(|dial| {
                        let token = watched.token;
                        watched.token = watched.token.wrapping_add(1);
                        watched.dialing = Some(token);
                        watched.dial = dial;
                        watched.last_dial = Some(now);
                        token
                    })
                }
            }
        };
        let Some(token) = started else {
            return self.answer(peer, None);
        };
        // Dropped however the future ends, so a dial nobody finished is given back.
        let dialing = Dialling {
            connections: self,
            token,
            epoch: epoch.clone(),
        };
        let outcome = Box::pin(self.try_peer(endpoint, record, epoch)).await;
        // A dial that lost the tie-break to a connection the pair already holds carried nothing.
        let Err(failure) = outcome else {
            self.fold(&dialing, |watched| watched.state.adopted());
            return self.answer(peer, None);
        };
        if self.adoption_failure(&dialing, &failure) {
            return self.answer(peer, Some(failure));
        }
        // Read before the recovery map is taken: the connection map is not held while the other is.
        let connected = self.live(peer).is_some();
        let now = self.runtime.now();
        self.fold(&dialing, |watched| {
            if connected {
                // The pair came up while this dial was being judged: nothing is counted against it.
                watched.state.adopted();
            } else if matches!(failure, ConnectFailure::Nowhere { .. }) {
                // Nowhere to dial is configuration, not a network state.
                if !matches!(watched.state, Recovery::Stopped { .. }) {
                    watched.state.stop(StopCause::Nowhere);
                }
            } else if matches!(failure, ConnectFailure::Carried) {
                // The beacon already carries this pair: a status, not a failed dial.
                watched.already_carried(now);
            } else {
                watched.failed(now, failure.clone(), self.recheck);
            }
        });
        // Nowhere is a stop only when it is configuration.
        if matches!(failure, ConnectFailure::Nowhere { .. }) {
            return self.state_and_reason(peer);
        }
        self.answer(peer, Some(failure))
    }

    /// Vouch the pair's record, then wait for its live connection, both within [`REACH_BUDGET`].
    /// Answers the traffic and the deadline the rest of the request shares.
    pub(crate) async fn reach_vouched(
        &self,
        endpoint: &Endpoint,
        now: Instant,
        epoch: &Epoch,
    ) -> Result<(Traffic, Instant), ReachFault> {
        let peer = epoch.peer();
        let deadline = now + REACH_BUDGET;
        match self.vouched(peer, now + REQUEST_RECORD_READ).await {
            Ok(_) => {}
            Err(Unvouched::Unusable(error)) => return Err(ReachFault::Unusable(error)),
            Err(Unvouched::Refused(refusal)) => return Err(ReachFault::Refused(refusal)),
        }
        match self.reach(endpoint, deadline, epoch).await {
            Ok(traffic) => Ok((traffic, deadline)),
            Err(unreached) => Err(match unreached.refusal() {
                Some(refusal) => ReachFault::Refused(refusal),
                None => ReachFault::NotReached,
            }),
        }
    }

    /// Wait for the pair's live connection, waking the keeper to dial once, bounded by `deadline`.
    pub(crate) async fn reach(
        &self,
        endpoint: &Endpoint,
        deadline: Instant,
        epoch: &Epoch,
    ) -> Result<Traffic, Unreached> {
        let peer = epoch.peer();
        let runtime = self.runtime.as_ref();
        let left = deadline.saturating_duration_since(runtime.now());
        let arrivals = self.arrival(peer);
        let mut asked = false;
        let traffic = timeout(runtime, left, async {
            loop {
                if epoch.stale() {
                    return Err(Unreached::Named(ConnectFailure::NotTrusted {
                        peer: *peer,
                        cause: NotTrustedCause::NoRecord,
                    }));
                }
                // Read before the traffic check: an adoption after this moment opens the gate past
                // `seen`, and one before it is already visible in the map.
                let seen = arrivals.generation();
                let Some(traffic) = self.traffic(peer) else {
                    if !asked {
                        self.wake_at(epoch);
                        asked = true;
                    }
                    let (state, failed) = self.ensure_at(endpoint, epoch).await;
                    // A live pair is the answer whatever the dial reported: `WrongPeer` describes
                    // an address that proved another key, not the connection the pair holds, and
                    // the pair may have come up just after `ensure` answered.
                    if let Some(traffic) = self.traffic(peer)
                        && self.is_live(peer, &traffic)
                    {
                        return Ok(traffic);
                    }
                    if let Some(failure) = failed
                        && !failure.is_record_fault()
                        && state != Recovery::Connected
                        && self.live(peer).is_none()
                    {
                        return Err(Unreached::Named(failure));
                    }
                    let wait = match state {
                        Recovery::Waiting { until, .. } | Recovery::Exhausted { until, .. } => {
                            until.saturating_duration_since(runtime.now())
                        }
                        _ => REQUEST_POLL,
                    };
                    either(sleep(runtime, wait), arrivals.wait_past(seen)).await;
                    continue;
                };
                if !self.is_live(peer, &traffic) {
                    either(sleep(runtime, REQUEST_POLL), arrivals.wait_past(seen)).await;
                    continue;
                }
                return Ok(traffic);
            }
        })
        .await;
        let Some(result) = traffic else {
            let (_, named) = self.state_and_reason(peer);
            return Err(match named {
                Some(failure) => Unreached::Named(failure),
                None => Unreached::Unprepared,
            });
        };
        result
    }

    /// Give a dial's claim back and fold its outcome into the policy, under one lock.
    fn fold(&self, dialing: &Dialling<'_>, change: impl FnOnce(&mut Watched)) {
        let now = self.runtime.now();
        self.adjust(now, &dialing.epoch, |watched| {
            if watched.dialing == Some(dialing.token) {
                watched.dialing = None;
            }
            change(watched);
        });
    }

    /// Fold an adoption refusal into the policy: a trust refusal stops the pair without counting a
    /// failed dial, and a failed record read was already folded into the episode by the read
    /// itself. Answers whether the failure was one.
    fn adoption_failure(&self, dialing: &Dialling<'_>, failure: &ConnectFailure) -> bool {
        match failure {
            ConnectFailure::NotTrusted { cause, .. } => {
                self.stop_refused(cause.clone(), Some(dialing), &dialing.epoch);
                true
            }
            ConnectFailure::Deferred { .. } | ConnectFailure::RecordUnreadable { .. } => {
                self.fold(dialing, |_| {});
                true
            }
            _ => false,
        }
    }

    /// The answer one call to the manager gives: the policy's state, and the failure this call has
    /// to report.
    fn answer(
        &self,
        peer: &PeerId,
        met: Option<ConnectFailure>,
    ) -> (Recovery, Option<ConnectFailure>) {
        if self.live(peer).is_some() {
            // The pair is up, so a network failure is not reported: it is the answer to a dial.
            let security =
                met.filter(|failure| matches!(failure, ConnectFailure::WrongPeer { .. }));
            return (Recovery::Connected, security);
        }
        let state = self.policy(peer);
        let failure = match &state {
            Recovery::Stopped { cause } => Some(cause.clone().failure(*peer)),
            _ => met,
        };
        (state, failure)
    }

    /// The pair's state, and the reason that state names for being down.
    pub(crate) fn state_and_reason(&self, peer: &PeerId) -> (Recovery, Option<ConnectFailure>) {
        let state = self.recovery(peer);
        let answer = state.down(*peer);
        (state, answer)
    }

    /// Wait out a record fault until `deadline`, one keeper round at a time.
    pub(crate) async fn deferral_pause(&self, deadline: Instant) {
        let round = deadline.saturating_duration_since(self.runtime.now());
        pause(self, round).await;
    }

    /// Watch one connection for a round: judge the peer's life and what the connection carried.
    async fn watch(&self, peer: &PeerId, connection: &Connection, watch: &Watch) {
        let now = self.runtime.now();
        let judged = watch.judged.load(Ordering::SeqCst);
        let settle = if judged {
            Duration::ZERO
        } else {
            Self::settle_left(watch, now)
        };
        // A peer that has not answered for the whole bound is gone, and this machine's own reader
        // said so.
        if self.vanished(watch, now) {
            connection.close(0u32.into(), VANISHED_CAUSE.as_bytes());
            if !watch.judged.swap(true, Ordering::SeqCst) {
                let now = self.runtime.now();
                // The silence is the same fact as a timeout, and it is judged the same way.
                if carried(connection, watch) {
                    self.adjust(now, &watch.epoch, |watched| watched.used(now));
                } else {
                    let failure = end_failure(*peer, connection, watch, VANISHED_CAUSE.to_owned());
                    self.adjust(now, &watch.epoch, |watched| {
                        watched.stall(now, failure, self.recheck);
                    });
                }
            }
            return;
        }
        if let Some(error) = connection.close_reason() {
            self.judge(peer, connection, watch, &error, settle);
            return;
        }
        let round = if settle.is_zero() {
            TRUST_POLL
        } else {
            settle.min(TRUST_POLL)
        };
        let Some(error) = timeout(&*self.runtime, round, connection.closed()).await else {
            // Still open, and nothing to judge yet: a connection that outlives the settle window is
            // paced as a stall.
            return;
        };
        self.judge(peer, connection, watch, &error, settle);
    }

    /// Fold one connection's death into the pair's recovery.
    fn judge(
        &self,
        peer: &PeerId,
        connection: &Connection,
        watch: &Watch,
        error: &ConnectionError,
        settle: Duration,
    ) {
        // Whoever judges first writes the outcome.
        if watch.judged.swap(true, Ordering::SeqCst) {
            return;
        }
        let now = self.runtime.now();
        let failure = || end_failure(*peer, connection, watch, close_cause(error));
        if carried(connection, watch) {
            // A tunnelled connection the beacon ended is worth naming even though the pair used it.
            let named = match watch.route {
                Route::Beacon => watch.end(),
                Route::Direct => None,
            };
            self.adjust(now, &watch.epoch, |watched| match named {
                Some(cause) => {
                    watched.dropped(now, ConnectFailure::TunnelEnded { peer: *peer, cause });
                }
                None => watched.used(now),
            });
        } else if matches!(error, ConnectionError::LocallyClosed)
            || (!settle.is_zero() && !matches!(error, ConnectionError::TimedOut))
        {
            // Counted even when the pair holds another connection by now: a dial that produced no
            // usable connection is one of the episode's.
            self.adjust(now, &watch.epoch, |watched| {
                watched.failed(now, failure(), self.recheck);
            });
        } else {
            self.adjust(now, &watch.epoch, |watched| {
                watched.stall(now, failure(), self.recheck);
            });
        }
    }

    /// How much of [`KEEPER_SETTLE`] is left for a connection adopted at `watch.adopted`.
    fn settle_left(watch: &Watch, now: Instant) -> Duration {
        KEEPER_SETTLE.saturating_sub(now.saturating_duration_since(watch.adopted))
    }

    /// Judge `connection` if it has closed and nobody has judged it yet.
    fn judge_dead(&self, peer: &PeerId, connection: &Connection, watch: &Watch) {
        if watch.judged.load(Ordering::SeqCst) {
            return;
        }
        let Some(error) = connection.close_reason() else {
            return;
        };
        let now = self.runtime.now();
        let settle = Self::settle_left(watch, now);
        self.judge(peer, connection, watch, &error, settle);
    }

    /// Fold a dial whose caller went away before anybody judged it into the policy.
    fn settle_stale(&self, peer: &PeerId) {
        // The recovery map is read and released before the connection map is taken.
        let keeper = {
            let retry = self.retry();
            match retry.get(peer) {
                Some(watched)
                    if watched.dialing.is_none()
                        && matches!(watched.state, Recovery::Dialling { .. }) =>
                {
                    watched.keepers > 0
                }
                _ => return,
            }
        };
        // One look at the connection map: a live connection means the dial is not over.
        let dead = {
            let pairs = self.pairs();
            match pairs.get(peer) {
                None => None,
                Some(live) => match live.connection.close_reason() {
                    None => return,
                    Some(_) => Some((live.connection.clone(), Arc::clone(&live.watch))),
                },
            }
        };
        if let Some((connection, watch)) = dead {
            self.judge_dead(peer, &connection, &watch);
        }
        // Whether or not there was a connection to judge, the pair was asked about.
        let now = self.runtime.now();
        let mut retry = self.retry();
        if let Some(watched) = retry.get_mut(peer)
            && watched.dialing.is_none()
            && matches!(watched.state, Recovery::Dialling { .. })
        {
            watched.touched = now;
            if keeper {
                watched.state.settled(now);
                watched.clamp(now);
            } else {
                watched.state = Recovery::Unwatched;
            }
        }
    }

    /// Fold one change into `peer`'s recovery bookkeeping, recording an entry for a pair that has
    /// none; stale work after a forget changes nothing.
    fn adjust(&self, now: Instant, epoch: &Epoch, change: impl FnOnce(&mut Watched)) {
        let mut retry = self.retry();
        if epoch.stale() {
            return;
        }
        let watched = retry
            .entry(*epoch.peer())
            .or_insert_with(|| Watched::unwatched(now));
        watched.touched = now;
        change(watched);
    }

    /// Drop the bookkeeping a pair that nothing has asked about for [`RECOVERY_FORGET`] leaves
    /// behind: what is kept is what is still live or still being acted on — an open connection, a
    /// keeper or a dial in flight. A closed connection is aged from its adoption, so one held
    /// longer than the window is dropped without its loss being judged, which leaves the pair more
    /// eager, never less.
    fn release(&self, now: Instant) {
        {
            let mut swept = self.swept.lock().expect("the sweep moment is not poisoned");
            if let Some(at) = *swept
                && now.saturating_duration_since(at) < RECOVERY_SWEEP
            {
                return;
            }
            *swept = Some(now);
        }
        {
            let mut pairs = self.pairs();
            pairs.retain(|_, live| {
                live.connection.close_reason().is_none()
                    || now.saturating_duration_since(live.watch.adopted) <= RECOVERY_FORGET
            });
        }
        let mut retry = self.retry();
        retry.retain(|_, watched| {
            watched.keepers > 0
                || watched.dialing.is_some()
                || now.saturating_duration_since(watched.touched) <= RECOVERY_FORGET
        });
    }

    /// Count `peer` as asked about, so a pair with a live runner keeps its episode.
    fn touch(&self, peer: &PeerId, now: Instant) {
        if let Some(watched) = self.retry().get_mut(peer) {
            watched.touched = now;
        }
    }

    /// Fold one change into `peer`'s recovery state alone, recording an entry for a pair that has
    /// none.
    fn transition(&self, epoch: &Epoch, change: impl FnOnce(&mut Recovery)) {
        self.adjust(self.runtime.now(), epoch, |watched| {
            change(&mut watched.state);
        });
    }

    /// Whether this machine has anywhere to dial `peer`: a configured beacon, or an address the
    /// record remembers that still passes the candidate filter.
    fn somewhere_to_dial(&self, record: Option<&PeerRecord>, endpoint: &Endpoint) -> bool {
        self.reachable(record, endpoint)
    }

    /// Whether this machine has anywhere to dial with `record` in hand: a configured beacon, or an
    /// address the record remembers that still passes the candidate filter.
    pub(crate) fn reachable(&self, record: Option<&PeerRecord>, endpoint: &Endpoint) -> bool {
        if self.beacon().is_some() {
            return true;
        }
        let declared = self.declared();
        let local = local_address(endpoint);
        record.is_some_and(|record| {
            accepted_addresses(record, &declared, local)
                .next()
                .is_some()
        })
    }

    /// The beacon this machine can reach, if it has one: the manager's own handle, or the one the
    /// presence was given.
    fn beacon(&self) -> Option<&Beacon> {
        self.beacon
            .as_ref()
            .or_else(|| self.presence.as_ref().map(|presence| presence.beacon()))
    }

    /// When a coordination payload last made the next dial due, for the rig's witness.
    pub(crate) fn rearmed_at(&self, peer: &PeerId) -> Option<Instant> {
        self.retry().get(peer).and_then(|watched| watched.rearmed)
    }

    /// The generation of the last coordination payload from `peer`, and zero when none arrived.
    fn coordination_generation(&self, peer: &PeerId) -> u64 {
        self.presence
            .as_ref()
            .and_then(|presence| presence.candidates(peer))
            .map_or(0, |(_, generation)| generation)
    }

    /// A coordination payload from `peer` asks for a punch: make the pair's next dial due, paced by
    /// `PUNCH_REARM`. A payload from a machine this one does not trust is not honoured.
    fn rearm(&self, epoch: &Epoch) {
        let peer = epoch.peer();
        if epoch.stale() {
            return;
        }
        let now = self.runtime.now();
        if self
            .retry()
            .get(peer)
            .and_then(|watched| watched.rearmed)
            .is_some_and(|rearmed| now.saturating_duration_since(rearmed) < PUNCH_REARM)
        {
            return;
        }
        // A payload from a machine this one does not trust is not honoured at all.
        if !matches!(self.standing(peer), RecordRead::Trusted(_)) {
            return;
        }
        // A dial nobody finished is settled first: the state a payload re-arms must not be one in
        // flight.
        self.settle_stale(peer);
        self.adjust(now, epoch, |watched| {
            watched.rearmed = Some(now);
            // Replaying coordination may bring a dial forward, but only inside the episode and
            // never inside the floor: a used-up episode keeps its slow re-check, so replay cannot
            // re-arm faster than recovery pacing, and a record fault keeps its own backoff.
            if watched.record_wait(now).is_none() {
                watched.state.hurry(now);
            }
            watched.clamp(now);
        });
    }

    /// Wait one round, or until a coordination payload from `peer` arrives, whichever is first.
    async fn pause_or_punch(&self, epoch: &Epoch, generation: u64, for_at_most: Duration) {
        let peer = epoch.peer();
        let Some(presence) = &self.presence else {
            pause(self, for_at_most).await;
            return;
        };
        let fresh = presence.wait_for_candidates(peer, generation, for_at_most);
        if let traverse::Either::Second(Some(_)) =
            traverse::race2(pause(self, for_at_most), fresh).await
        {
            self.rearm(epoch);
        }
    }

    /// The record that vouches for `peer`, asked of the one paced read and waited out until
    /// `reading` says otherwise: the record is read again when the policy's wait is over, and a
    /// request that meets the recorded fault answers it at `reading` without reading the record again.
    pub(crate) async fn vouched(
        &self,
        peer: &PeerId,
        reading: Instant,
    ) -> Result<PeerRecord, Unvouched> {
        loop {
            match self.standing(peer) {
                RecordRead::Trusted(record) => return Ok(record),
                RecordRead::Unusable(error) => return Err(Unvouched::Unusable(error)),
                RecordRead::Refused(cause) => {
                    return Err(Unvouched::Refused(crate::peer::refusal::from_not_trusted(
                        cause,
                    )));
                }
                RecordRead::Deferred(failure) => {
                    let Some((until, _)) = self.record_wait(peer) else {
                        // A stopped pair has no episode to back off in: its record is read on
                        // demand, and the recorded fault is the answer now.
                        return Err(Unvouched::Refused(crate::peer::refusal::from_connect(
                            failure,
                        )));
                    };
                    if self.runtime.now() >= reading {
                        return Err(Unvouched::Refused(crate::peer::refusal::from_connect(
                            failure,
                        )));
                    }
                    self.deferral_pause(reading.min(until)).await;
                }
            }
        }
    }

    /// Fold a deferrable record-read failure into the pair's recovery policy and name it: a
    /// record a person repairs is named as such, a fault of the moment stays momentary.
    fn record_failure(&self, error: &RecordError, epoch: &Epoch) -> ConnectFailure {
        let peer = epoch.peer();
        let failure = record_trouble_failure(
            *peer,
            &RecordTrouble::of(error),
            crate::peer::refusal::record_failure_id(error),
        );
        let now = self.runtime.now();
        // A peer with no record has nothing to pace here, and a forgotten pair must not be given
        // a fresh recovery entry by a late read failure.
        if self.store.present(peer) {
            self.adjust(now, epoch, |watched| {
                watched.record_fault(now, failure.clone(), self.recheck);
            });
        }
        failure
    }

    pub(crate) fn standing(&self, peer: &PeerId) -> RecordRead {
        let record = match self.record(peer) {
            Ok(record) => record,
            Err(RecordFault::Deferred(failure)) => return RecordRead::Deferred(failure),
            Err(RecordFault::Unusable(error)) => return RecordRead::Unusable(error),
        };
        let Some(record) = record else {
            return RecordRead::Refused(self.store.absent(peer).into());
        };
        match record.untrusted(&self.store.limits()) {
            None => RecordRead::Trusted(record),
            Some(untrusted) => RecordRead::Refused(untrusted.into()),
        }
    }

    /// Remember the address a completed handshake proved.
    fn note_address(&self, address: SocketAddr, epoch: &Epoch) {
        let _ = self.store.record_address(address, self.moment.now(), epoch);
    }

    /// Stop remembering every address this dial tried that answered with a key which is not the
    /// peer's.
    fn forget_wrong_keys(&self, tried: &[(SocketAddr, AddressError)], epoch: &Epoch) {
        let now = self.moment.now();
        for (address, error) in tried {
            if matches!(error, AddressError::WrongPeer { .. }) {
                let _ = self.store.forget_address(*address, now, epoch);
            }
        }
    }

    /// Start the manager's liveness reader, once per manager, and only when this machine has a
    /// keep-alive.
    fn start_liveness(&self) {
        if self.keep_alive.is_none() {
            return;
        }
        {
            let mut reader = self
                .reader
                .lock()
                .expect("the reader state is not poisoned");
            if reader.started {
                return;
            }
            reader.started = true;
        }
        let pairs = Arc::downgrade(&self.pairs);
        let reader = Arc::clone(&self.reader);
        let runtime = Arc::clone(&self.runtime);
        let polled = Arc::clone(&runtime);
        runtime.spawn(Box::pin(async move {
            loop {
                sleep(&*polled, LIVENESS_POLL).await;
                let Some(pairs) = pairs.upgrade() else {
                    return;
                };
                let now = polled.now();
                // The map is held only to take a copy: sampling happens outside it.
                let sampling: Vec<(Connection, Arc<Watch>)> = {
                    let pairs = pairs.lock().expect("the connection map is not poisoned");
                    pairs
                        .values()
                        .map(|live| (live.connection.clone(), Arc::clone(&live.watch)))
                        .collect()
                };
                for (connection, watch) in sampling {
                    watch
                        .life
                        .lock()
                        .expect("the life count is not poisoned")
                        .sample(&connection, now);
                }
                reader
                    .lock()
                    .expect("the reader state is not poisoned")
                    .pass = Some(now);
            }
        }));
    }

    /// This machine's own decision about the pair, as the exchange carries it: a fact when it has
    /// one.
    fn local_fact(&self, peer: &PeerId) -> Option<Fact> {
        self.store
            .get(peer)
            .and_then(|record| record.binding().map(|binding| binding.fact().clone()))
    }

    /// Keep the peer's fact as its claim. The connection's exchange frame is what the far side
    /// was told, so a change made here or while the exchange was in flight is settled by
    /// comparing the current projection with it.
    fn claim(&self, fact: &[u8], epoch: &Epoch) {
        if epoch.stale() {
            return;
        }
        let peer = epoch.peer();
        let _ = self.store.record_claim(fact, epoch);
        let Some(rights) = self.attached_rights() else {
            return;
        };
        self.settle_projection(&rights, rights.projection(peer), epoch);
    }

    /// Wake the peer runner when the current projection differs from what this connection's
    /// exchange frame told the far side. This settles a change made while no connection was live,
    /// and a change made during the exchange after a dialling side wrote its frame.
    fn settle_projection(&self, rights: &Rights, current: Option<Projection>, epoch: &Epoch) {
        let Some(current) = current else {
            return;
        };
        let peer = epoch.peer();
        let differs = {
            let pairs = self.pairs();
            let Some(live) = open(&pairs, peer) else {
                return;
            };
            let state = live
                .projection
                .lock()
                .expect("the projection is not poisoned");
            !state.last_sent.same_grants_as(&current)
        };
        if differs {
            rights.mark_changed(epoch);
        }
    }

    /// Close the pair's live connection so the keeper dials again.
    pub fn disconnect(&self, peer: &PeerId) -> bool {
        self.close_live(peer, |_| true)
    }

    /// Close the pair's live connection only when it is still the one the runner owned; a connection
    /// a request adopted after the runner stopped watching is left alone.
    pub(crate) fn disconnect_owned(&self, peer: &PeerId, owned: Option<&OwnedConnection>) -> bool {
        let Some(owned) = owned else {
            return false;
        };
        self.close_live(peer, |watch| Arc::ptr_eq(watch, &owned.0))
    }

    /// Close the pair's live connection only when it is the owned one or was adopted under `epoch`;
    /// a connection a later re-pair adopted under another epoch is left alone.
    pub(crate) fn disconnect_scoped(
        &self,
        peer: &PeerId,
        owned: Option<&OwnedConnection>,
        epoch: &Epoch,
    ) -> bool {
        self.close_live(peer, |watch| {
            owned.is_some_and(|owned| Arc::ptr_eq(watch, &owned.0)) || watch.epoch.same(epoch)
        })
    }

    fn close_live(&self, peer: &PeerId, matches: impl FnOnce(&Arc<Watch>) -> bool) -> bool {
        let pairs = self.pairs();
        // A connection that has already closed is not one there is to close.
        let Some(live) = open(&pairs, peer) else {
            return false;
        };
        if !matches(&live.watch) {
            return false;
        }
        live.connection.close(
            0u32.into(),
            Self::cause_or_neutral(&live.watch.epoch, RECONNECT_CAUSE.as_bytes()),
        );
        true
    }

    /// A close cause for a connection whose epoch is `epoch`: the ordinary cause, or the neutral
    /// ending cause once a forget overtook it, so the far side cannot tell forgetting from an
    /// ordinary loss.
    fn cause_or_neutral(epoch: &Epoch, cause: &'static [u8]) -> &'static [u8] {
        if epoch.stale() {
            CONNECTION_ENDED_CAUSE.as_bytes()
        } else {
            cause
        }
    }

    /// End every trace of `peer` in this manager: close and drop its live connection and tunnel,
    /// drop its arrival gate, recovery entry and trust-stop marker, and answer whether any existed.
    pub(crate) fn forget(&self, peer: &PeerId) -> bool {
        let mut found = false;
        {
            let mut pairs = self.pairs();
            if let Some(live) = pairs.remove(peer) {
                found = true;
                live.watch.judged.store(true, Ordering::SeqCst);
                if let Some(link) = &live.watch.link {
                    link.close(CONNECTION_ENDED_CAUSE);
                }
                if live.connection.close_reason().is_none() {
                    live.connection
                        .close(0u32.into(), CONNECTION_ENDED_CAUSE.as_bytes());
                }
            }
        }
        let gate = {
            let mut arrivals = self
                .arrivals
                .lock()
                .expect("the arrival gates are not poisoned");
            let gate = arrivals.remove(peer);
            if gate.is_some() {
                found = true;
            }
            gate
        };
        if let Some(gate) = gate {
            gate.open();
        }
        if self.retry().remove(peer).is_some() {
            found = true;
        }
        if self
            .trust_stops
            .lock()
            .expect("the trust stop map is not poisoned")
            .remove(peer)
            .is_some()
        {
            found = true;
        }
        found
    }

    /// Close every connection this manager holds, and every tunnel that carries one.
    pub(crate) fn close_all(&self) {
        for live in self.pairs().values() {
            if let Some(link) = &live.watch.link {
                link.close(CONNECTION_ENDED_CAUSE);
            }
            live.connection
                .close(0u32.into(), MACHINE_GONE_CAUSE.as_bytes());
        }
    }

    /// The product's news that this machine's network changed — a new address, a new external
    /// mapping, or both: it re-registers this machine at the beacon, drops the observed address it
    /// invalidated, and closes what is live so the keeper dials again. A pair stopped with nowhere
    /// to dial is re-evaluated: it re-opens when it has somewhere to dial again (a beacon or a
    /// usable address in the record) and stays stopped when it still has nowhere. A pair with a
    /// dial in flight only has `touched`, `stalls` and its stop check updated. A connection closed
    /// this way is marked judged first, so it is no strike.
    pub fn network_changed(&self, endpoint: &Endpoint) {
        if let Some(presence) = &self.presence {
            presence.renew();
        }
        // The connection map first and released before the recovery map is taken.
        {
            let pairs = self.pairs();
            for live in pairs.values() {
                live.watch.judged.store(true, Ordering::SeqCst);
                live.connection
                    .close(0u32.into(), NETWORK_CHANGED_CAUSE.as_bytes());
            }
        }
        let now = self.runtime.now();
        let stopped: Vec<PeerId> = {
            let retry = self.retry();
            retry
                .iter()
                .filter(|(_, watched)| {
                    matches!(
                        watched.state,
                        Recovery::Stopped {
                            cause: StopCause::Nowhere
                        }
                    )
                })
                .map(|(peer, _)| *peer)
                .collect()
        };
        let records: BTreeMap<PeerId, Option<PeerRecord>> = stopped
            .into_iter()
            .map(|peer| (peer, self.record(&peer).ok().flatten()))
            .collect();
        let mut retry = self.retry();
        for (peer, watched) in retry.iter_mut() {
            let reachable = records
                .get(peer)
                .is_some_and(|record| self.reachable(record.as_ref(), endpoint));
            watched.network_changed(now, reachable);
        }
    }

    /// Try one address and prove the handshake is the peer this machine asked for.
    async fn try_address(
        &self,
        endpoint: &Endpoint,
        address: SocketAddr,
        peer: &Fingerprint,
        budget: Duration,
    ) -> Result<Connection, AddressError> {
        let connecting = endpoint
            .connect(address, SERVER_NAME)
            .map_err(|error| AddressError::Open(error.to_string()))?;
        let connection = match timeout(&*self.runtime, budget, connecting).await {
            Some(Ok(connection)) => connection,
            Some(Err(error)) => return Err(AddressError::Handshake(error.to_string())),
            None => return Err(AddressError::TimedOut),
        };
        proved(&connection, peer)?;
        Ok(connection)
    }

    /// The agreed exchange role for a tunnelled connection and the tie-break preference in
    /// [`Self::adopt`]: the machine with the smaller fingerprint starts.
    fn preferred_starter(&self, peer: &PeerId) -> Started {
        if self.me < *peer {
            Started::Here
        } else {
            Started::There
        }
    }

    /// Keep one connection for the pair: the one the machine with the smaller fingerprint started
    /// is kept and the other is dropped, and a live direct connection always beats a tunnelled one.
    /// The record is read at the adoption moment: only a pair trusted then adopts, and a failed,
    /// unreadable or refused read closes the newcomer and answers [`ConnectFailure`] with no
    /// adoption transition, address or claim. A connection that closed before reaching here cannot
    /// take the pair: with no existing entry it answers `Ok(None)` and inserts nothing, and with
    /// one the closed newcomer is dropped.
    /// Decide whether the newcomer replaces the existing live connection; `None` when a same-starter
    /// tie-break could not be computed and both connections were closed.
    fn choose_newcomer(
        &self,
        existing: &Live,
        connection: &Connection,
        started_by: Started,
        carriage: &Carriage,
        preferred: Started,
        now: Instant,
    ) -> Option<bool> {
        let gone =
            existing.connection.close_reason().is_some() || self.vanished(&existing.watch, now);
        if gone {
            return Some(true);
        }
        if carriage.route != existing.watch.route {
            // A direct connection always replaces a tunnelled one, never the other way round.
            return Some(carriage.route == Route::Direct);
        }
        if started_by != existing.started_by {
            return Some(started_by == preferred);
        }
        if let Some(keep_new) = keep_new_of_same_starter(connection, &existing.connection) {
            return Some(keep_new);
        }
        existing
            .connection
            .close(0u32.into(), TIE_BREAK_CAUSE.as_bytes());
        connection.close(0u32.into(), TIE_BREAK_CAUSE.as_bytes());
        None
    }

    fn adopt(
        &self,
        peer: PeerId,
        connection: Connection,
        started_by: Started,
        carriage: Carriage,
        adoption: Adoption<'_>,
    ) -> Result<Option<(Connection, bool)>, ConnectFailure> {
        let Adoption {
            theirs,
            ours,
            epoch,
        } = adoption;
        self.start_liveness();
        let preferred = self.preferred_starter(&peer);
        // The record is read before the connection lock: `standing` may fold a failed read into
        // the recovery map and read the record. A trust stop bumps the pair's generation under the
        // connection lock, so a stop between the read and the insert makes the read repeat rather
        // than adopting after it.
        let mut pairs = loop {
            if epoch.stale() {
                connection.close(0u32.into(), CONNECTION_ENDED_CAUSE.as_bytes());
                return Err(forgotten(&peer));
            }
            let stops = self.trust_stop_generation(&peer);
            if let Err(failure) = self.standing(&peer).dialled(peer) {
                connection.close(
                    0u32.into(),
                    Self::cause_or_neutral(epoch, record_cause(&failure)),
                );
                return Err(failure);
            }
            let pairs = self.pairs();
            if self.trust_stop_generation(&peer) != stops {
                continue;
            }
            if epoch.stale() {
                drop(pairs);
                connection.close(0u32.into(), CONNECTION_ENDED_CAUSE.as_bytes());
                return Err(forgotten(&peer));
            }
            break pairs;
        };
        let now = self.runtime.now();
        let Some(existing) = pairs.remove(&peer) else {
            // The first connection is held to the same rule: one that died before adoption cannot
            // take the pair.
            if connection.close_reason().is_some() {
                return Ok(None);
            }
            let live = Live::new(
                connection,
                started_by,
                now,
                carriage,
                theirs,
                ours,
                epoch.clone(),
            );
            let answer = (live.connection.clone(), true);
            pairs.insert(peer, live);
            drop(pairs);
            self.arrived(&peer);
            return Ok(Some(answer));
        };
        // A connection that died before the keeper looked is judged here, before its entry is
        // replaced.
        self.judge_dead(&peer, &existing.connection, &existing.watch);
        let Some(keep_new) = self.choose_newcomer(
            &existing,
            &connection,
            started_by,
            &carriage,
            preferred,
            now,
        ) else {
            return Ok(None);
        };
        let keep_new = keep_new
            && (connection.close_reason().is_none()
                || existing.connection.close_reason().is_some());
        let newcomer = Live::new(
            connection,
            started_by,
            now,
            carriage,
            theirs,
            ours,
            epoch.clone(),
        );
        let (kept, dropped) = if keep_new {
            (newcomer, existing)
        } else {
            (existing, newcomer)
        };
        // A connection that has already closed keeps the reason it ended with.
        if dropped.connection.close_reason().is_none() {
            // Losing the tie-break is not a failed dial, and a keeper watching it is not to judge
            // it.
            dropped.watch.judged.store(true, Ordering::SeqCst);
            dropped
                .connection
                .close(0u32.into(), SUPERSEDED_CAUSE.as_bytes());
        }
        if kept.connection.close_reason().is_some() {
            return Ok(None);
        }
        let answer = (kept.connection.clone(), keep_new);
        pairs.insert(peer, kept);
        drop(pairs);
        if keep_new {
            self.arrived(&peer);
        }
        Ok(Some(answer))
    }

    fn pairs(&self) -> MutexGuard<'_, BTreeMap<PeerId, Live>> {
        self.pairs
            .lock()
            .expect("the connection map is not poisoned")
    }

    fn retry(&self) -> MutexGuard<'_, BTreeMap<PeerId, Watched>> {
        self.retry.lock().expect("the recovery map is not poisoned")
    }

    fn trust_stop_generation(&self, peer: &PeerId) -> u64 {
        self.trust_stops
            .lock()
            .expect("the trust stop map is not poisoned")
            .get(peer)
            .copied()
            .unwrap_or(0)
    }

    fn note_trust_stop(&self, peer: &PeerId) {
        let mut stops = self
            .trust_stops
            .lock()
            .expect("the trust stop map is not poisoned");
        let stop = stops.entry(*peer).or_insert(0);
        *stop = stop.wrapping_add(1);
    }
}

/// One pair's recovery state, and what the manager knows about the dials around it.
struct Watched {
    state: Recovery,
    dialing: Option<u64>,
    dial: u32,
    /// The token the next dial takes; it advances with every dial.
    token: u64,
    /// How many keepers are running for the pair; a wait nobody watches is not a retry.
    keepers: usize,
    /// When a stop's cause was last asked about; see [`Watched::stop_due`].
    checked: Option<Instant>,
    /// When a coordination payload last made the next dial due; see [`Connections::rearm`].
    rearmed: Option<Instant>,
    /// When the last dial began, so no reason to dial can start the next one sooner than
    /// `RECOVERY_FIRST_GAP` after it; an explicit network change clears it.
    last_dial: Option<Instant>,
    stalls: u32,
    /// The last refusal this pair met — by a dial, or by a tunnel the beacon ended — kept even when
    /// a connection comes up.
    last: Option<ConnectFailure>,
    /// When anything last asked about this pair; the entry is released after [`RECOVERY_FORGET`].
    touched: Instant,
}

impl Watched {
    fn unwatched(now: Instant) -> Self {
        Self {
            state: Recovery::Unwatched,
            dialing: None,
            dial: 0,
            token: 0,
            keepers: 0,
            checked: None,
            rearmed: None,
            last_dial: None,
            stalls: 0,
            last: None,
            touched: now,
        }
    }

    /// The earliest the next dial may begin: `RECOVERY_FIRST_GAP` after the last one began, or
    /// `now` when no dial is on record or the gap has passed.
    fn earliest(&self, now: Instant) -> Instant {
        self.last_dial
            .map_or(now, |at| (at + RECOVERY_FIRST_GAP).max(now))
    }

    /// A reason to dial cannot move the next dial earlier than the floor.
    fn clamp(&mut self, now: Instant) {
        let earliest = self.earliest(now);
        self.state.not_before(earliest);
    }

    /// The pair got use of its connection: the episode is over and the run of stalls with it.
    fn used(&mut self, now: Instant) {
        self.touched = now;
        self.state.settled(now);
        self.clamp(now);
        self.stalls = 0;
    }

    /// The pair used its connection and then lost it for a reason worth naming: the next dial is
    /// pulled forward to no sooner than the floor.
    fn dropped(&mut self, now: Instant, failure: ConnectFailure) {
        self.used(now);
        self.last = Some(failure);
    }

    /// A judged connection failure — a dial that produced no usable connection, or a connection
    /// that ended: the episode's own curve paces it and the run of stalls resets.
    fn failed(&mut self, now: Instant, failure: ConnectFailure, recheck: Duration) {
        self.judged(now, &failure);
        self.state.failed(now, failure, recheck);
    }

    /// What every judged failure records whatever it does to the episode: the pair was asked about.
    fn judged(&mut self, now: Instant, failure: &ConnectFailure) {
        self.touched = now;
        self.stalls = 0;
        self.last = Some(failure.clone());
    }

    /// A dial that met a status rather than a failure: the beacon already carries this pair.
    fn already_carried(&mut self, now: Instant) {
        self.touched = now;
        self.state.already_carried(now);
    }

    /// A record read that failed: paced like any other failure, so a fault that persists backs off
    /// with the episode and is retried at the sparse re-check. A fault met while a dial is in
    /// flight or a connection stands is folded into the episode beside it. A stop is a decision
    /// and a record does not move it, so a stopped pair has no episode to back off in: the library
    /// retries nothing for it, and its record is read on demand at the caller's cadence — the same
    /// read a healthy pair's projection makes.
    fn record_fault(&mut self, now: Instant, failure: ConnectFailure, recheck: Duration) {
        if matches!(self.state, Recovery::Stopped { .. }) {
            return;
        }
        self.judged(now, &failure);
        self.state.record_fault(now, failure, recheck);
    }

    /// The wait a failed record read earned while it lasts: the record is read again at `until`,
    /// and until then the recorded fault is the answer. The episode is the one wait: a record
    /// fault is folded into it, so a pair that is stopped or connected has none of its own.
    fn record_wait(&self, now: Instant) -> Option<(Instant, ConnectFailure)> {
        match &self.state {
            Recovery::Waiting {
                until,
                last: Some(failure),
                ..
            }
            | Recovery::Exhausted {
                until,
                last: Some(failure),
                ..
            } if failure.is_record_fault() && now < *until => Some((*until, failure.clone())),
            _ => None,
        }
    }

    /// A connection the pair did not get to use, ended by a timeout or after the settle window: the
    /// wait after it grows.
    fn stall(&mut self, now: Instant, failure: ConnectFailure, recheck: Duration) {
        self.touched = now;
        self.stalls = self.stalls.saturating_add(1);
        self.last = Some(failure.clone());
        self.state.stalled(now, self.stalls, failure, recheck);
    }

    /// The episode starts over because a keeper took its place, whether or not the pair had one
    /// before and whether or not a non-keeper dial is in flight. The recovery state restarts
    /// (clearing its own `last`), and the stall run and stop check reset. `Watched.last` is kept
    /// on purpose: it is the pair's last refusal, read by [`Connections::last_failure`].
    fn restart(&mut self, now: Instant) {
        self.touched = now;
        self.stalls = 0;
        self.state.restarted(now);
        self.clamp(now);
        self.checked = None;
    }

    /// A reason to dial again — a fresh address for the peer, a caller asking, a person's act —
    /// pulls a waiting or used-up episode's next dial forward, never closer than the floor. A
    /// record fault keeps its own backoff.
    fn wake(&mut self, now: Instant) {
        self.touched = now;
        self.stalls = 0;
        self.hurry(now);
    }

    /// Something wants the pair up now: the next dial is pulled forward, never closer than the
    /// floor, and a record fault keeps its own backoff.
    fn hurry(&mut self, now: Instant) {
        if self.record_wait(now).is_none() {
            self.state.hurry_exhausted(now);
        }
        self.clamp(now);
    }

    /// This machine's network moved: waiting and used-up episodes start over with the floor
    /// cleared, because the product knows the network changed, and a pair stopped with nowhere to
    /// dial re-opens only when `reachable` says it has somewhere to dial again.
    fn network_changed(&mut self, now: Instant, reachable: bool) {
        self.checked = None;
        self.stalls = 0;
        self.touched = now;
        self.last_dial = None;
        if self.dialing.is_none() {
            self.state.network_changed(now);
            if reachable {
                self.state.located(now);
            }
        }
    }

    /// What the policy says about the pair, with a dial in flight reported as dialling.
    fn report(&self) -> Recovery {
        // A claim means a dial is in flight: a pair that answers a wait while one is belongs to it.
        if self.dialing.is_some()
            && let Recovery::Waiting { last, .. } | Recovery::Exhausted { last, .. } = &self.state
        {
            return Recovery::Dialling {
                dial: self.dial,
                last: last.clone(),
            };
        }
        self.state.clone()
    }

    /// Whether a stopped pair's cause is due to be asked about again: at most once a round.
    fn stop_due(&mut self, now: Instant) -> bool {
        if let Some(checked) = self.checked
            && now.saturating_duration_since(checked) < TRUST_POLL
        {
            return false;
        }
        self.checked = Some(now);
        true
    }
}

/// One dial in flight, given back however its future ends.
struct Dialling<'a> {
    connections: &'a Connections,
    token: u64,
    epoch: Epoch,
}

impl Drop for Dialling<'_> {
    fn drop(&mut self) {
        if self.epoch.stale() {
            return;
        }
        let mut retry = self.connections.retry();
        if let Some(watched) = retry.get_mut(self.epoch.peer())
            && watched.dialing == Some(self.token)
        {
            watched.dialing = None;
        }
    }
}

/// Remember the connection the keeper is watching as the one the runner owns; a stale keeper does
/// not take ownership of a connection adopted after its forget.
fn note_owned(owned: &Mutex<Option<OwnedConnection>>, watch: &Arc<Watch>, epoch: &Epoch) {
    if epoch.stale() {
        return;
    }
    *owned
        .lock()
        .expect("the runner's connection cell is not poisoned") =
        Some(OwnedConnection(Arc::clone(watch)));
}

/// One keeper's hold on a pair: a state that says a dial is coming is one somebody will dial.
struct Kept<'a> {
    connections: &'a Connections,
    epoch: Epoch,
}

impl Kept<'_> {
    /// Take a keeper's place for `peer`, starting a fresh episode when no other keeper holds one.
    fn new<'a>(connections: &'a Connections, now: Instant, epoch: &Epoch) -> Option<Kept<'a>> {
        let peer = *epoch.peer();
        let mut retry = connections.retry();
        if epoch.stale() {
            return None;
        }
        let watched = retry.entry(peer).or_insert_with(|| Watched::unwatched(now));
        if watched.keepers == 0 {
            watched.restart(now);
        }
        watched.keepers = watched.keepers.saturating_add(1);
        Some(Kept {
            connections,
            epoch: epoch.clone(),
        })
    }
}

impl Drop for Kept<'_> {
    fn drop(&mut self) {
        let mut retry = self.connections.retry();
        if self.epoch.stale() {
            return;
        }
        if let Some(watched) = retry.get_mut(self.epoch.peer()) {
            watched.keepers = watched.keepers.saturating_sub(1);
        }
    }
}

/// The public key a completed handshake proved, if it proved one.
pub(crate) fn presented(connection: &Connection) -> Option<PublicKey> {
    let identity = connection.peer_identity()?;
    let certificates = identity.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    PublicKey::from_bytes(certificates.first()?.as_ref())
}

/// Check that a completed handshake proved the key this machine asked for. A connection that
/// presented another key is closed with [`NOT_THE_PEER`]; one that presented no identity answers
/// [`AddressError::NoIdentity`] without an explicit close.
pub(crate) fn proved(connection: &Connection, peer: &Fingerprint) -> Result<(), AddressError> {
    let Some(presented) = presented(connection) else {
        return Err(AddressError::NoIdentity);
    };
    let presented = presented.fingerprint();
    if presented != *peer {
        connection.close(0u32.into(), NOT_THE_PEER.as_bytes());
        return Err(AddressError::WrongPeer {
            expected: *peer,
            presented,
        });
    }
    Ok(())
}

/// What a connection that proved another machine's key is closed with.
const NOT_THE_PEER: &str = "not the peer this machine asked for";

/// Whether a connection carried anything the pair used: one QUIC datagram frame either way beyond
/// the manager's own binding exchange, or one QUIC stream frame beyond that and the layers' own
/// rounds.
fn carried(connection: &Connection, watch: &Watch) -> bool {
    if watch.taken.load(Ordering::SeqCst) > 0 {
        return true;
    }
    if watch.rounds.load(Ordering::SeqCst) > 0 {
        return false;
    }
    let quiet = *watch
        .quiet
        .lock()
        .expect("the round's frame mark is not poisoned");
    Frames::of(connection).beyond(watch.carried_from, quiet.unwrap_or_default())
}

/// What a connection is closed with when the record does not vouch for the pair: one text per
/// cause, and the same text wherever the manager closes.
fn cause_text(cause: &NotTrustedCause) -> &'static [u8] {
    match cause {
        NotTrustedCause::Withdrawn => TRUST_WITHDRAWN_CAUSE.as_bytes(),
        NotTrustedCause::Closed => b"the pair is closed on this machine until a person clears it",
        NotTrustedCause::NoRecord => b"not a paired peer",
        NotTrustedCause::Unreadable { .. } => UNREADABLE_CAUSE.as_bytes(),
    }
}

/// What ended a connection, in words a person reads; the class the keeper judges by is
/// [`Connections::judge`]'s.
fn close_cause(error: &ConnectionError) -> String {
    match error {
        ConnectionError::ApplicationClosed(_) | ConnectionError::ConnectionClosed(_) => {
            "the peer closed it".to_owned()
        }
        ConnectionError::TimedOut => "it timed out".to_owned(),
        ConnectionError::Reset => "the peer reset it".to_owned(),
        ConnectionError::TransportError(error) => format!("the link failed: {error}"),
        ConnectionError::LocallyClosed => "this machine closed it".to_owned(),
        ConnectionError::VersionMismatch => {
            "the peer speaks a QUIC packet version this machine does not".to_owned()
        }
        ConnectionError::CidsExhausted => "no connection id could be allocated".to_owned(),
    }
}

/// The answer a connection's loss names, by how it was carried.
fn end_failure(
    fingerprint: Fingerprint,
    connection: &Connection,
    watch: &Watch,
    cause: String,
) -> ConnectFailure {
    match watch.route {
        Route::Direct => ConnectFailure::Ended {
            peer: fingerprint,
            address: connection.remote_address(),
            cause,
        },
        Route::Beacon => ConnectFailure::TunnelEnded {
            peer: fingerprint,
            cause: watch.end().unwrap_or(cause),
        },
    }
}

/// Whether `new` should replace `old` when both were started by the same machine: the one whose TLS
/// exporter is smaller is kept.
fn keep_new_of_same_starter(new: &Connection, old: &Connection) -> Option<bool> {
    let value = |connection: &Connection| {
        let mut out = [0u8; 32];
        connection
            .export_keying_material(&mut out, TIE_BREAK_LABEL, b"")
            .ok()
            .map(|()| out)
    };
    Some(value(new)? < value(old)?)
}

/// What a failed same-starter tie-break closes both connections with.
const TIE_BREAK_CAUSE: &str = "the pair's tie-break could not be computed";

/// What the tie-break closes a connection it does not keep with.
const SUPERSEDED_CAUSE: &str = "superseded by the pair's tie-break";

/// What [`Connections::disconnect`] closes the pair's connection with.
const RECONNECT_CAUSE: &str = "the pair is reconnecting";

/// What a machine that goes away closes every connection it holds with.
pub(crate) const MACHINE_GONE_CAUSE: &str = "the machine stopped";

/// What a connection is closed with when a person withdrew this machine's trust in the pair.
const TRUST_WITHDRAWN_CAUSE: &str = "this machine's trust in the pair is withdrawn";

/// What a connection whose peer did not finish the opening exchange is closed with.
const UNFINISHED_CAUSE: &str = "the peer did not answer the opening exchange";

/// What a connection is closed with when this machine could not read the peer's record just now.
const DEFERRED_CAUSE: &str = "this machine could not read the peer's record just now";

/// What a connection is closed with when the peer's record is one this machine cannot read.
const UNREADABLE_CAUSE: &str = "the pair's record cannot be read on this machine";

/// What the keeper closes a connection with when the peer has stopped answering for this machine's
/// bound.
const VANISHED_CAUSE: &str = "the peer stopped answering";

/// What [`Connections::network_changed`] closes every live connection with.
const NETWORK_CHANGED_CAUSE: &str = "this machine's network changed";

/// What a tunnelled connection is closed with when the pair's own connection ended.
const CONNECTION_ENDED_CAUSE: &str = "the pair's connection ended";

/// The cause of a failed beacon leg, naming the addresses tried before it.
fn cause(tried: &[(SocketAddr, AddressError)], detail: &str) -> String {
    if tried.is_empty() {
        return detail.to_owned();
    }
    let mut text = String::new();
    for (address, error) in tried {
        // A handshake that completed answered, whatever came after it.
        let _ = match error {
            AddressError::Unfinished => {
                write!(
                    text,
                    "the address {address} completed a handshake and {error}; "
                )
            }
            _ => write!(text, "the address {address} did not answer ({error}); "),
        };
    }
    text.push_str(detail);
    text
}

/// One classification of a record fault for a dial: a record a person repairs or that can never
/// pass is named as unreadable, and a fault of the moment is deferred.
fn record_trouble_failure(
    peer: Fingerprint,
    trouble: &RecordTrouble,
    id: FailureId,
) -> ConnectFailure {
    match trouble.kind {
        RecordTroubleKind::TrustWithdrawn => ConnectFailure::NotTrusted {
            peer,
            cause: NotTrustedCause::Withdrawn,
        },
        RecordTroubleKind::NotPaired => ConnectFailure::NotTrusted {
            peer,
            cause: NotTrustedCause::NoRecord,
        },
        _ if trouble.needs_repair() => ConnectFailure::RecordUnreadable {
            peer,
            detail: trouble.detail.clone(),
            retry: trouble.retry,
            person_can_help: trouble.person_can_help,
            kind: trouble.kind,
            id: Box::new(id),
        },
        _ => ConnectFailure::Deferred {
            peer,
            detail: trouble.detail.clone(),
            retry: trouble.retry,
            id: Box::new(id),
        },
    }
}

/// The dial's answer for a beacon error.
fn beacon_failure(
    peer: Fingerprint,
    tried: &[(SocketAddr, AddressError)],
    error: &BeaconError,
) -> ConnectFailure {
    match error {
        BeaconError::Full => ConnectFailure::BeaconFull {
            peer,
            cause: cause(tried, &error.to_string()),
        },
        BeaconError::Record(error) => record_trouble_failure(
            peer,
            &RecordTrouble::of(error),
            crate::peer::refusal::record_failure_id(error),
        ),
        _ => ConnectFailure::BeaconUnreachable {
            peer,
            cause: cause(tried, &unreachable(error)),
        },
    }
}

/// The text for a beacon leg that failed, with the blocked-UDP clause added only where the error
/// names it.
fn unreachable(error: &BeaconError) -> String {
    let detail = error.to_string();
    match error {
        BeaconError::Unavailable => format!("{detail}; this network may block UDP"),
        _ => detail,
    }
}

/// One dial's own working state, handed down its stages.
struct Dialled {
    /// The epoch the dial started under; a forget makes every landing write stale.
    epoch: Epoch,
    /// Every address this dial failed at, in the order it tried them.
    tried: Vec<(SocketAddr, AddressError)>,
    /// Whether a handshake completed at any of them.
    completed: bool,
}

/// One read of the record, split the way a dial's stages use it.
struct Remembered {
    /// The addresses a handshake proved or a successful pairing reported within [`ADDRESS_FRESH`];
    /// without a beacon every accepted address is here, since there is no lookup to wait for.
    fresh: Vec<SocketAddr>,
    /// The ones recorded longer ago, dialled after the beacon's answer; always empty without a
    /// beacon.
    stale: Vec<SocketAddr>,
}

impl Remembered {
    /// What `record` says, split by the stage each address is dialled in, after the same filter
    /// every unproved candidate passes: a stored address that now fails it is dropped when read.
    fn of(
        record: &PeerRecord,
        has_beacon: bool,
        now: Timestamp,
        declared: &[SocketAddr],
        local: Option<SocketAddr>,
    ) -> Self {
        let accepted = accepted_addresses(record, declared, local);
        let (fresh, stale) = if has_beacon {
            accepted.partition(|address| {
                let at = record.moment_of(*address);
                now.unix_seconds().saturating_sub(at.unix_seconds()) < ADDRESS_FRESH.as_secs()
            })
        } else {
            (accepted.collect(), Vec::new())
        };
        Self { fresh, stale }
    }
}

/// The record's addresses that pass the candidate filter, in the order the record keeps them.
fn accepted_addresses<'a>(
    record: &'a PeerRecord,
    declared: &'a [SocketAddr],
    local: Option<SocketAddr>,
) -> impl Iterator<Item = SocketAddr> + 'a {
    record
        .addresses()
        .iter()
        .copied()
        .filter(move |address| traverse::acceptable(*address, declared, local))
}

/// The socket's own address, when it is one a peer could reach.
fn local_address(endpoint: &Endpoint) -> Option<SocketAddr> {
    endpoint
        .local_addr()
        .ok()
        .filter(|address| !address.ip().is_unspecified())
}

/// The refusal a punch answers when it has nothing to dial: the beacon had no address for the peer
/// or its answer failed this machine's filter, and the record had no acceptable address either.
fn nothing_to_dial(
    peer: &Fingerprint,
    tried: &[(SocketAddr, AddressError)],
    lookup: Option<SocketAddr>,
) -> ConnectFailure {
    let detail = if lookup.is_some() {
        "the beacon's address for the peer did not pass this machine's filter"
    } else {
        "the beacon has no address for the peer"
    };
    ConnectFailure::NoDirectPath {
        peer: *peer,
        candidates: tried.iter().map(|(address, _)| *address).collect(),
        cause: cause(tried, detail),
    }
}

/// The set a punch dials: the beacon's lookup answer first, then the peer's candidates, then the
/// record's stale addresses last, all through the candidate filter, so a dead address of this
/// machine's own or one a compromised beacon named cannot take a slot.
fn punch_set(
    observed: Option<SocketAddr>,
    theirs: Option<&Candidates>,
    stale: &[SocketAddr],
    declared: &[SocketAddr],
    local: Option<SocketAddr>,
) -> Vec<SocketAddr> {
    let accepted = observed
        .into_iter()
        .chain(theirs.into_iter().flat_map(Candidates::addresses).copied())
        .chain(stale.iter().copied())
        .filter(|candidate| traverse::acceptable(*candidate, declared, local));
    // The ceiling and the deduplication are [`Candidates`]'s.
    Candidates::new(accepted).addresses().to_vec()
}

/// The refusal a punch answers when every address of its set failed.
fn no_path(
    peer: &Fingerprint,
    tried: &[(SocketAddr, AddressError)],
    completed: bool,
    introduced: Option<&Result<(), BeaconError>>,
) -> ConnectFailure {
    ConnectFailure::NoDirectPath {
        peer: *peer,
        // The addresses are the refusal's own field, so the cause does not repeat them.
        candidates: tried.iter().map(|(address, _)| *address).collect(),
        cause: punch_cause(tried, completed, introduced),
    }
}

/// The wrong key one of this dial's addresses proved, if one did.
fn wrong_key(peer: &Fingerprint, tried: &[(SocketAddr, AddressError)]) -> Option<ConnectFailure> {
    tried.iter().find_map(|(address, error)| match error {
        AddressError::WrongPeer { presented, .. } => Some(ConnectFailure::WrongPeer {
            peer: *peer,
            presented: *presented,
            address: *address,
        }),
        _ => None,
    })
}

/// The sentence a punch that dialled its whole set and reached nothing ends its cause with.
fn punch_cause(
    tried: &[(SocketAddr, AddressError)],
    completed: bool,
    introduced: Option<&Result<(), BeaconError>>,
) -> String {
    // A handshake that completed and left no exchange answer is the sharpest fact of the three, and
    // it is named first.
    let mut text = if let Some((_, error)) = tried
        .iter()
        .find(|(_, error)| matches!(error, AddressError::Unfinished))
    {
        format!("an address completed a handshake and {error}")
    } else if completed {
        // A handshake completed and the pair kept nothing: the tie-break dropped it, or the far
        // side's accept closed it.
        "an address completed a handshake and the pair kept no connection".to_owned()
    } else if !tried.is_empty()
        && tried
            .iter()
            .all(|(_, error)| matches!(error, AddressError::TimedOut))
    {
        "this network may block UDP towards the peer; another network may work".to_owned()
    } else {
        // An address answered, with a handshake that failed or no key: the network is not what is
        // wrong.
        "the addresses did not complete a handshake with the peer".to_owned()
    };
    // `None` is a punch that sent no list at all — the beacon leg failed before one could go out.
    if let Some(Err(error)) = introduced {
        let _ = write!(text, "; the candidate list was not delivered ({error})");
    }
    text
}

/// Keep one address this dial tried, with the first fault it answered with.
fn note(tried: &mut Vec<(SocketAddr, AddressError)>, address: SocketAddr, error: AddressError) {
    let Some((_, known)) = tried.iter_mut().find(|(known, _)| *known == address) else {
        tried.push((address, error));
        return;
    };
    // A wrong key outranks an earlier fault from the same address.
    if matches!(error, AddressError::WrongPeer { .. })
        && !matches!(known, AddressError::WrongPeer { .. })
    {
        *known = error;
    }
}

/// Why one address did not become the pair's connection; never reported outward as-is.
#[derive(Clone, Debug)]
pub(crate) enum AddressError {
    Open(String),
    Handshake(String),
    TimedOut,
    /// A handshake completed and the peer did not answer the opening exchange.
    Unfinished,
    NoIdentity,
    WrongPeer {
        expected: Fingerprint,
        presented: Fingerprint,
    },
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open(error) => write!(f, "the connection could not be opened: {error}"),
            Self::Handshake(error) => write!(f, "handshake: {error}"),
            Self::TimedOut => f.write_str("no handshake within the dial's budget"),
            Self::Unfinished => f.write_str(UNFINISHED_CAUSE),
            Self::NoIdentity => f.write_str("the handshake proved no key"),
            Self::WrongPeer {
                expected,
                presented,
            } => write!(
                f,
                "the address presented {presented}, not the peer asked for ({expected})"
            ),
        }
    }
}
