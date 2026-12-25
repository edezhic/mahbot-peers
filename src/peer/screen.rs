//! A viewer asks, the watched machine clamps, and whole frames travel until one side ends the view.
//! The right "see the screen" is decided on the watched machine, in one order: authenticate,
//! the library's supply check (a capability with no supply is refused before the right is read),
//! right, the floor, then the capture supply's `available()` pre-flight and its per-peer and
//! per-view decision. Each view is its own handle with a library-minted [`ViewId`], up to 1024
//! live views per peer per direction.
//! Nothing is stored: a frame exists from the capture to the sink and nowhere else.
//! At most one frame is outstanding per view — the viewer's acknowledgement lets the next be
//! captured — and the cap is smaller than one stream's window, so a view never starves the pair's
//! other services. A dropped connection ends the view; it does not resume. Each live view reserves
//! its frame's cap in the peer's shared in-flight budget when it is admitted and releases it when
//! the view ends; a start the budget cannot admit is answered `TooManyStarts` with the shortest
//! retry wait.

mod wire;

pub(crate) use wire::REQUEST_MAGIC;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use quinn::{RecvStream, Runtime, SendStream, VarInt};

use crate::beacon::timeout;
use crate::hex;
use crate::identity::{Fingerprint, PeerId};
use crate::peer::access::{Pair, PersonName};
use crate::peer::audit::{Act, AuditLog, Entry};
use crate::peer::budget::{self, BUDGET_RETRY, Budget, Charge};
use crate::peer::connect::{Connections, TRUST_POLL, Traffic};
use crate::peer::moment::Moment;
use crate::peer::record::{RecordStore, Timestamp};
use crate::peer::refusal::Step;
use crate::peer::rights::{
    Admission, Floor, Recheck, RecheckOutcome, Rights, RightsError, StandingCache, Supplies,
};
use crate::peer::stream;
use crate::peer::wake::{Signal, cadence};
use crate::peer::window::Windows;
use crate::retry::Retry;

use wire::{Answer, End};

/// Smaller than one stream's window (`crate::net::MAX_STREAM_BYTES`), so a frame always fits the
/// credit a viewer that took the previous one has already shown.
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// A viewer asking for less is clamped up: a machine cannot capture faster, and one millisecond
/// would fail every capture.
pub const MIN_INTERVAL: Duration = Duration::from_millis(200);

/// Clamped down to this, which is what makes the stall bound's promise true: no view's pace is
/// slower.
pub const MAX_INTERVAL: Duration = Duration::from_secs(5);

/// A bound on *no progress*: a supply answering [`Captured::Waiting`] suspends it, because the
/// watched person is being asked.
pub const SCREEN_STALL: Duration = Duration::from_secs(60);

/// The viewer's own backstop, and only that: a watched machine that has frozen must not hold a
/// picture open for ever. A consent prompt longer than this is cut off.
pub const SCREEN_SILENCE: Duration = Duration::from_secs(600);

/// The whole start is bounded by it — the stream, the request and the answer.
pub const SCREEN_START_BUDGET: Duration = Duration::from_secs(15);

/// The most live views one peer may hold on one machine in one direction.
pub const MAX_VIEWS: usize = 1024;

/// How many views one peer may start on one machine in one `SCREEN_START_WINDOW`.
pub const MAX_SCREEN_STARTS: u32 = 1024;

/// The window [`MAX_SCREEN_STARTS`] is counted over, and the cap a throttle delay is clamped to: a
/// delay longer than the window it is measured in would hold a start back longer than the peer's
/// own limit.
pub const SCREEN_START_WINDOW: Duration = Duration::from_secs(60);

/// The margin past the viewer's own stall bound, so a viewer that gives up first is heard as its
/// own ending.
const SCREEN_GRACE: Duration = Duration::from_secs(5);

/// How long the viewer listens for an end word when a sink holds a frame or an acknowledgement
/// failed.
const SCREEN_POLL: Duration = Duration::from_millis(100);

/// Slower than a sink's retry: a supply producing a frame, or a person being asked, is not to be
/// asked ten times a second.
const SCREEN_ASK: Duration = Duration::from_secs(1);

/// The budget for a frame's header: past it a picture whose header wrote nothing is dropped, and
/// a header already begun ends the view as [`ViewOutcome::Unsent`].
const SCREEN_SEND: Duration = Duration::from_secs(1);

const SCREEN_WORD: Duration = Duration::from_secs(5);

/// For whoever reads a trace: a stop is not a frame, so a viewer says "this view is over" by
/// resetting the stream.
const SCREEN_RESET_CODE: u32 = 1;

// The gate's promise, the clamp's and the start's, checked where they are made: a frame fits one
// stream's window, and no pace is longer than the round the right is re-read on.
const _: () = assert!(MAX_FRAME_BYTES <= crate::net::MAX_STREAM_BYTES);
const _: () = assert!(
    2 * MAX_FRAME_BYTES + 2 * crate::net::MAX_STREAM_BYTES <= crate::net::MAX_BUFFERED_BYTES
);
const _: () = assert!(MAX_INTERVAL.as_secs() < SCREEN_STALL.as_secs());
const _: () = assert!(SCREEN_STALL.as_secs() < SCREEN_SILENCE.as_secs());
const _: () = assert!(MIN_INTERVAL.as_millis() < MAX_INTERVAL.as_millis());
const _: () = assert!(MAX_INTERVAL.as_millis() <= TRUST_POLL.as_millis());

/// One view's identity, minted when the watched machine admits the view and carried to the viewer
/// in its answer; the capture supply, the frame sink and the watcher all see it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ViewId([u8; 16]);

impl ViewId {
    fn mint() -> Option<Self> {
        let mut bytes = [0u8; 16];
        SystemRandom::new().fill(&mut bytes).ok()?;
        Some(Self(bytes))
    }

    #[must_use]
    pub(crate) const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for ViewId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex::write(f, &self.0)
    }
}

impl fmt::Debug for ViewId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// A viewer states what it will take; the watched machine holds it inside its own bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Want {
    bytes: usize,
    every: Duration,
}

impl Want {
    /// The most bytes one frame may have, and how often the viewer wants one.
    #[must_use]
    pub const fn new(bytes: usize, every: Duration) -> Self {
        Self { bytes, every }
    }

    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }

    #[must_use]
    pub const fn every(&self) -> Duration {
        self.every
    }

    /// At least one byte and no faster than the machine can capture.
    #[must_use]
    pub fn clamped(self) -> Self {
        Self::new(
            self.bytes.clamp(1, MAX_FRAME_BYTES),
            self.every.clamp(MIN_INTERVAL, MAX_INTERVAL),
        )
    }
}

/// What this machine can do about its screen right now, asked without prompting a person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Available {
    Ready,
    NoScreen,
    Locked,
    NotPermitted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Captured {
    Frame(Vec<u8>),
    NotNow,
    /// A person is being asked; the stall bound does not run while that is the state.
    Waiting,
    NoScreen,
    Locked,
    NotPermitted,
    Failed,
}

/// Where a view's frames come from: the product's capture supply, asked for one whole frame at a
/// time.
pub trait Capture: Send + Sync {
    fn available(&self) -> Available;

    /// The product's decision on a view start, asked with the peer asking and the view id the
    /// library minted, after the right and the floor and before the view is admitted. `false`
    /// accepts; a panic is caught and treated as a refusal.
    fn refuses(&self, _peer: &Fingerprint, _view: ViewId) -> bool {
        false
    }

    fn capture(&self, peer: &Fingerprint, view: ViewId, want: Want) -> Captured;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Taken {
    Accepted,
    /// Ask again rather than block: a sink that blocks the runtime would stall the pair's services.
    NotNow,
    Refused,
}

/// Where a view's frames land: the product's sink on the viewer's machine. Every call is caught,
/// and a panic is a refusal.
pub trait Frames: Send + Sync {
    fn take(&self, peer: &Fingerprint, view: ViewId, frame: &[u8]) -> Taken;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Direction {
    Watching,
    Watched,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Running {
    pub id: ViewId,
    pub peer: Fingerprint,
    pub direction: Direction,
    pub want: Want,
    pub frames: u64,
}

/// The product's surface on the watched machine: told when a view of this machine's screen starts
/// and ends.
/// A notice is not a decision: a panic in one must not take the pair's service down.
/// The two notices are not a matched pair: a view is listed in `running()` before `started` is
/// called for it, a view's state changes before its notice goes out, and `ended` names the view
/// that ended. When the notices disagree, believe `views().running()`.
pub trait Watcher: Send + Sync {
    fn started(&self, view: &Running);

    fn ended(&self, peer: &Fingerprint, view: ViewId);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ViewState {
    Running { frames: u64 },
    Ended { outcome: ViewOutcome },
}

impl ViewState {
    #[must_use]
    pub const fn is_over(&self) -> bool {
        matches!(self, Self::Ended { .. })
    }
}

/// A closed set, every cause its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ViewOutcome {
    Stopped,
    /// The pair's connection was gone, which outranks what the stream said.
    Dropped,
    PeerGone,
    /// This machine could not write on the view's stream.
    Unsent,
    Unreadable,
    Unanswered,
    /// The view ended and this layer cannot say which cause it was.
    Unknown,
    RightWithdrawn {
        at: Timestamp,
    },
    RightEnded {
        at: Timestamp,
    },
    Rebound,
    /// The record that allowed the view no longer supports it.
    PairGone,
    StoppedByWatch,
    CaptureFailed,
    NoPicture,
    ScreenLocked,
    ScreenGone,
    NotPermitted,
    Unauthorised {
        retry: Retry,
    },
    FrameIncomplete,
    /// The viewer's own sink refused a frame, or panicked.
    SinkRefused,
    SinkQuiet,
}

impl ViewOutcome {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::Dropped
            | Self::PeerGone
            | Self::Unsent
            | Self::Unanswered
            | Self::CaptureFailed
            | Self::NoPicture
            | Self::FrameIncomplete
            | Self::SinkQuiet => Retry::Now,
            Self::Unauthorised { retry } => *retry,
            Self::Unknown => Retry::Later,
            Self::ScreenGone
            | Self::Stopped
            | Self::Unreadable
            | Self::RightWithdrawn { .. }
            | Self::RightEnded { .. }
            | Self::Rebound
            | Self::PairGone
            | Self::StoppedByWatch
            | Self::ScreenLocked
            | Self::NotPermitted
            | Self::SinkRefused => Retry::Never,
        }
    }

    /// A pairing, a right, a layer decision and a record this machine will not use are a
    /// person's; the network, the moment and a product's own supply are not.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Stopped
            | Self::RightWithdrawn { .. }
            | Self::RightEnded { .. }
            | Self::Rebound
            | Self::PairGone
            | Self::StoppedByWatch
            | Self::ScreenLocked
            | Self::NotPermitted
            | Self::Unauthorised { .. } => true,
            Self::Dropped
            | Self::PeerGone
            | Self::Unsent
            | Self::Unreadable
            | Self::Unanswered
            | Self::Unknown
            | Self::CaptureFailed
            | Self::NoPicture
            | Self::ScreenGone
            | Self::FrameIncomplete
            | Self::SinkRefused
            | Self::SinkQuiet => false,
        }
    }
}

/// Why a view did not start.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewRefusal {
    NotConnected,
    NoSink,
    Refused {
        step: Step,
        retry: Retry,
    },
    /// The watched machine's product refused the view start; a person cannot mend it.
    RefusedByProduct,
    NoScreen,
    Locked,
    NotPermitted,
    TooManyStarts {
        /// The start window or the peer's in-flight budget is full. At least
        /// [`MIN_THROTTLE_WAIT`](crate::peer::MIN_THROTTLE_WAIT), at most the window.
        retry_after: Duration,
    },
    TooManyViews {
        limit: usize,
    },
    /// An audit entry the view needs could not be written, or the record is not decidable. A
    /// deferrable fault is not this answer: the request is left unanswered.
    Unauthorised {
        retry: Retry,
    },
    Failed,
    /// Nothing came back on a live connection within the start budget.
    Silent,
    Unreadable,
    /// The watched machine named a view id this machine already has live.
    DuplicateId,
}

impl fmt::Display for ViewRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotConnected => f.write_str("the pair has no live connection"),
            Self::NoSink => f.write_str("this machine has nowhere to put a frame"),
            Self::Refused { step, .. } => write!(f, "the watched machine refused at {step}"),
            Self::RefusedByProduct => f.write_str("the watched machine's product refused the view"),
            Self::NoScreen => f.write_str("the watched machine has no screen"),
            Self::Locked => f.write_str("the watched machine's screen is locked"),
            Self::NotPermitted => f.write_str("the watched machine may not capture"),
            Self::TooManyStarts { retry_after } => {
                write!(
                    f,
                    "too many views started or the in-flight budget is full; try again in {retry_after:?}"
                )
            }
            Self::TooManyViews { limit } => {
                write!(f, "this peer already holds {limit} live views")
            }
            Self::Unauthorised { .. } => f.write_str("the view could not be authorised"),
            Self::Failed => f.write_str("the watched machine's screen supply failed"),
            Self::Silent => f.write_str("nothing came back from the watched machine"),
            Self::Unreadable => f.write_str("the watched machine answered something unreadable"),
            Self::DuplicateId => {
                f.write_str("the watched machine named a view this machine has live")
            }
        }
    }
}

impl std::error::Error for ViewRefusal {}

/// One of this machine's outgoing views, as the product holds it. Dropping the handle does not
/// stop it.
#[derive(Clone)]
pub struct View {
    shared: Arc<Shared>,
}

impl fmt::Debug for View {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("View")
            .field("peer", &self.shared.peer)
            .field("want", &self.shared.want)
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}

impl View {
    #[must_use]
    pub fn id(&self) -> ViewId {
        self.shared.id
    }

    #[must_use]
    pub fn peer(&self) -> &Fingerprint {
        &self.shared.peer
    }

    #[must_use]
    pub fn applied(&self) -> Want {
        self.shared.want
    }

    #[must_use]
    pub fn state(&self) -> ViewState {
        self.shared.state()
    }

    /// A stop ends this view and nothing else: it does not touch the right. A frame already
    /// begun is finished, and one in flight may still arrive; the product discards it.
    pub fn stop(&self) {
        self.shared.stop();
        self.shared.finish(ViewOutcome::Stopped);
        self.shared.wake().raise();
    }
}

enum Side {
    Viewer,
    Watched { pair: Pair },
}

struct Shared {
    id: ViewId,
    peer: Fingerprint,
    side: Side,
    want: Want,
    frames: AtomicU64,
    stopping: AtomicBool,
    wake: Signal,
    state: Mutex<Option<ViewOutcome>>,
    charge: Mutex<Option<Charge>>,
}

impl Shared {
    /// Build a view; `want` must already be clamped, and `charge` reserves its frame in the
    /// peer's in-flight budget.
    fn new(id: ViewId, peer: Fingerprint, side: Side, want: Want, charge: Charge) -> Arc<Self> {
        Arc::new(Self {
            id,
            peer,
            side,
            want,
            frames: AtomicU64::new(0),
            stopping: AtomicBool::new(false),
            wake: Signal::default(),
            state: Mutex::new(None),
            charge: Mutex::new(Some(charge)),
        })
    }

    /// Release the view's reserved frame bytes when the task serving it ends.
    fn release_charge(&self) {
        drop(
            self.charge
                .lock()
                .expect("a view's charge is not poisoned")
                .take(),
        );
    }

    fn lock(&self) -> MutexGuard<'_, Option<ViewOutcome>> {
        self.state.lock().expect("a view's state is not poisoned")
    }

    fn direction(&self) -> Direction {
        match self.side {
            Side::Viewer => Direction::Watching,
            Side::Watched { .. } => Direction::Watched,
        }
    }

    fn state(&self) -> ViewState {
        match *self.lock() {
            None => ViewState::Running {
                frames: self.frames.load(Ordering::SeqCst),
            },
            Some(outcome) => ViewState::Ended { outcome },
        }
    }

    fn running(&self) -> Running {
        Running {
            id: self.id,
            peer: self.peer,
            direction: self.direction(),
            want: self.want,
            frames: self.frames.load(Ordering::SeqCst),
        }
    }

    fn count(&self) {
        self.frames.fetch_add(1, Ordering::SeqCst);
    }

    /// Ask the view to stop, answering whether this is the call that asked first.
    fn stop(&self) -> bool {
        !self.stopping.swap(true, Ordering::SeqCst)
    }

    fn stopped(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    fn wake(&self) -> &Signal {
        &self.wake
    }

    fn finish(&self, outcome: ViewOutcome) -> bool {
        let mut state = self.lock();
        if state.is_none() {
            *state = Some(outcome);
            drop(state);
            self.release_charge();
            true
        } else {
            false
        }
    }
}

enum Ending {
    Word(End),
    Unsent,
    Silence,
}

struct Claimed {
    answer: Answer,
    view: Option<(Arc<Shared>, Arc<dyn Capture>)>,
}

impl Claimed {
    fn refused(answer: Answer) -> Self {
        Self { answer, view: None }
    }
}

/// The live views and the places reserved while a view is being decided. A place is reserved
/// under the same lock that counts live views, so concurrent starts cannot pass the ceiling.
#[derive(Default)]
struct ViewTable {
    live: BTreeMap<ViewId, Arc<Shared>>,
    pending: BTreeMap<(PeerId, Direction), usize>,
    pending_ids: BTreeSet<ViewId>,
    driving: bool,
}

impl ViewTable {
    fn at_ceiling(&self, peer: PeerId, direction: Direction) -> bool {
        let live = self
            .live
            .values()
            .filter(|shared| {
                shared.peer == peer && shared.direction() == direction && !shared.state().is_over()
            })
            .count();
        let pending = self.pending.get(&(peer, direction)).copied().unwrap_or(0);
        live + pending >= MAX_VIEWS
    }

    fn reserve(&mut self, peer: PeerId, direction: Direction) -> bool {
        if self.at_ceiling(peer, direction) {
            return false;
        }
        *self.pending.entry((peer, direction)).or_insert(0) += 1;
        true
    }

    fn release(&mut self, key: (PeerId, Direction)) {
        let Some(count) = self.pending.get_mut(&key) else {
            return;
        };
        *count -= 1;
        if *count == 0 {
            self.pending.remove(&key);
        }
    }

    /// Hold `id` for a watched view while its audit row is written; leaves no mark when it
    /// answers false.
    fn hold_id(&mut self, id: ViewId) -> bool {
        !self.live.contains_key(&id) && self.pending_ids.insert(id)
    }

    fn release_id(&mut self, id: ViewId) {
        self.pending_ids.remove(&id);
    }

    fn release_claim(&mut self, id: ViewId, key: (PeerId, Direction)) {
        self.release_id(id);
        self.release(key);
    }

    /// Give a viewer's reserved place to `shared` if its id is still free.
    fn commit_reserved(&mut self, shared: Arc<Shared>) -> bool {
        if self.live.contains_key(&shared.id) || self.pending_ids.contains(&shared.id) {
            return false;
        }
        self.release((shared.peer, shared.direction()));
        self.live.insert(shared.id, shared);
        true
    }

    /// Give a watched view its held id and place, releasing the reservation. The id was held by
    /// [`Self::hold_id`], so no other view can own it.
    fn commit_held(&mut self, shared: Arc<Shared>) {
        let held = self.pending_ids.remove(&shared.id);
        debug_assert!(held, "a watched view commits only an id it holds");
        debug_assert!(!self.live.contains_key(&shared.id));
        self.release((shared.peer, shared.direction()));
        self.live.insert(shared.id, shared);
    }
}

/// A viewer's reserved place, given back unless committed.
struct Reservation {
    views: Arc<Views>,
    key: (PeerId, Direction),
    armed: bool,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.armed {
            self.views.table().release(self.key);
        }
    }
}

enum Wrote {
    Whole,
    Nothing,
    Partial,
    Broken,
}

enum Raced<T> {
    Signal,
    Done(T),
    Late,
}

/// Why a read of a view's stream produced none of the bytes it was asked for.
#[derive(Clone, Copy)]
enum Unread {
    Stopped,
    Ended { begun: bool },
    Late { begun: bool },
    Unreadable,
}

impl Unread {
    /// The same bytes never name two causes, wherever they are read.
    fn outcome(self, traffic: &Traffic) -> ViewOutcome {
        match self {
            Self::Stopped => ViewOutcome::Stopped,
            Self::Ended { begun: false } => unless_closed(traffic, ViewOutcome::PeerGone),
            Self::Late { begun: false } => unless_closed(traffic, ViewOutcome::Unanswered),
            Self::Ended { begun: true } | Self::Late { begun: true } => {
                ViewOutcome::FrameIncomplete
            }
            Self::Unreadable => ViewOutcome::Unreadable,
        }
    }
}

enum Carried {
    Picture(Vec<u8>),
    End(End),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Awaiting {
    /// The viewer's acknowledgement: a `1` byte ends the wait, anything else is a pace.
    Ack,
    /// A pace, or a person being asked: a byte this build does not expect is ignored.
    Pace,
}

/// One view's registration, given back when the task that serves it goes away.
struct Place {
    views: Arc<Views>,
    shared: Arc<Shared>,
    /// Set before the guard drops, so a task that ends without a cause is named.
    outcome: Option<ViewOutcome>,
}

impl Drop for Place {
    fn drop(&mut self) {
        // A task that ends without a cause of its own is one this layer cannot name.
        let outcome = self.outcome.unwrap_or(ViewOutcome::Unknown);
        self.views.conclude(&self.shared, outcome);
        self.views.forget(&self.shared);
    }
}

/// The screen layer: the viewer's starts and the watched machine's service, each view its own
/// handle.
pub struct Views {
    pub(crate) rights: Rights,
    floor: Arc<dyn Floor>,
    moment: Arc<dyn Moment>,
    capture: Option<Arc<dyn Capture>>,
    frames: Option<Arc<dyn Frames>>,
    watcher: Option<Arc<dyn Watcher>>,
    runtime: Arc<dyn Runtime>,
    table: Mutex<ViewTable>,
    /// The start limit, one window per peer, in memory only.
    windows: Windows,
    /// The bytes this peer holds in flight across every service, shared with the other layers.
    budget: Arc<Budget>,
}

impl fmt::Debug for Views {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Views")
            .field("capture", &self.capture.is_some())
            .field("frames", &self.frames.is_some())
            .field("running", &self.running())
            .finish_non_exhaustive()
    }
}

/// `live`, unless the pair's connection is gone.
fn unless_closed(traffic: &Traffic, live: ViewOutcome) -> ViewOutcome {
    if closed(traffic) {
        ViewOutcome::Dropped
    } else {
        live
    }
}

/// The ending a watched view's state already names, if any.
fn ended(shared: &Shared) -> Option<Ending> {
    match shared.state() {
        ViewState::Running { .. } => None,
        ViewState::Ended { outcome } => Some(match outcome {
            ViewOutcome::RightWithdrawn { at } => Ending::Word(End::RightWithdrawn { at }),
            ViewOutcome::RightEnded { at } => Ending::Word(End::RightEnded { at }),
            ViewOutcome::Rebound => Ending::Word(End::Rebound),
            ViewOutcome::PairGone => Ending::Word(End::PairGone),
            ViewOutcome::StoppedByWatch => Ending::Word(End::StoppedByWatch),
            ViewOutcome::Unauthorised { retry } => Ending::Word(End::Unauthorised { retry }),
            _ => Ending::Silence,
        }),
    }
}

/// Whether the pair's connection is gone.
fn closed(traffic: &Traffic) -> bool {
    traffic.connection().close_reason().is_some()
}

impl Views {
    /// Build the layer over the records and the log the decision reads, and the product's capture.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "one supply per product surface, named at the one call site that wires them"
    )]
    pub(crate) fn open(
        records: RecordStore,
        audit: AuditLog,
        floor: Arc<dyn Floor>,
        moment: Arc<dyn Moment>,
        capture: Option<Arc<dyn Capture>>,
        frames: Option<Arc<dyn Frames>>,
        watcher: Option<Arc<dyn Watcher>>,
        runtime: Arc<dyn Runtime>,
        budget: Arc<Budget>,
    ) -> Self {
        Self {
            // The capture this layer was handed is what serves "see the screen"; a machine
            // with none refuses at the floor.
            rights: Rights::new(
                records,
                audit,
                Supplies {
                    see_screen: capture.is_some(),
                    ..Supplies::NONE
                },
                Arc::clone(&moment),
            ),
            floor,
            moment,
            capture,
            frames,
            watcher,
            runtime,
            table: Mutex::new(ViewTable::default()),
            windows: Windows::new(),
            budget,
        }
    }

    /// Every view this machine runs now, in either direction.
    #[must_use]
    pub fn running(&self) -> Vec<Running> {
        self.table()
            .live
            .values()
            .filter(|shared| !shared.state().is_over())
            .map(|shared| shared.running())
            .collect()
    }

    /// Fill one live view without a stream; the ceiling witness uses it to reach the bound.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn seed_live_view(
        &self,
        peer: PeerId,
        direction: Direction,
        pair: Option<&Pair>,
        want: Want,
    ) -> Option<ViewId> {
        let mut table = self.table();
        if table.at_ceiling(peer, direction) {
            return None;
        }
        let want = want.clamped();
        let way = match direction {
            Direction::Watching => budget::Direction::Outbound,
            Direction::Watched => budget::Direction::Inbound,
        };
        let charge = self.budget.charge(&peer, way, want.bytes())?;
        loop {
            let id = ViewId::mint()?;
            if table.live.contains_key(&id) || table.pending_ids.contains(&id) {
                continue;
            }
            let side = match direction {
                Direction::Watching => Side::Viewer,
                Direction::Watched => Side::Watched {
                    pair: pair?.clone(),
                },
            };
            let shared = Shared::new(id, peer, side, want, charge);
            table.live.insert(id, shared);
            return Some(id);
        }
    }

    /// Forget every view and pending reservation; the ceiling witness uses it to reset between the
    /// two directions.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn clear_live_views(&self) {
        let mut table = self.table();
        table.live.clear();
        table.pending.clear();
        table.pending_ids.clear();
    }

    /// Stop the view of this machine's screen that `peer` runs under `view`. A stop ends that
    /// view and nothing else: the right stays, and the pair keeps it.
    #[must_use]
    pub fn stop(&self, peer: &Fingerprint, view: ViewId, by: PersonName) -> bool {
        let (shared, pair) = {
            let table = self.table();
            let Some(shared) = table.live.get(&view) else {
                return false;
            };
            if shared.peer != *peer || shared.state().is_over() {
                return false;
            }
            let Side::Watched { pair } = &shared.side else {
                return false;
            };
            (Arc::clone(shared), pair.clone())
        };
        let first = shared.stop();
        self.conclude(&shared, ViewOutcome::StoppedByWatch);
        shared.wake().raise();
        if first {
            let _ = self.rights.audit().append(&Entry {
                at: self.moment.now(),
                act: Act::ScreenStopped { pair, by },
            });
        }
        true
    }

    /// Start one view of `peer`'s screen and answer the handle that reads it. A request with no
    /// live connection fails at once.
    pub(crate) async fn start(
        self: &Arc<Self>,
        connections: &Arc<Connections>,
        peer: &Fingerprint,
        want: Want,
    ) -> Result<View, ViewRefusal> {
        let Some(frames) = self.frames.clone() else {
            return Err(ViewRefusal::NoSink);
        };
        let Some(traffic) = connections.traffic(peer) else {
            return Err(ViewRefusal::NotConnected);
        };
        let key = (*peer, Direction::Watching);
        if !self.table().reserve(*peer, Direction::Watching) {
            return Err(ViewRefusal::TooManyViews { limit: MAX_VIEWS });
        }
        let mut reservation = Reservation {
            views: Arc::clone(self),
            key,
            armed: true,
        };
        let asked = want.clamped();
        let Some(mut charge) = self
            .budget
            .charge(peer, budget::Direction::Outbound, asked.bytes())
        else {
            return Err(ViewRefusal::TooManyStarts {
                retry_after: BUDGET_RETRY,
            });
        };
        let (applied, id, send, recv) = self.ask(&traffic, asked).await?;
        charge.resize(applied.bytes());
        let shared = Shared::new(id, *peer, Side::Viewer, applied, charge);
        if !self.table().commit_reserved(Arc::clone(&shared)) {
            return Err(ViewRefusal::DuplicateId);
        }
        reservation.armed = false;
        let view = View {
            shared: Arc::clone(&shared),
        };
        let this = Arc::clone(self);
        self.runtime.spawn(Box::pin(async move {
            let mut place = Place {
                views: Arc::clone(&this),
                shared: Arc::clone(&shared),
                outcome: None,
            };
            place.outcome = Some(
                this.read_frames(&traffic, send, recv, &shared, &*frames)
                    .await,
            );
        }));
        Ok(view)
    }

    /// Ask the watched machine for a view on the pair's connection, and answer its answer.
    async fn ask(
        &self,
        traffic: &Traffic,
        asked: Want,
    ) -> Result<(Want, ViewId, SendStream, RecvStream), ViewRefusal> {
        let connection = traffic.connection().clone();
        let runtime = Arc::clone(&self.runtime);
        let deadline = self.runtime.now() + SCREEN_START_BUDGET;
        let left = || deadline.saturating_duration_since(self.runtime.now());
        let unanswered = |live: ViewRefusal| {
            if closed(traffic) {
                ViewRefusal::NotConnected
            } else {
                live
            }
        };
        let Some(opened) = timeout(&*runtime, left(), connection.open_bi()).await else {
            return Err(unanswered(ViewRefusal::Silent));
        };
        let (mut send, mut recv) = opened.map_err(|_| unanswered(ViewRefusal::Silent))?;
        let request = wire::encode_request(asked);
        if !stream::write_whole(&*runtime, &mut send, &request, left()).await {
            return Err(unanswered(ViewRefusal::Silent));
        }
        let body = self
            .read_frame(
                &mut recv,
                wire::ANSWER_MAGIC,
                Vec::new(),
                wire::FRAME_CAP,
                left(),
                None,
            )
            .await
            .map_err(|unread| match unread {
                Unread::Unreadable
                | Unread::Ended { begun: true }
                | Unread::Late { begun: true } => ViewRefusal::Unreadable,
                Unread::Stopped
                | Unread::Ended { begun: false }
                | Unread::Late { begun: false } => unanswered(ViewRefusal::Silent),
            })?;
        let Some(answer) = wire::decode_answer(&body) else {
            return Err(ViewRefusal::Unreadable);
        };
        Ok(match answer {
            // The watched machine may claim any clamp; this machine holds it to its own bounds.
            Answer::Allowed { want, view } => (
                Want::new(
                    want.bytes().min(asked.bytes()),
                    want.every().max(asked.every()),
                )
                .clamped(),
                view,
                send,
                recv,
            ),
            Answer::Refused { step, retry } => {
                return Err(ViewRefusal::Refused { step, retry });
            }
            Answer::RefusedByProduct => return Err(ViewRefusal::RefusedByProduct),
            Answer::NoScreen => return Err(ViewRefusal::NoScreen),
            Answer::Locked => return Err(ViewRefusal::Locked),
            Answer::NotPermitted => return Err(ViewRefusal::NotPermitted),
            Answer::TooManyStarts { retry_after } => {
                return Err(ViewRefusal::TooManyStarts { retry_after });
            }
            Answer::TooManyViews => {
                return Err(ViewRefusal::TooManyViews { limit: MAX_VIEWS });
            }
            Answer::Unauthorised { retry } => {
                return Err(ViewRefusal::Unauthorised { retry });
            }
            Answer::Unreadable => return Err(ViewRefusal::Unreadable),
            Answer::Failed => return Err(ViewRefusal::Failed),
        })
    }

    /// Serve one peer's request for this machine's screen, until the view ends.
    pub(crate) async fn receive(
        self: &Arc<Self>,
        peer: PeerId,
        traffic: Traffic,
        mut send: SendStream,
        mut recv: RecvStream,
        prefix: Vec<u8>,
    ) -> Result<(), RightsError> {
        // Counted at the request's first bytes, before the rest is read, so a peer cannot force the
        // record. The live-view ceiling takes precedence over the window, and a ceiling refusal
        // still spends the window token like any other start.
        let now = self.moment.now();
        let retry_after = self
            .windows
            .admit(&peer, now, SCREEN_START_WINDOW, MAX_SCREEN_STARTS);
        if self.table().at_ceiling(peer, Direction::Watched) {
            self.reply(send, &Answer::TooManyViews).await;
            return Ok(());
        }
        if let Some(retry_after) = retry_after {
            self.reply(send, &Answer::TooManyStarts { retry_after })
                .await;
            return Ok(());
        }
        let request = match self
            .read_frame(
                &mut recv,
                wire::REQUEST_MAGIC,
                prefix,
                wire::FRAME_CAP,
                SCREEN_START_BUDGET,
                None,
            )
            .await
        {
            Ok(bytes) => bytes,
            Err(Unread::Unreadable) => {
                self.reply(send, &Answer::Unreadable).await;
                return Ok(());
            }
            Err(Unread::Stopped | Unread::Ended { .. } | Unread::Late { .. }) => return Ok(()),
        };
        let Some(want) = wire::decode_request(&request) else {
            self.reply(send, &Answer::Unreadable).await;
            return Ok(());
        };
        // The decision is stamped when it is made, not when the request began arriving.
        let Claimed { answer, view } = self.claim(peer, want, self.moment.now())?;
        let Some((shared, capture)) = view else {
            self.reply(send, &answer).await;
            return Ok(());
        };
        self.ensure_driver();
        let mut place = Place {
            views: Arc::clone(self),
            shared: Arc::clone(&shared),
            outcome: None,
        };
        // The person is told the view started before the viewer is told it was allowed.
        self.announce(|watcher| watcher.started(&shared.running()));
        // The answer is written without finishing the stream: the frames and the end follow.
        if !stream::write_whole(
            &*self.runtime,
            &mut send,
            &wire::encode_answer(&answer),
            SCREEN_WORD,
        )
        .await
        {
            place.outcome = Some(ViewOutcome::Unsent);
            return Ok(());
        }
        match self
            .serve(&peer, &traffic, &shared, &*capture, &mut send, &mut recv)
            .await
        {
            Ending::Word(end) => {
                // The view ends, and its person is told, before the viewer is told why.
                place.outcome = Some(end.clone().into());
                drop(place);
                let _ = stream::write_whole(
                    &*self.runtime,
                    &mut send,
                    &wire::encode_end(&end),
                    SCREEN_WORD,
                )
                .await;
            }
            Ending::Unsent => place.outcome = Some(ViewOutcome::Unsent),
            Ending::Silence => {}
        }
        let _ = send.finish();
        Ok(())
    }

    /// Tell the watched machine's person that a view of its screen started or ended.
    fn announce(&self, tell: impl FnOnce(&dyn Watcher)) {
        if let Some(watcher) = &self.watcher {
            // A product's notice is not a decision: a panic in it must not take the service down.
            stream::caught(|| tell(watcher.as_ref()), ());
        }
    }

    /// End the view with `outcome`, unless something else ended it first, and answer whether this
    /// call ended it.
    fn conclude(&self, shared: &Shared, outcome: ViewOutcome) -> bool {
        if !shared.finish(outcome) {
            return false;
        }
        if matches!(shared.side, Side::Watched { .. }) {
            self.announce(|watcher| watcher.ended(&shared.peer, shared.id));
        }
        true
    }

    /// Decide one request, and register the view when it is allowed.
    #[expect(
        clippy::too_many_lines,
        reason = "the single admission path for a view: every refusal answers and returns"
    )]
    fn claim(&self, peer: PeerId, want: Want, now: Timestamp) -> Result<Claimed, RightsError> {
        let admission = match self.rights.may_show_screen(&peer, &*self.floor, now) {
            Ok(admission) => admission,
            Err(error) if error.deferrable() => return Err(error),
            Err(error) => {
                return Ok(Claimed::refused(Answer::Unauthorised {
                    retry: error.retry(),
                }));
            }
        };
        let (pair, right) = match admission {
            Admission::Allowed { pair, right, .. } => (pair, right),
            Admission::Refused(refusal) => {
                return Ok(Claimed::refused(Answer::Refused {
                    step: refusal.wire_step(),
                    retry: refusal.retry(),
                }));
            }
            Admission::Unbound => {
                return Ok(Claimed::refused(Answer::Refused {
                    step: Step::Authenticate,
                    retry: Retry::Later,
                }));
            }
        };
        let capture = self
            .capture
            .clone()
            .expect("a view is allowed only when this machine has a capture");
        // The pre-flight never prompts: a supply that panics in it has no answer to give.
        match stream::caught_option(|| capture.available()) {
            Some(Available::Ready) => {}
            Some(Available::NoScreen) => return Ok(Claimed::refused(Answer::NoScreen)),
            Some(Available::Locked) => return Ok(Claimed::refused(Answer::Locked)),
            Some(Available::NotPermitted) => {
                return Ok(Claimed::refused(Answer::NotPermitted));
            }
            None => return Ok(Claimed::refused(Answer::Failed)),
        }
        let key = (peer, Direction::Watched);
        if !self.table().reserve(peer, Direction::Watched) {
            return Ok(Claimed::refused(Answer::TooManyViews));
        }
        let id = match ViewId::mint() {
            Some(id) if self.table().hold_id(id) => id,
            _ => {
                self.table().release(key);
                return Ok(Claimed::refused(Answer::Failed));
            }
        };
        let applied = want.clamped();
        // The product's decision sees the peer and the view it is being asked about, before the
        // view is admitted; a panic in the supply refuses rather than grants.
        if stream::caught(|| capture.refuses(&peer, id), true) {
            self.table().release_claim(id, key);
            if let Err(error) =
                self.rights
                    .audit_product_refusal(now, &pair, right.capability(), None)
            {
                if error.deferrable() {
                    return Err(error);
                }
                return Ok(Claimed::refused(Answer::Unauthorised {
                    retry: error.retry(),
                }));
            }
            return Ok(Claimed::refused(Answer::RefusedByProduct));
        }
        let Some(charge) = self
            .budget
            .charge(&peer, budget::Direction::Inbound, applied.bytes())
        else {
            self.table().release_claim(id, key);
            return Ok(Claimed::refused(Answer::TooManyStarts {
                retry_after: BUDGET_RETRY,
            }));
        };
        let shared = Shared::new(
            id,
            peer,
            Side::Watched { pair: pair.clone() },
            applied,
            charge,
        );
        // The act is recorded before the view becomes live or captures anything.
        let recorded = self.rights.audit().append(&Entry {
            at: now,
            act: Act::ScreenAllowed {
                pair: pair.clone(),
                capability: right.capability(),
                bytes: u32::try_from(applied.bytes()).expect("a frame's cap is bounded"),
                every: applied.every(),
                issuer: right.issuer().clone(),
                expires_at: right.expires_at(),
            },
        });
        if let Err(error) = recorded {
            self.table().release_claim(id, key);
            if error.deferrable() {
                return Err(error.into());
            }
            return Ok(Claimed::refused(Answer::Unauthorised {
                retry: error.retry(),
            }));
        }
        self.table().commit_held(Arc::clone(&shared));
        Ok(Claimed {
            answer: Answer::Allowed {
                want: applied,
                view: id,
            },
            view: Some((shared, capture)),
        })
    }

    /// The watched machine's loop: pace, capture, send, and wait for the acknowledgement.
    async fn serve(
        &self,
        peer: &PeerId,
        traffic: &Traffic,
        shared: &Shared,
        capture: &dyn Capture,
        send: &mut SendStream,
        recv: &mut RecvStream,
    ) -> Ending {
        // The view holds a round for its whole life, so the keeper reads it as the pair's traffic.
        let _round = traffic.round();
        let peer_key = *peer;
        let mut last = self
            .runtime
            .now()
            .checked_sub(shared.want.every())
            .unwrap_or_else(|| self.runtime.now());
        let mut quiet = last;
        loop {
            let now = self.runtime.now();
            if let Some(ending) = ended(shared) {
                return ending;
            }
            // Nothing the viewer could see for the stall bound ends the view.
            if now.saturating_duration_since(quiet) >= SCREEN_STALL {
                return Ending::Word(End::NoPicture);
            }
            if let Some(wait) = (last + shared.want.every()).checked_duration_since(now)
                && !wait.is_zero()
            {
                if let Err(ending) = self.wait(shared, recv, wait, Awaiting::Pace).await {
                    return ending;
                }
                continue;
            }
            let captured = stream::caught(
                || capture.capture(&peer_key, shared.id, shared.want),
                Captured::Failed,
            );
            match captured {
                Captured::Frame(bytes) => {
                    last = self.runtime.now();
                    // A frame over the size the viewer will take is dropped before a byte moves.
                    if bytes.len() > shared.want.bytes() {
                        continue;
                    }
                    match self.send_frame(traffic, send, &bytes).await {
                        Ok(false) => continue,
                        Ok(true) => {}
                        Err(ending) => return ending,
                    }
                    match self
                        .wait(shared, recv, SCREEN_STALL + SCREEN_GRACE, Awaiting::Ack)
                        .await
                    {
                        Ok(()) => {
                            shared.count();
                            quiet = self.runtime.now();
                        }
                        Err(ending) => return ending,
                    }
                }
                Captured::Waiting | Captured::NotNow => {
                    if matches!(captured, Captured::Waiting) {
                        // A person is being asked: the stall bound does not run while that is so.
                        quiet = self.runtime.now();
                    }
                    if let Err(ending) = self.wait(shared, recv, SCREEN_ASK, Awaiting::Pace).await {
                        return ending;
                    }
                }
                Captured::NoScreen => return Ending::Word(End::NoScreen),
                Captured::Locked => return Ending::Word(End::Locked),
                Captured::NotPermitted => return Ending::Word(End::NotPermitted),
                Captured::Failed => return Ending::Word(End::CaptureFailed),
            }
        }
    }

    /// Start the one shared view cadence if it is not already running.
    fn ensure_driver(self: &Arc<Self>) {
        let spawn = {
            let mut table = self.table();
            let watched = table.live.values().any(|shared| {
                matches!(shared.side, Side::Watched { .. }) && !shared.state().is_over()
            });
            if table.driving || !watched {
                false
            } else {
                table.driving = true;
                true
            }
        };
        if spawn {
            let this = Arc::clone(self);
            self.runtime
                .spawn(Box::pin(async move { this.drive_views().await }));
        }
    }

    /// One cadence for every watched view: re-read each pair's screen right once per tick and end
    /// the views whose right no longer holds. No view pays a periodic wakeup of its own.
    async fn drive_views(self: Arc<Self>) {
        cadence(
            &*self.runtime,
            TRUST_POLL,
            || {
                let mut table = self.table();
                let live: Vec<Arc<Shared>> = table
                    .live
                    .values()
                    .filter(|shared| {
                        matches!(shared.side, Side::Watched { .. }) && !shared.state().is_over()
                    })
                    .cloned()
                    .collect();
                if live.is_empty() {
                    table.driving = false;
                    return None;
                }
                Some(live)
            },
            |views| {
                let now = self.moment.now();
                let mut checked = StandingCache::default();
                for shared in views {
                    let Side::Watched { pair } = &shared.side else {
                        continue;
                    };
                    let outcome = match checked.standing(&shared.peer, pair, || {
                        self.rights.screen_standing(&shared.peer, pair, now)
                    }) {
                        RecheckOutcome::Standing(Recheck::Holds) | RecheckOutcome::Deferred => {
                            continue;
                        }
                        RecheckOutcome::Standing(Recheck::Withdrawn { at }) => {
                            ViewOutcome::RightWithdrawn { at }
                        }
                        RecheckOutcome::Standing(Recheck::Ended { at }) => {
                            ViewOutcome::RightEnded { at }
                        }
                        RecheckOutcome::Standing(Recheck::Rebound) => ViewOutcome::Rebound,
                        RecheckOutcome::Standing(Recheck::Gone) => ViewOutcome::PairGone,
                        RecheckOutcome::Unauthorised(retry) => ViewOutcome::Unauthorised { retry },
                    };
                    if self.conclude(&shared, outcome) {
                        shared.wake().raise();
                    }
                }
            },
        )
        .await;
    }

    /// Wait on the viewer's half of the stream for up to `bound`, deciding on what arrives or on
    /// a shared-cadence ending.
    async fn wait(
        &self,
        shared: &Shared,
        recv: &mut RecvStream,
        bound: Duration,
        awaiting: Awaiting,
    ) -> Result<(), Ending> {
        enum Wake {
            Cadence,
            Ack,
            Data,
            Closed,
        }
        let wants_ack = matches!(awaiting, Awaiting::Ack);
        let start = self.runtime.now();
        loop {
            if let Some(ending) = ended(shared) {
                return Err(ending);
            }
            let elapsed = self.runtime.now().saturating_duration_since(start);
            let remaining = bound.saturating_sub(elapsed);
            if remaining.is_zero() {
                break;
            }
            let mut byte = [0u8; 1];
            let read = async {
                match recv.read(&mut byte).await {
                    Ok(Some(1)) if wants_ack => Wake::Ack,
                    Ok(Some(_)) => Wake::Data,
                    Ok(None) | Err(_) => Wake::Closed,
                }
            };
            let cadence = async {
                shared.wake().wait().await;
                Wake::Cadence
            };
            match timeout(&*self.runtime, remaining, stream::either(cadence, read)).await {
                None => break,
                Some(Wake::Cadence | Wake::Data) => {}
                Some(Wake::Ack) => return Ok(()),
                Some(Wake::Closed) => return Err(Ending::Silence),
            }
        }
        if wants_ack {
            return Err(Ending::Silence);
        }
        Ok(())
    }

    /// Write one whole frame, answering whether any of it was written: `false` only when nothing
    /// was, and a partial frame is an ending.
    async fn send_frame(
        &self,
        traffic: &Traffic,
        send: &mut SendStream,
        bytes: &[u8],
    ) -> Result<bool, Ending> {
        match self
            .write(send, &wire::frame_header(bytes.len()), SCREEN_SEND, None)
            .await
        {
            Wrote::Nothing => return Ok(false),
            Wrote::Whole => {}
            // A frame that cannot state itself is one this machine could not write.
            Wrote::Partial => return Err(Ending::Unsent),
            Wrote::Broken => return Err(Ending::Silence),
        }
        traffic.took();
        match self.write(send, bytes, SCREEN_STALL, None).await {
            Wrote::Whole => Ok(true),
            Wrote::Broken => Err(Ending::Silence),
            // Some of the frame is on the stream and the rest is not.
            Wrote::Nothing | Wrote::Partial => Err(Ending::Unsent),
        }
    }

    /// The viewer's loop: read a frame, hand it to the sink, acknowledge it, and read the next.
    async fn read_frames(
        &self,
        traffic: &Traffic,
        mut send: SendStream,
        mut recv: RecvStream,
        shared: &Shared,
        frames: &dyn Frames,
    ) -> ViewOutcome {
        // The same hold as the served side's: a frame the sink took is not lost with the task.
        let _round = traffic.round();
        let outcome = self
            .frames_loop(traffic, &mut send, &mut recv, shared, frames)
            .await;
        // A reset is how the watched machine is told the view is over.
        if !matches!(outcome, ViewOutcome::Dropped | ViewOutcome::PeerGone) {
            let _ = send.reset(VarInt::from_u32(SCREEN_RESET_CODE));
        }
        outcome
    }

    async fn frames_loop(
        &self,
        traffic: &Traffic,
        send: &mut SendStream,
        recv: &mut RecvStream,
        shared: &Shared,
        frames: &dyn Frames,
    ) -> ViewOutcome {
        loop {
            let body = match self.next_frame(recv, shared).await {
                Ok(Carried::Picture(body)) => body,
                Ok(Carried::End(end)) => return end.into(),
                Err(unread) => return unread.outcome(traffic),
            };
            match self.take(traffic, recv, frames, shared, &body).await {
                Ok(()) => {}
                Err(outcome) => return outcome,
            }
            // The picture is the sink's from here on: it is counted before the acknowledgement.
            shared.count();
            traffic.took();
            match self.write(send, &[1u8], SCREEN_STALL, Some(shared)).await {
                Wrote::Whole => {}
                _ if shared.stopped() => return ViewOutcome::Stopped,
                _ => {
                    if let Some(outcome) = self.heard(recv, shared, traffic).await {
                        return outcome;
                    }
                    return unless_closed(traffic, ViewOutcome::Unsent);
                }
            }
        }
    }

    /// Read whichever frame the watched machine's half carries next.
    async fn next_frame(&self, recv: &mut RecvStream, shared: &Shared) -> Result<Carried, Unread> {
        let mut magic = Vec::with_capacity(wire::MAGIC_BYTES);
        self.fill(recv, &mut magic, 1, SCREEN_SILENCE, Some(shared))
            .await?;
        self.fill(
            recv,
            &mut magic,
            wire::MAGIC_BYTES,
            SCREEN_STALL,
            Some(shared),
        )
        .await?;
        if magic.starts_with(wire::FRAME_MAGIC) {
            // The watched machine is held to the clamp it published.
            let body = self
                .read_frame(
                    recv,
                    wire::FRAME_MAGIC,
                    magic,
                    shared.want.bytes(),
                    SCREEN_STALL,
                    Some(shared),
                )
                .await?;
            return Ok(Carried::Picture(body));
        }
        if magic == wire::END_MAGIC {
            return self.end_word(recv, magic, shared).await.map(Carried::End);
        }
        Err(Unread::Unreadable)
    }

    /// Read one whole frame of `magic` from a view's stream and answer its body.
    async fn read_frame(
        &self,
        recv: &mut RecvStream,
        magic: &[u8],
        mut bytes: Vec<u8>,
        cap: usize,
        budget: Duration,
        stop: Option<&Shared>,
    ) -> Result<Vec<u8>, Unread> {
        let deadline = self.runtime.now() + budget;
        let left = || deadline.saturating_duration_since(self.runtime.now());
        let header = magic.len() + stream::FRAME_HEADER_BYTES;
        self.fill(recv, &mut bytes, header, left(), stop).await?;
        let length = wire::body_length(&bytes, magic).ok_or(Unread::Unreadable)?;
        if length > cap {
            return Err(Unread::Unreadable);
        }
        let whole = header + length;
        self.fill(recv, &mut bytes, whole, left(), stop).await?;
        // A frame is exactly the length its header states.
        bytes.truncate(whole);
        Ok(bytes.split_off(header))
    }

    /// Read the rest of an end word whose magic has already been read, and answer its outcome.
    async fn end_word(
        &self,
        recv: &mut RecvStream,
        magic: Vec<u8>,
        shared: &Shared,
    ) -> Result<End, Unread> {
        let body = self
            .read_frame(
                recv,
                wire::END_MAGIC,
                magic,
                wire::FRAME_CAP,
                SCREEN_STALL,
                Some(shared),
            )
            .await?;
        wire::decode_end(&body).ok_or(Unread::Unreadable)
    }

    /// Race `operation` against the view's wake signal under a timeout, answering which won.
    async fn race<T>(
        &self,
        remaining: Duration,
        stop: Option<&Shared>,
        operation: impl Future<Output = T>,
    ) -> Raced<T> {
        let wake = async {
            if let Some(shared) = stop {
                shared.wake().wait().await;
                Raced::Signal
            } else {
                std::future::pending::<Raced<T>>().await
            }
        };
        let operation = async { Raced::Done(operation.await) };
        match timeout(&*self.runtime, remaining, stream::either(wake, operation)).await {
            None => Raced::Late,
            Some(raced) => raced,
        }
    }

    /// Read until `bytes` holds `want` bytes, waiting on the stream or the view's wake signal.
    async fn fill(
        &self,
        recv: &mut RecvStream,
        bytes: &mut Vec<u8>,
        want: usize,
        budget: Duration,
        stop: Option<&Shared>,
    ) -> Result<(), Unread> {
        if bytes.len() >= want {
            return Ok(());
        }
        let start = self.runtime.now();
        loop {
            if stop.is_some_and(Shared::stopped) {
                return Err(Unread::Stopped);
            }
            let elapsed = self.runtime.now().saturating_duration_since(start);
            let remaining = budget.saturating_sub(elapsed);
            if remaining.is_zero() {
                return Err(Unread::Late {
                    begun: !bytes.is_empty(),
                });
            }
            let mut committed = bytes.len();
            let read = async {
                while committed < want {
                    let room = (want - committed).min(16 * 1024);
                    bytes.resize(committed + room, 0);
                    match recv.read(&mut bytes[committed..committed + room]).await {
                        Ok(Some(count)) if count > 0 && count <= room => committed += count,
                        _ => return false,
                    }
                }
                true
            };
            let raced = self.race(remaining, stop, read).await;
            // A cancelled read can leave the buffer extended but unfilled.
            bytes.truncate(committed);
            match raced {
                Raced::Late => {
                    return Err(Unread::Late {
                        begun: !bytes.is_empty(),
                    });
                }
                Raced::Signal => {}
                Raced::Done(true) => return Ok(()),
                Raced::Done(false) => {
                    return Err(Unread::Ended {
                        begun: !bytes.is_empty(),
                    });
                }
            }
        }
    }

    /// Offer one frame to the sink until it takes it, is refused, or the stall bound passes.
    async fn take(
        &self,
        traffic: &Traffic,
        recv: &mut RecvStream,
        frames: &dyn Frames,
        shared: &Shared,
        body: &[u8],
    ) -> Result<(), ViewOutcome> {
        // The bound is measured on the clock, not counted in slices.
        let start = self.runtime.now();
        loop {
            // A sink that panics is a sink that refused.
            let taken = stream::caught(
                || frames.take(&shared.peer, shared.id, body),
                Taken::Refused,
            );
            match taken {
                Taken::Accepted => return Ok(()),
                Taken::Refused => return Err(ViewOutcome::SinkRefused),
                Taken::NotNow => {
                    // A sink that holds a frame must not keep a stopped view alive.
                    if shared.stopped() {
                        return Err(ViewOutcome::Stopped);
                    }
                    if self.runtime.now().saturating_duration_since(start) >= SCREEN_STALL {
                        return Err(ViewOutcome::SinkQuiet);
                    }
                    if let Some(outcome) = self.heard(recv, shared, traffic).await {
                        return Err(outcome);
                    }
                }
            }
        }
    }

    /// Listen for one end word, answering the outcome it names, or `None` when nothing ends it.
    async fn heard(
        &self,
        recv: &mut RecvStream,
        shared: &Shared,
        traffic: &Traffic,
    ) -> Option<ViewOutcome> {
        let mut magic = Vec::with_capacity(wire::MAGIC_BYTES);
        let mut byte = [0u8; 1];
        match self
            .race(SCREEN_POLL, Some(shared), recv.read(&mut byte))
            .await
        {
            Raced::Late => return None,
            Raced::Signal => return shared.stopped().then_some(ViewOutcome::Stopped),
            Raced::Done(Ok(Some(_))) => magic.push(byte[0]),
            Raced::Done(_) => return Some(Unread::Ended { begun: false }.outcome(traffic)),
        }
        Some(match self.end_word(recv, magic, shared).await {
            Ok(end) => end.into(),
            Err(unread) => unread.outcome(traffic),
        })
    }

    /// Write one word on the view's stream, answering what the stream took.
    async fn write(
        &self,
        send: &mut SendStream,
        bytes: &[u8],
        budget: Duration,
        stop: Option<&Shared>,
    ) -> Wrote {
        let unfinished = |written: usize| {
            if written == bytes.len() {
                Wrote::Whole
            } else if written == 0 {
                Wrote::Nothing
            } else {
                Wrote::Partial
            }
        };
        let start = self.runtime.now();
        let mut written = 0usize;
        loop {
            if written == bytes.len() {
                return Wrote::Whole;
            }
            if stop.is_some_and(Shared::stopped) {
                return unfinished(written);
            }
            let elapsed = self.runtime.now().saturating_duration_since(start);
            let remaining = budget.saturating_sub(elapsed);
            if remaining.is_zero() {
                return unfinished(written);
            }
            let whole = async {
                loop {
                    if written == bytes.len() {
                        return Wrote::Whole;
                    }
                    match send.write(&bytes[written..]).await {
                        Ok(count) if count > 0 => written += count,
                        _ => return Wrote::Broken,
                    }
                }
            };
            match self.race(remaining, stop, whole).await {
                Raced::Late => return unfinished(written),
                Raced::Signal => {}
                Raced::Done(wrote) => return wrote,
            }
        }
    }

    /// Answer one request on its own stream and finish it: nothing follows an answer.
    async fn reply(&self, send: SendStream, answer: &Answer) {
        stream::write_reply(
            &*self.runtime,
            send,
            &wire::encode_answer(answer),
            SCREEN_WORD,
        )
        .await;
    }

    fn table(&self) -> MutexGuard<'_, ViewTable> {
        self.table
            .lock()
            .expect("the running views are not poisoned")
    }

    /// Forget `shared`'s view, and only that one: a stop followed by a fresh start must not forget
    /// the new view.
    fn forget(&self, shared: &Shared) {
        let mut table = self.table();
        if table
            .live
            .get(&shared.id)
            .is_some_and(|current| std::ptr::eq(Arc::as_ptr(current), shared))
        {
            table.live.remove(&shared.id);
        }
    }
}

impl From<End> for ViewOutcome {
    fn from(end: End) -> Self {
        match end {
            End::StoppedByWatch => Self::StoppedByWatch,
            End::CaptureFailed => Self::CaptureFailed,
            End::NoPicture => Self::NoPicture,
            End::RightWithdrawn { at } => Self::RightWithdrawn { at },
            End::RightEnded { at } => Self::RightEnded { at },
            End::Rebound => Self::Rebound,
            End::PairGone => Self::PairGone,
            End::Locked => Self::ScreenLocked,
            End::NoScreen => Self::ScreenGone,
            End::NotPermitted => Self::NotPermitted,
            End::Unauthorised { retry } => Self::Unauthorised { retry },
        }
    }
}

impl ViewRefusal {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::NotConnected | Self::Failed | Self::Silent => Retry::Now,
            Self::Refused { retry, .. } | Self::Unauthorised { retry } => *retry,
            Self::TooManyStarts { retry_after } => Retry::After(*retry_after),
            Self::TooManyViews { .. } | Self::DuplicateId => Retry::Later,
            Self::NoSink
            | Self::RefusedByProduct
            | Self::NoScreen
            | Self::Locked
            | Self::NotPermitted
            | Self::Unreadable => Retry::Never,
        }
    }

    /// A pairing, a right, a layer decision and a record this machine will not use are a
    /// person's to repair; the rest are not.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Refused { step, .. } => step.person_can_help(),
            Self::Unauthorised { .. } | Self::Locked | Self::NotPermitted => true,
            Self::RefusedByProduct
            | Self::NotConnected
            | Self::NoSink
            | Self::NoScreen
            | Self::TooManyStarts { .. }
            | Self::TooManyViews { .. }
            | Self::Failed
            | Self::Silent
            | Self::Unreadable
            | Self::DuplicateId => false,
        }
    }
}
