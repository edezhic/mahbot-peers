//! A viewer asks, the watched machine clamps, and whole frames travel until one side ends the view.
//! The right "see the screen" is decided on the watched machine, in one order: authenticate,
//! right, the floor. Nothing is stored: a frame exists from the capture to the sink and nowhere
//! else.
//! At most one frame is outstanding — the viewer's acknowledgement lets the next be captured — and
//! the cap is smaller than one stream's window, so a view never starves the pair's other services.
//! A dropped connection ends the view; it does not resume.

mod wire;

pub(crate) use wire::REQUEST_MAGIC;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use quinn::{RecvStream, Runtime, SendStream, VarInt};

use crate::beacon::timeout;
use crate::identity::{Fingerprint, PeerId};
use crate::peer::access::{Pair, PersonName};
use crate::peer::audit::{Act, AuditLog, Entry};
use crate::peer::connect::{Connections, TRUST_POLL, Traffic};
use crate::peer::moment::Moment;
use crate::peer::record::{RecordStore, Timestamp};
use crate::peer::refusal::Step;
use crate::peer::rights::{Admission, Floor, Recheck, Rights, RightsError, Supplies};
use crate::peer::stream;
use crate::peer::window::Windows;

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

/// How many views one peer may start on one machine in one `SCREEN_START_WINDOW`.
pub const MAX_SCREEN_STARTS: u32 = 6;

/// A delay longer than the window it is measured in would hold a start back longer than the peer's
/// own limit, so a throttle is clamped to this.
pub const SCREEN_START_WINDOW: Duration = Duration::from_secs(60);

/// The margin past the viewer's own stall bound, so a viewer that gives up first is heard as its
/// own ending.
const SCREEN_GRACE: Duration = Duration::from_secs(5);

/// Slices every read, write and wait, so a stop or an ending is noticed within it. A picture
/// already under way is finished, not abandoned.
const SCREEN_POLL: Duration = Duration::from_millis(100);

/// Slower than a sink's retry: a supply producing a frame, or a person being asked, is not to be
/// asked ten times a second.
const SCREEN_ASK: Duration = Duration::from_secs(1);

/// Past it a picture that wrote nothing is dropped; one already begun is finished, or the view ends
/// as [`ViewOutcome::Unsent`].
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

    fn capture(&self, peer: &Fingerprint, want: Want) -> Captured;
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
    fn take(&self, peer: &Fingerprint, frame: &[u8]) -> Taken;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Direction {
    Watching,
    Watched,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Running {
    pub peer: Fingerprint,
    pub direction: Direction,
    pub want: Want,
    pub frames: u64,
}

/// The product's surface on the watched machine: told when a view of this machine's screen starts
/// and ends.
/// A notice is not a decision: a panic in one must not take the pair's service down.
/// The two notices are not a matched pair: a view is listed in `running()` before `started` is
/// called for it, a view's state changes before its notice goes out, and `ended` names the peer
/// rather than the view. When the notices disagree, believe `views().running()`.
pub trait Watcher: Send + Sync {
    fn started(&self, view: &Running);

    fn ended(&self, peer: &Fingerprint);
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
    Unauthorised,
    FrameIncomplete,
    /// The viewer's own sink refused a frame, or panicked.
    SinkRefused,
    SinkQuiet,
}

impl ViewOutcome {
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
            | Self::Unauthorised => true,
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
    },
    NoScreen,
    Locked,
    NotPermitted,
    TooManyStarts {
        /// At least [`MIN_THROTTLE_WAIT`](crate::peer::MIN_THROTTLE_WAIT), at most the window.
        retry_after: Duration,
    },
    /// The entry the view must write first could not be made, or the record is not decidable.
    Unauthorised,
    Failed,
    /// Nothing came back on a live connection within the start budget.
    Silent,
    Unreadable,
}

/// What asking for a view did.
#[non_exhaustive]
#[derive(Debug)]
pub enum ViewStart {
    Started(View),
    AlreadyRunning,
}

impl fmt::Display for ViewRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotConnected => f.write_str("the pair has no live connection"),
            Self::NoSink => f.write_str("this machine has nowhere to put a frame"),
            Self::Refused { step } => write!(f, "the watched machine refused at {step}"),
            Self::NoScreen => f.write_str("the watched machine has no screen"),
            Self::Locked => f.write_str("the watched machine's screen is locked"),
            Self::NotPermitted => f.write_str("the watched machine may not capture"),
            Self::TooManyStarts { retry_after } => {
                write!(f, "too many views started; try again in {retry_after:?}")
            }
            Self::Unauthorised => f.write_str("the view could not be authorised"),
            Self::Failed => f.write_str("the watched machine's screen supply failed"),
            Self::Silent => f.write_str("nothing came back from the watched machine"),
            Self::Unreadable => f.write_str("the watched machine answered something unreadable"),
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
    }
}

enum Side {
    Viewer,
    Watched { pair: Pair, checked: Mutex<Instant> },
}

struct Shared {
    peer: Fingerprint,
    side: Side,
    want: Want,
    frames: AtomicU64,
    stopping: AtomicBool,
    state: Mutex<Option<ViewOutcome>>,
}

impl Shared {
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

    fn finish(&self, outcome: ViewOutcome) -> bool {
        let mut state = self.lock();
        if state.is_none() {
            *state = Some(outcome);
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

/// One view's place in one direction, claimed while it is being decided and given back after.
struct Claim<'a> {
    claiming: &'a Mutex<BTreeSet<(PeerId, Direction)>>,
    key: (PeerId, Direction),
}

impl<'a> Claim<'a> {
    fn take(
        claiming: &'a Mutex<BTreeSet<(PeerId, Direction)>>,
        key: (PeerId, Direction),
    ) -> Option<Self> {
        let mut claimed = claiming.lock().expect("a claim is not poisoned");
        claimed.insert(key).then_some(Self { claiming, key })
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.claiming
            .lock()
            .expect("a claim is not poisoned")
            .remove(&self.key);
    }
}

enum Wrote {
    Whole,
    Nothing,
    Partial,
    Broken,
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

/// The screen layer: the viewer's starts and the watched machine's service, one per direction.
pub struct Views {
    rights: Rights,
    floor: Arc<dyn Floor>,
    moment: Arc<dyn Moment>,
    capture: Option<Arc<dyn Capture>>,
    frames: Option<Arc<dyn Frames>>,
    watcher: Option<Arc<dyn Watcher>>,
    runtime: Arc<dyn Runtime>,
    running: Mutex<BTreeMap<(PeerId, Direction), Arc<Shared>>>,
    /// The views being decided right now, so that "no view" and "one is being decided" are told
    /// apart.
    claiming: Mutex<BTreeSet<(PeerId, Direction)>>,
    /// The start limit, one window per peer, in memory only.
    windows: Windows,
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
            running: Mutex::new(BTreeMap::new()),
            claiming: Mutex::new(BTreeSet::new()),
            windows: Windows::new(),
        }
    }

    /// Every view this machine runs now, in either direction.
    #[must_use]
    pub fn running(&self) -> Vec<Running> {
        self.map()
            .values()
            .filter(|shared| !shared.state().is_over())
            .map(|shared| shared.running())
            .collect()
    }

    /// Stop the view of this machine's screen that `peer` runs. A stop ends the current view and
    /// nothing else: the right stays, and the pair keeps it.
    #[must_use]
    pub fn stop(&self, peer: &Fingerprint, by: PersonName) -> bool {
        let Some((shared, pair)) = self.watched(*peer) else {
            return false;
        };
        let first = shared.stop();
        self.conclude(&shared, ViewOutcome::StoppedByWatch);
        if first {
            let _ = self.rights.audit().append(&Entry {
                at: self.moment.now(),
                act: Act::ScreenStopped { pair, by },
            });
        }
        true
    }

    /// Start one view of `peer`'s screen and answer the handle that reads it. One view per pair in
    /// each direction, and a request with no live connection fails at once.
    pub(crate) async fn start(
        self: &Arc<Self>,
        connections: &Arc<Connections>,
        peer: &Fingerprint,
        want: Want,
    ) -> Result<ViewStart, ViewRefusal> {
        let Some(frames) = self.frames.clone() else {
            return Err(ViewRefusal::NoSink);
        };
        let Some(traffic) = connections.traffic(peer) else {
            return Err(ViewRefusal::NotConnected);
        };
        let key = (*peer, Direction::Watching);
        let Some(_claim) = Claim::take(&self.claiming, key) else {
            return Ok(ViewStart::AlreadyRunning);
        };
        if self.live(&key) {
            return Ok(ViewStart::AlreadyRunning);
        }
        let Some((applied, send, recv)) = self.ask(&traffic, want.clamped()).await? else {
            return Ok(ViewStart::AlreadyRunning);
        };
        let shared = Arc::new(Shared {
            peer: *peer,
            side: Side::Viewer,
            want: applied,
            frames: AtomicU64::new(0),
            stopping: AtomicBool::new(false),
            state: Mutex::new(None),
        });
        self.map().insert(key, Arc::clone(&shared));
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
        Ok(ViewStart::Started(view))
    }

    /// Ask the watched machine for a view on the pair's connection, and answer its answer.
    async fn ask(
        &self,
        traffic: &Traffic,
        asked: Want,
    ) -> Result<Option<(Want, SendStream, RecvStream)>, ViewRefusal> {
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
        let request = wire::request(asked);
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
            Answer::Allowed { want } => Some((
                Want::new(
                    want.bytes().min(asked.bytes()),
                    want.every().max(asked.every()),
                )
                .clamped(),
                send,
                recv,
            )),
            Answer::AlreadyRunning => None,
            Answer::Refused { step } => return Err(ViewRefusal::Refused { step }),
            Answer::NoScreen => return Err(ViewRefusal::NoScreen),
            Answer::Locked => return Err(ViewRefusal::Locked),
            Answer::NotPermitted => return Err(ViewRefusal::NotPermitted),
            Answer::TooManyStarts { retry_after } => {
                return Err(ViewRefusal::TooManyStarts { retry_after });
            }
            Answer::Unauthorised => return Err(ViewRefusal::Unauthorised),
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
        // record.
        if let Some(retry_after) = self.windows.admit(
            &peer,
            self.moment.now(),
            SCREEN_START_WINDOW,
            MAX_SCREEN_STARTS,
        ) {
            let answer = Answer::TooManyStarts { retry_after };
            self.reply(send, &answer).await;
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
        let mut place = Place {
            views: Arc::clone(self),
            shared: Arc::clone(&shared),
            outcome: None,
        };
        // The person is told the view started before the viewer is told it was allowed.
        self.announce_start(&shared);
        // The answer is written without finishing the stream: the frames and the end follow.
        if !stream::write_whole(
            &*self.runtime,
            &mut send,
            &wire::answer(&answer),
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
                let _ =
                    stream::write_whole(&*self.runtime, &mut send, &wire::end(&end), SCREEN_WORD)
                        .await;
            }
            Ending::Unsent => place.outcome = Some(ViewOutcome::Unsent),
            Ending::Silence => {}
        }
        let _ = send.finish();
        Ok(())
    }

    /// Tell the watched machine's person that a view of its screen started.
    fn announce_start(&self, shared: &Shared) {
        if let Some(watcher) = &self.watcher {
            // A product's notice is not a decision: a panic in it must not take the service down.
            let _ = panic::catch_unwind(AssertUnwindSafe(|| watcher.started(&shared.running())));
        }
    }

    /// Tell the watched machine's person that a view of its screen ended.
    fn announce_end(&self, shared: &Shared) {
        if let Some(watcher) = &self.watcher {
            let _ = panic::catch_unwind(AssertUnwindSafe(|| watcher.ended(&shared.peer)));
        }
    }

    /// End the view with `outcome`, unless something else ended it first, and answer what it ended
    /// with.
    fn conclude(&self, shared: &Shared, outcome: ViewOutcome) -> bool {
        if !shared.finish(outcome) {
            return false;
        }
        if matches!(shared.side, Side::Watched { .. }) {
            self.announce_end(shared);
        }
        true
    }

    /// Decide one request, and register the view when it is allowed.
    fn claim(&self, peer: PeerId, want: Want, now: Timestamp) -> Result<Claimed, RightsError> {
        let key = (peer, Direction::Watched);
        let Some(_claim) = Claim::take(&self.claiming, key) else {
            // A second request for the pair while the first is being decided is refused.
            return Ok(Claimed::refused(Answer::AlreadyRunning));
        };
        if self.live(&key) {
            return Ok(Claimed::refused(Answer::AlreadyRunning));
        }
        let admission = match self.rights.may_show_screen(&peer, &*self.floor, now) {
            Ok(admission) => admission,
            Err(error) if error.deferrable() => return Err(error),
            Err(_) => return Ok(Claimed::refused(Answer::Unauthorised)),
        };
        let (pair, right) = match admission {
            Admission::Allowed { pair, right, .. } => (pair, right),
            Admission::Refused(refusal) => {
                return Ok(Claimed::refused(Answer::Refused {
                    step: refusal.wire_step(),
                }));
            }
            Admission::Unbound => {
                return Ok(Claimed::refused(Answer::Refused {
                    step: Step::Authenticate,
                }));
            }
        };
        let capture = self
            .capture
            .clone()
            .expect("a view is allowed only when this machine has a capture");
        // The pre-flight never prompts: a supply that panics in it has no answer to give.
        match panic::catch_unwind(AssertUnwindSafe(|| capture.available())) {
            Ok(Available::Ready) => {}
            Ok(Available::NoScreen) => return Ok(Claimed::refused(Answer::NoScreen)),
            Ok(Available::Locked) => return Ok(Claimed::refused(Answer::Locked)),
            Ok(Available::NotPermitted) => return Ok(Claimed::refused(Answer::NotPermitted)),
            Err(_) => return Ok(Claimed::refused(Answer::Failed)),
        }
        let applied = want.clamped();
        // The act is recorded before the first capture.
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
        if recorded.is_err() {
            return Ok(Claimed::refused(Answer::Unauthorised));
        }
        let shared = Arc::new(Shared {
            peer,
            side: Side::Watched {
                pair: pair.clone(),
                // The clock starts one pace back, so the first re-read falls before the capture.
                checked: Mutex::new(
                    self.runtime
                        .now()
                        .checked_sub(applied.every())
                        .unwrap_or_else(|| self.runtime.now()),
                ),
            },
            want: applied,
            frames: AtomicU64::new(0),
            stopping: AtomicBool::new(false),
            state: Mutex::new(None),
        });
        self.map().insert(key, Arc::clone(&shared));
        Ok(Claimed {
            answer: Answer::Allowed { want: applied },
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
            if let Err(ending) = self.check_due(peer, shared) {
                return ending;
            }
            // Nothing the viewer could see for the stall bound ends the view.
            if now.saturating_duration_since(quiet) >= SCREEN_STALL {
                return Ending::Word(End::NoPicture);
            }
            if let Some(wait) = (last + shared.want.every()).checked_duration_since(now)
                && !wait.is_zero()
            {
                if let Err(ending) = self.wait(peer, shared, recv, wait, Awaiting::Pace).await {
                    return ending;
                }
                continue;
            }
            let captured =
                panic::catch_unwind(AssertUnwindSafe(|| capture.capture(&peer_key, shared.want)))
                    .unwrap_or(Captured::Failed);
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
                        .wait(
                            peer,
                            shared,
                            recv,
                            SCREEN_STALL + SCREEN_GRACE,
                            Awaiting::Ack,
                        )
                        .await
                    {
                        Ok(()) => {
                            shared.count();
                            quiet = self.runtime.now();
                        }
                        Err(ending) => return ending,
                    }
                }
                Captured::Waiting => {
                    // A person is being asked: the stall bound does not run while that is so.
                    quiet = self.runtime.now();
                    if let Err(ending) = self
                        .wait(peer, shared, recv, SCREEN_ASK, Awaiting::Pace)
                        .await
                    {
                        return ending;
                    }
                }
                Captured::NotNow => {
                    if let Err(ending) = self
                        .wait(peer, shared, recv, SCREEN_ASK, Awaiting::Pace)
                        .await
                    {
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

    /// Re-read the right if a round has passed since the last read, whichever wait this is.
    fn check_due(&self, peer: &PeerId, shared: &Shared) -> Result<(), Ending> {
        let Side::Watched { pair, checked } = &shared.side else {
            return Ok(());
        };
        if !shared.stopped() {
            let now = self.runtime.now();
            let mut checked = checked.lock().expect("a view's check time is not poisoned");
            if now.saturating_duration_since(*checked) < TRUST_POLL {
                return Ok(());
            }
            *checked = now;
        }
        self.check(peer, pair, shared)
    }

    /// Decide whether the view may go on, answering why it may not.
    fn check(&self, peer: &PeerId, pair: &Pair, shared: &Shared) -> Result<(), Ending> {
        if shared.stopped() {
            return Err(Ending::Word(End::StoppedByWatch));
        }
        match self.rights.screen_standing(peer, pair, self.moment.now()) {
            Ok(Recheck::Withdrawn { at }) => Err(Ending::Word(End::RightWithdrawn { at })),
            Ok(Recheck::Ended { at }) => Err(Ending::Word(End::RightEnded { at })),
            Ok(Recheck::Rebound) => Err(Ending::Word(End::Rebound)),
            Ok(Recheck::Gone) => Err(Ending::Word(End::PairGone)),
            Err(error) if error.deferrable() => Ok(()),
            Err(_) => Err(Ending::Word(End::Unauthorised)),
            Ok(Recheck::Holds) => Ok(()),
        }
    }

    /// Wait on the viewer's half of the stream for up to `bound`, deciding on what arrives.
    async fn wait(
        &self,
        peer: &PeerId,
        shared: &Shared,
        recv: &mut RecvStream,
        bound: Duration,
        awaiting: Awaiting,
    ) -> Result<(), Ending> {
        // The bound is measured on the clock, not counted in slices.
        let start = self.runtime.now();
        while self.runtime.now().saturating_duration_since(start) < bound {
            self.check_due(peer, shared)?;
            let mut byte = [0u8; 1];
            match timeout(&*self.runtime, SCREEN_POLL, recv.read(&mut byte)).await {
                Some(Ok(Some(1))) if awaiting == Awaiting::Ack => return Ok(()),
                // A slice with nothing to read, or a byte this build does not expect: it goes on.
                None | Some(Ok(Some(_))) => {}
                Some(Ok(None) | Err(_)) => return Err(Ending::Silence),
            }
        }
        if awaiting == Awaiting::Ack {
            return Err(Ending::Silence);
        }
        Ok(())
    }

    /// Write one whole frame, answering whether any of it was written.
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
        let header = magic.len() + wire::HEADER_BYTES;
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

    /// Read until `bytes` holds `want` bytes, looking at the viewer's stop between slices.
    async fn fill(
        &self,
        recv: &mut RecvStream,
        bytes: &mut Vec<u8>,
        want: usize,
        budget: Duration,
        stop: Option<&Shared>,
    ) -> Result<(), Unread> {
        let start = self.runtime.now();
        while bytes.len() < want {
            if stop.is_some_and(Shared::stopped) {
                return Err(Unread::Stopped);
            }
            if self.runtime.now().saturating_duration_since(start) >= budget {
                return Err(Unread::Late {
                    begun: !bytes.is_empty(),
                });
            }
            if stream::read_upto(&*self.runtime, recv, bytes, want, SCREEN_POLL).await {
                return Err(Unread::Ended {
                    begun: !bytes.is_empty(),
                });
            }
        }
        Ok(())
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
            let taken = panic::catch_unwind(AssertUnwindSafe(|| frames.take(&shared.peer, body)))
                .unwrap_or(Taken::Refused);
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
        match timeout(&*self.runtime, SCREEN_POLL, recv.read(&mut byte)).await {
            None => return None,
            Some(Ok(Some(_))) => magic.push(byte[0]),
            Some(_) => return Some(Unread::Ended { begun: false }.outcome(traffic)),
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
        let mut written = 0;
        let mut waited = Duration::ZERO;
        loop {
            if written == bytes.len() {
                return Wrote::Whole;
            }
            if stop.is_some_and(Shared::stopped) || waited >= budget {
                return if written == 0 {
                    Wrote::Nothing
                } else {
                    Wrote::Partial
                };
            }
            match timeout(&*self.runtime, SCREEN_POLL, send.write(&bytes[written..])).await {
                Some(Ok(count)) if count > 0 => written += count,
                Some(_) => return Wrote::Broken,
                None => waited += SCREEN_POLL,
            }
        }
    }

    /// Answer one request on its own stream and finish it: nothing follows an answer.
    async fn reply(&self, send: SendStream, answer: &Answer) {
        stream::write_reply(&*self.runtime, send, &wire::answer(answer), SCREEN_WORD).await;
    }

    /// The views this machine runs, one per peer per direction.
    fn map(&self) -> MutexGuard<'_, BTreeMap<(PeerId, Direction), Arc<Shared>>> {
        self.running
            .lock()
            .expect("the running views are not poisoned")
    }

    /// Forget `shared`'s view, and only that one: a stop followed by a fresh start must not forget
    /// the new view.
    fn forget(&self, shared: &Shared) {
        let key = (shared.peer, shared.direction());
        let mut running = self.map();
        if running
            .get(&key)
            .is_some_and(|current| std::ptr::eq(Arc::as_ptr(current), shared))
        {
            running.remove(&key);
        }
    }

    fn live(&self, key: &(PeerId, Direction)) -> bool {
        self.map()
            .get(key)
            .is_some_and(|shared| !shared.state().is_over())
    }

    /// The view of this machine's screen `peer` runs, with the pair it was allowed under.
    fn watched(&self, peer: PeerId) -> Option<(Arc<Shared>, Pair)> {
        let running = self.map();
        let shared = running.get(&(peer, Direction::Watched))?;
        let Side::Watched { pair, .. } = &shared.side else {
            return None;
        };
        (!shared.state().is_over()).then(|| (Arc::clone(shared), pair.clone()))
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
            End::Unauthorised => Self::Unauthorised,
        }
    }
}

impl ViewRefusal {
    /// A pairing, a right, a layer decision and a record this machine will not use are a
    /// person's to repair; the rest are not.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Refused { step } => step.person_can_help(),
            Self::Unauthorised | Self::Locked | Self::NotPermitted => true,
            Self::NotConnected
            | Self::NoSink
            | Self::NoScreen
            | Self::TooManyStarts { .. }
            | Self::Failed
            | Self::Silent
            | Self::Unreadable => false,
        }
    }
}
