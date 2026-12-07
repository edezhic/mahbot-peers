//! The screen: a viewer asks, the watched machine clamps, and whole frames travel until one
//! side ends the view.
//!
//! # What this is
//!
//! The right "see the screen" is decided like every other right, and this is what serves it: a
//! viewer asks the far machine for its screen, the far machine captures whole frames while the
//! right holds and sends them, and the viewer hands each one to the product's sink. Nothing is
//! stored: a frame exists in memory from the capture to the sink and nowhere else, and the crate
//! keeps no file, no queue and no journal of its own. The crate cannot capture and does not try:
//! the product supplies a [`Capture`], and this layer asks it for one whole frame at a time, in
//! the product's own format. The bytes are a peer's bytes — the product decodes them as untrusted
//! input, exactly as it does a message body.
//!
//! # The direction of every fact
//!
//! The right lives on the watched machine and this layer makes the decision there, in the plan's
//! order: authenticate, right, the floor. The viewer's product asks no local rights
//! question and cannot answer one for the far side: it starts a view, and the answer — allowed or
//! refused, and why — is the outcome. There is no separate "ask" call on either side.
//!
//! What crosses the wire is a class, never a sentence: a refusal's words may have been written by
//! the far side, so [`ViewRefusal`] and [`ViewOutcome`] are closed sets the viewer words itself.
//! The watched machine's person-facing words stay on the watched machine.
//!
//! # The viewer drives, the watched machine clamps
//!
//! The viewer asks for a size and an interval ([`Want`]); the watched machine holds them inside its
//! own bounds — a size or a pace past [`MAX_FRAME_BYTES`] or [`MAX_INTERVAL`] is lowered, and a
//! pace below [`MIN_INTERVAL`] is raised to it — and its answer carries what it applied, so a
//! product renders at the pace the picture really arrives at. A viewer therefore cannot ask for a
//! pace the machine cannot keep, and cannot make every capture fail by asking for one millisecond.
//!
//! # Frames that never queue
//!
//! A frame is in flight until the viewer's sink takes it, and the viewer's acknowledgement is what
//! lets the next one be captured: at most one frame is ever outstanding, so a slow viewer costs a
//! stale picture rather than a backlog, and the channel can never hold more than one frame of the
//! connection's credit. That gate — not the cap — is what keeps a view from starving the pair's
//! other services; the cap bounds what the one frame may cost, and it is smaller than one stream's
//! window so a frame always fits the credit the viewer has already shown it will take. A picture
//! that cannot be sent is dropped before a single byte of it is written; a frame already begun is
//! finished, because a reliable stream cannot unsend, and one that cannot be finished ends the view
//! rather than leaving a half picture in front of every later frame. The guarantee is against a
//! slow or absent viewer, not against a hostile one: a viewer that takes frames and never reads can
//! only hurt itself.
//!
//! # What ends a view, and when
//!
//! One view per pair in each direction, and a request while the pair has no live connection fails
//! at once: a live picture is not a queue and a late one is worthless. A dropped connection ends
//! the view; it does not resume, and starting it again is the product's decision. The watched
//! machine re-reads its own right on the five-second round the keeper already runs, wherever the
//! view is waiting — between captures, while a frame waits for the viewer's acknowledgement, and
//! at the top of every pass — so a withdrawal, an expiring term or a rebind ends a view within
//! that round, and the documentation says so, because a person relies on it. A frame already
//! begun is finished first, because a reliable stream cannot unsend, and one already in flight
//! when the round ends may still arrive afterwards; the product discards it. No other
//! layer re-reads a right in the middle of an effect; the screen does, because a view is a live
//! picture of a person's screen and the right that allows it is the one thing that must stop it
//! rather than the next request.
//!
//! The watched machine's person can see that a view runs ([`Views::running`]), is told when one
//! starts and ends ([`Watcher`]), and can stop it by pair ([`Views::stop`], which stops the view of
//! this machine's screen; a view this machine started is stopped through its own [`View::stop`]).
//! A stop ends the current view and nothing else: it does not touch the right, so the pair keeps
//! whatever grant it holds and the viewer may ask again. A person who wants the watching to stop
//! for good withdraws the right, exactly as for any other right; every start is announced, so a
//! stop followed by a fresh request shows up as a new view.
//!
//! # The record
//!
//! One audit entry per allowed view, written by the watched machine before the first capture: a
//! machine with the right and no screen therefore leaves no "allowed" entry, and no screen is
//! captured before the act is authorised and recorded. If that entry cannot be written the view is
//! refused as [`ViewRefusal::Unauthorised`]. A refusal writes nothing here: it is either a rights
//! refusal, which the rights layer already records, or an answer about the watched machine's own
//! state, which is not an act against it. A person's stop is recorded too, once the view has
//! ended, and that is the one place where the person outranks the log: if the entry cannot be
//! written the view still ends.
//!
//! The record is read and the allowed entry written inside the inbox's task, on the thread that
//! serves the pair: all file work here is blocking, like the rest of this crate's storage. A record
//! another writer holds is a fault of the moment and is retried; nothing else is. A person's stop
//! is the one write on the caller's thread: [`Views::stop`] is a product's synchronous call, and
//! the entry it appends blocks that caller until it lands.
//!
//! # The right
//!
//! The right is [`Capability::SEE_SCREEN`](crate::peer::Capability::SEE_SCREEN), which states
//! what it covers and that this build serves watching only. A machine with no capture supply
//! cannot serve it: the rights decision refuses the grant, and refuses a row granted earlier at use
//! with [`Refusal::NotSupplied`](crate::peer::Refusal::NotSupplied), which is the recorded refusal
//! the viewer reads as [`ViewRefusal::Refused`] at the floor step. The layer reads the same
//! capture field the decision does, so a machine that never had one is refused there and the
//! answer a viewer sees is the decision's. The capability comes from the rights decision and
//! never from a request, which is what the `screen.capability_from_the_layer` invariant keeps
//! true.
//!
//! # What it is not
//!
//! No input: a click or a key is an act and acts are at most once, and continuous pointer motion
//! is not an at-most-once act. No datagrams and no unidirectional streams: a view is one
//! bidirectional stream inside the pair's connection, accepted by the inbox like every other
//! service, so the connection uses nothing it did not use before. No second capture per view: the
//! ceiling is per view, so several peers watching at once cost several captures, and a person
//! controls that by granting the right and by stopping a view.

mod wire;

pub(crate) use wire::REQUEST_MAGIC;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use quinn::{RecvStream, Runtime, SendStream, VarInt};

use crate::beacon::{sleep, timeout};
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

/// The most bytes one frame may have.
///
/// It is smaller than one stream's window (`crate::net::MAX_STREAM_BYTES`), so a frame always fits
/// the credit a viewer that took the previous one has already shown, and a pair running a view in
/// each direction with a transfer in each still fits the connection's receive window
/// (`crate::net::MAX_BUFFERED_BYTES`) — which is what keeps the gate's promise true: at most one
/// frame of the connection's credit is ever held by a view.
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// The fastest pace a view may run at.
///
/// A viewer asking for less is clamped up to it: a machine cannot capture faster than this, and a
/// viewer must not be able to make every capture fail by asking for one millisecond.
pub const MIN_INTERVAL: Duration = Duration::from_millis(200);

/// The slowest pace a view may run at.
///
/// A viewer asking for more is clamped down to it, which is what makes the stall bound's promise
/// true: a deliberately slow view is never cut off by its own pace, because no view's pace is
/// slower than this.
pub const MAX_INTERVAL: Duration = Duration::from_secs(5);

/// How long a view may make no progress before it ends.
///
/// It is a bound on *no progress*, not on a view's length: a capture supply that is producing
/// frames is never cut off, and a person a consent prompt is waiting for is not counted against it
/// at all — a supply that answers [`Captured::Waiting`] suspends this bound, because the honest
/// state is that the watched person is being asked. What spends it, and nothing else: on the
/// watched machine, a supply that keeps answering [`Captured::NotNow`], a supply whose every frame
/// is larger than the size the view applied, a frame body the stream will not take, and the
/// viewer's acknowledgement, which is waited for with a grace past this bound so a viewer that
/// gives up is heard as its own ending rather than timed out as a broken frame; on the viewer, a
/// sink that takes nothing, a frame or a word that began arriving and stopped, and an
/// acknowledgement it cannot write.
pub const SCREEN_STALL: Duration = Duration::from_secs(60);

/// How long a view may be silent before the viewer gives it up.
///
/// The viewer's own backstop, and only that: a watched machine that has frozen must not hold a
/// picture open for ever. It is not the bound that protects a person's consent prompt — that is
/// `SCREEN_STALL`, which a supply answering [`Captured::Waiting`] suspends — so a prompt longer
/// than this one is cut off, and the documentation says so rather than promising otherwise. A view
/// the watched machine ends by a word never reaches it; a live connection that carried nothing for
/// it ends the view as [`ViewOutcome::Unanswered`], which is the fact the viewer observed and not a
/// cause it inferred.
pub const SCREEN_SILENCE: Duration = Duration::from_secs(600);

/// How long a viewer waits for the watched machine's answer to its request.
///
/// The whole start is bounded by it — the wait for the binding exchange, the stream, the request
/// and the answer — and a budget that passes leaves the class of what it interrupted: nothing
/// arrived is [`ViewRefusal::Silent`] on a live connection and [`ViewRefusal::NotConnected`] when
/// the connection went first, and an answer cut short is [`ViewRefusal::Unreadable`] either way.
pub const SCREEN_START_BUDGET: Duration = Duration::from_secs(15);

/// How many views one peer may start on one machine in one `SCREEN_START_WINDOW`.
pub const MAX_SCREEN_STARTS: u32 = 6;

/// The window view starts are counted in, and the longest delay a throttle names.
///
/// A delay longer than the window it is measured in would be a peer holding a start back for
/// longer than its own limit, so a [`ViewRefusal::TooManyStarts`] is clamped to this.
pub const SCREEN_START_WINDOW: Duration = Duration::from_secs(60);

/// The margin the watched machine's acknowledgement wait keeps past the viewer's own stall bound,
/// so a viewer that gives up first ends the view itself rather than being timed out as a broken
/// frame.
const SCREEN_GRACE: Duration = Duration::from_secs(5);

/// How often a view looks away from what it is waiting on.
///
/// Every read a view makes, the acknowledgement it writes, and every wait the served side keeps —
/// for a pace, for a consent prompt, for the acknowledgement — is sliced by it, so a stop, an
/// ending or the round the right is re-read on is noticed within it rather than only at the next
/// frame. It is short because the things it bounds are a flag and a stream that is idle anyway.
/// The served side's writes of a frame's header and body are sliced too but carry no stop check,
/// because a picture already under way is finished rather than abandoned — a reliable stream
/// cannot unsend — and a frame that cannot be finished ends the view. What it cannot interrupt
/// either is a product call that has not returned: a sink inside its own [`Frames::take`], a
/// capture supply being asked.
const SCREEN_POLL: Duration = Duration::from_millis(100);

/// How often a machine waiting on its capture supply asks it again.
///
/// Slower than a sink's retry: a supply that is producing a frame, or a person a prompt is waiting
/// for, is not something to ask ten times a second.
const SCREEN_ASK: Duration = Duration::from_secs(1);

/// How long a frame waits for the stream to take its first byte.
///
/// Past it a picture that has written nothing is dropped and the next interval tried: nothing of it
/// is on the stream, so dropping it costs the stream nothing. A picture already begun is finished,
/// or the view ends as [`ViewOutcome::Unsent`]. It is short because the gate means the viewer has
/// just taken the previous frame, and the credit is therefore there.
const SCREEN_SEND: Duration = Duration::from_secs(1);

/// How long one answer or one end word waits for the stream to take it.
const SCREEN_WORD: Duration = Duration::from_secs(5);

/// The application code a viewer resets the stream with when it ends the view.
///
/// It is for whoever reads a trace, not for the watched machine, which learns only that the stream
/// went: a stop is not a frame — a frame already begun is finished, and a reader cannot tell a
/// frame from a frame in the middle of one — so the reset is how a viewer says "this view is over"
/// to a half it will not write on again.
const SCREEN_RESET_CODE: u32 = 1;

// The gate's promise, the clamp's, and the start's, checked where they are made: a frame fits one
// stream's window, two transfers and a view in each direction fit the connection's, the stall bound
// is longer than the slowest pace a view may run at, that pace is no longer than the round the
// right is re-read on — which is what makes "a view ends within the round" true rather than a
// sentence that a raised ceiling would quietly falsify — and the binding exchange bounds itself
// more tightly than a start, which is what makes a start's wait for it end before the start's own
// budget.
const _: () = assert!(MAX_FRAME_BYTES <= crate::net::MAX_STREAM_BYTES);
const _: () = assert!(
    2 * MAX_FRAME_BYTES + 2 * crate::net::MAX_STREAM_BYTES <= crate::net::MAX_BUFFERED_BYTES
);
const _: () = assert!(MAX_INTERVAL.as_secs() < SCREEN_STALL.as_secs());
const _: () = assert!(SCREEN_STALL.as_secs() < SCREEN_SILENCE.as_secs());
const _: () = assert!(MIN_INTERVAL.as_millis() < MAX_INTERVAL.as_millis());
const _: () = assert!(MAX_INTERVAL.as_millis() <= TRUST_POLL.as_millis());
const _: () =
    assert!(crate::peer::binding::EXCHANGE_BUDGET.as_secs() < SCREEN_START_BUDGET.as_secs());

/// The size and the pace a viewer asks for, and the pace and size the watched machine applied.
///
/// A viewer states what it will take; the watched machine holds it inside its own bounds — lowering
/// a size or a pace past the ceiling and raising a pace below the floor — and [`View::applied`] is
/// what it really is. Both are bounded by [`MAX_FRAME_BYTES`], [`MIN_INTERVAL`] and
/// [`MAX_INTERVAL`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Want {
    bytes: usize,
    every: Duration,
}

impl Want {
    /// The ask: the most bytes one frame may have, and how often the viewer wants one.
    ///
    /// Both are held to what any machine can keep when the ask is applied:
    /// [`Self::clamped`] lowers a size past [`MAX_FRAME_BYTES`] and a pace past
    /// [`MIN_INTERVAL`] or [`MAX_INTERVAL`].
    #[must_use]
    pub const fn new(bytes: usize, every: Duration) -> Self {
        Self { bytes, every }
    }

    /// The most bytes one frame may have.
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }

    /// How often the viewer wants a frame.
    #[must_use]
    pub const fn every(&self) -> Duration {
        self.every
    }

    /// The same ask, held to what any machine can keep: at least one byte and no more than the
    /// frame cap, and a pace between the fastest and the slowest one.
    #[must_use]
    pub fn clamped(self) -> Self {
        Self::new(
            self.bytes.clamp(1, MAX_FRAME_BYTES),
            self.every.clamp(MIN_INTERVAL, MAX_INTERVAL),
        )
    }
}

/// What this machine can do about its screen right now, asked without asking a person.
///
/// It is the pre-flight: the layer asks it before a view is recorded, so a machine with the right
/// and no screen leaves no "allowed" entry, and no screen is captured before the act is
/// authorised. It never prompts — a prompt is [`Capture::capture`]'s business, and it answers
/// [`Captured::Waiting`] while one is up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Available {
    /// A frame can be produced now, or after a person answers a prompt.
    Ready,
    /// This machine has no screen to capture.
    NoScreen,
    /// The screen is locked.
    Locked,
    /// The platform has refused capture.
    NotPermitted,
}

/// What one capture produced.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Captured {
    /// One whole frame, in the product's own format.
    Frame(Vec<u8>),
    /// Not ready this instant: ask again rather than block. It spends `SCREEN_STALL`, because a
    /// supply that never produces is a view that never shows anything.
    NotNow,
    /// A person is being asked — a consent prompt, a system permission — and the honest state is
    /// that the watched person is being asked. `SCREEN_STALL` does not run while this is the
    /// answer, because a prompt can take a person minutes and this design must not cut off the
    /// platforms that prompt; the viewer's own `SCREEN_SILENCE` still bounds the whole view.
    Waiting,
    /// This machine has no screen to capture.
    NoScreen,
    /// The screen is locked.
    Locked,
    /// The platform has refused capture.
    NotPermitted,
    /// The supply could not produce a frame, or panicked instead of answering. The class travels;
    /// the product's own reason is its own, and stays where it is known.
    Failed,
}

/// Where a view's frames come from: the product's capture supply.
///
/// The crate cannot capture — capture is an operating-system permission, a consent prompt, a
/// per-platform API and a display connection — so the product supplies it and this layer asks for
/// one whole frame at a time, telling it the clamped size and interval before each capture.
///
/// Both methods answer without blocking, for the reason [`Source`](crate::peer::Source) does: a
/// supply that blocked the runtime would stall the pair's other services. A supply that needs to
/// work asynchronously answers [`Captured::NotNow`] and is asked again.
///
/// A method that panics is contained too: the start is refused as [`ViewRefusal::Failed`], or the
/// view ends as [`ViewOutcome::CaptureFailed`], and the pair's runner and its traffic are
/// untouched. A panic is the product's own bug, and it is reported as a supply that failed rather
/// than as a screen this machine does not have.
pub trait Capture: Send + Sync {
    /// Whether this machine can capture at all, without asking a person.
    fn available(&self) -> Available;

    /// Capture one whole frame for `peer` at the size and pace the view was clamped to.
    fn capture(&self, peer: &Fingerprint, want: Want) -> Captured;
}

/// What the viewer's sink did with one frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Taken {
    /// The frame was taken and is the product's now.
    Accepted,
    /// Not now: the sink is not ready and the frame should be offered again rather than block. A
    /// sink that answers this stops the watched machine capturing, which is what keeps a slow
    /// viewer from costing a backlog. It spends `SCREEN_STALL`.
    NotNow,
    /// The sink will not take this frame, or panicked instead of answering. The watched machine
    /// learns only that the stream went — the viewer has no reason channel of its own — and the
    /// product's own reason stays where it is known.
    Refused,
}

/// Where a view's frames land: the product's sink on the viewer's machine.
///
/// The crate never stores a frame: it hands the bytes to this and takes back whether they were
/// taken. Every frame is a peer's bytes, in the product's own format, and is decoded as untrusted
/// input. The method answers without waiting, for the reason [`Sink`](crate::peer::Sink) does: the
/// watched machine is waiting on the acknowledgement the answer produces. A `take` that panics is
/// contained and counts as [`Taken::Refused`]: the view ends as [`ViewOutcome::SinkRefused`] and the
/// pair's runner and its traffic are untouched.
pub trait Frames: Send + Sync {
    /// Take one whole frame from `peer`, or say why not.
    fn take(&self, peer: &Fingerprint, frame: &[u8]) -> Taken;
}

/// Which way a view runs between this machine and a peer.
///
/// A pair can be both watching and being watched at once, so a view is named by the pair and this,
/// and never by the pair alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Direction {
    /// This machine watches the peer's screen.
    Watching,
    /// The peer watches this machine's screen.
    Watched,
}

/// One view this machine runs, as the product on either side sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Running {
    /// The peer.
    pub peer: Fingerprint,
    /// Which way the view runs.
    pub direction: Direction,
    /// The size and pace the watched machine applied.
    pub want: Want,
    /// How many frames it has carried: sent by the watched machine, taken by the viewer's sink.
    pub frames: u64,
}

/// The product's surface on the machine being watched: told when a view starts and ends.
///
/// It is called only for a view this machine **serves**, because that is the person's surface: the
/// machine that is being watched says so. The viewer's own surface is the [`View`] handle it
/// started. Every product callback in this crate is a supplied trait, and this is one: there are no
/// channels, and the layer never invents one.
///
/// Both methods answer without waiting, for the reason [`Capture`] does: they are called from the
/// task that serves the view — and `ended` from the product's own thread when it stops a view — so
/// a notice that blocked would stall the frame channel it is about. A notice that panics is
/// contained: the view goes on, and the pair's runner is untouched.
///
/// The two notices are not a matched pair, and either order can reach the product: an `ended` for a
/// view whose `started` it has not been given, and a `started` for a view it has already been told
/// ended. A product that tracks being watched therefore treats the first as the end of that view,
/// and the second as the start of one that is over.
pub trait Watcher: Send + Sync {
    /// A view of this machine's screen started.
    fn started(&self, view: &Running);

    /// A view of this machine's screen ended, however it ended.
    fn ended(&self, peer: &Fingerprint);
}

/// Where one of this machine's views stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ViewState {
    /// The view runs: how many frames it has carried so far.
    Running {
        /// Frames the watched machine sent and this machine's sink took.
        frames: u64,
    },
    /// It ended, and why.
    Ended {
        /// The cause, as its own class.
        outcome: ViewOutcome,
    },
}

impl ViewState {
    /// Whether nothing more will happen to this view.
    #[must_use]
    pub const fn is_over(&self) -> bool {
        matches!(self, Self::Ended { .. })
    }
}

/// Why a view ended.
///
/// A closed set, and every class names the fact this layer observed, never a cause it inferred: a
/// view that carried nothing for the stall bound says that and not why the supply was quiet, and a
/// task that ended without a cause of its own is [`Self::Unknown`] rather than a cause this machine
/// does not know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ViewOutcome {
    /// The viewer's own product stopped it, through [`View::stop`].
    Stopped,
    /// The pair's connection was gone when the viewer's view ended, which outranks the fact the
    /// stream would otherwise name for that moment: a half that went with no word, nothing arriving
    /// for the whole backstop, or an acknowledgement this machine could not write. A frame or a word
    /// already arriving keeps its own class, because that is the fact the bytes named.
    Dropped,
    /// The watched machine's half of the stream ended or was reset without a word, on a connection
    /// that stayed live.
    PeerGone,
    /// This machine could not write on the view's stream: on the viewer, the acknowledgement the
    /// next frame waits for; on the watched machine, the answer that says the view was allowed, or
    /// a frame it could not finish writing. It names this machine's own write and nothing else —
    /// what the other side was doing when it failed is not something this layer observed. A viewer
    /// that ends this way resets its half, so the watched machine ends its view at once rather than
    /// waiting out its stall bound.
    Unsent,
    /// The watched machine's half of the stream carried something this build does not take: a
    /// magic or a version it does not read, a frame larger than the size this view applied, or a
    /// word it cannot decode.
    Unreadable,
    /// The watched machine's half of the stream carried nothing for `SCREEN_SILENCE`, on a
    /// connection that stayed live. What the watched machine was doing in that time — frozen, or
    /// waiting on a person's consent prompt — is not something this machine knows.
    Unanswered,
    /// The view ended and this layer cannot say which cause it was. On the watched machine the
    /// stream ended, was reset, or a write on it broke, or the viewer stopped acknowledging what it
    /// was given; on either machine the task that ran the view ended without a cause of its own —
    /// a panic it did not catch, a task dropped with the machine. None of these is told to the
    /// viewer.
    Unknown,
    /// The right was withdrawn, at this moment.
    RightWithdrawn {
        /// When the right was withdrawn.
        at: Timestamp,
    },
    /// The right's term passed, at this moment.
    RightEnded {
        /// When the term ended.
        at: Timestamp,
    },
    /// The pair is bound to another assistant than the one the view was allowed under.
    Rebound,
    /// The record that allowed the view no longer supports it, however it stopped doing so. Which
    /// way it was is the watched machine's record; this layer reports the one fact it observed.
    PairGone,
    /// The watched machine's person stopped it.
    StoppedByWatch,
    /// The watched machine's capture failed: its supply answered that it could not produce a frame,
    /// or panicked instead of answering.
    CaptureFailed,
    /// The watched machine carried no picture this view would take for `SCREEN_STALL`. Why is not
    /// something the viewer observes.
    NoPicture,
    /// The screen locked while the view ran.
    ScreenLocked,
    /// The screen went away while the view ran.
    ScreenGone,
    /// The platform withdrew its permission while the view ran.
    NotPermitted,
    /// The watched machine's record for the viewer is not one it may decide from, so it could no
    /// longer decide and ended the view.
    Unauthorised,
    /// A frame of picture or a word began arriving and did not finish: the stream ended or was
    /// reset in the middle of one, or the rest of it did not arrive within `SCREEN_STALL`.
    FrameIncomplete,
    /// The viewer's own sink refused a frame: it answered [`Taken::Refused`], or panicked instead of
    /// answering.
    SinkRefused,
    /// The viewer's own sink took nothing for `SCREEN_STALL`.
    SinkQuiet,
}

impl ViewOutcome {
    /// Whether a person's act can change this: the one question every failure answers the same way.
    ///
    /// The viewer's or the watched machine's person stopping the view, a right, a rebinding, a
    /// record this machine will not decide from, and a person at the watched machine unlocking its
    /// screen or granting capture are a person's; a connection, a moment, another machine's bytes
    /// and either machine's supply are not.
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
///
/// A closed set, and the viewer words every one of them itself: a refusal's words may have been
/// written by the far side, so no sentence crosses the wire. [`Self::NotConnected`], [`Self::NoSink`]
/// and [`Self::Silent`] are this machine's own observations, [`Self::Unreadable`] is the exchange
/// carrying something this build does not read or the watched machine answering that it could not
/// read the request, and the rest are the watched machine's answer. A view that is already running
/// is not a refusal: [`ViewStart`] answers it as what happened.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewRefusal {
    /// The pair had no live connection when the start was made, or the connection went before any
    /// of the answer arrived. A live picture is not a queue: nothing is retried and nothing is
    /// queued.
    NotConnected,
    /// This machine was built with nowhere to put a frame.
    NoSink,
    /// The watched machine's rights refused, at this step: who you are, the right, or the floor.
    Refused {
        /// The step that refused.
        step: Step,
    },
    /// The watched machine has no screen to capture.
    NoScreen,
    /// The watched machine's screen is locked.
    Locked,
    /// The platform on the watched machine has refused capture.
    NotPermitted,
    /// The pair asked to start too many views in one window.
    TooManyStarts {
        /// How long to wait before asking again: at least
        /// [`MIN_THROTTLE_WAIT`](crate::peer::MIN_THROTTLE_WAIT), at most the service's own
        /// window.
        retry_after: Duration,
    },
    /// The watched machine could not authorise the view: the entry it must write first could not be
    /// written, or its record could not be read as one it may decide from. Nothing was captured.
    Unauthorised,
    /// The watched machine's screen supply panicked instead of answering whether it can capture, so
    /// that machine had no answer to give. Its product is broken; the machine is not.
    Failed,
    /// Nothing came back from the watched machine on a connection that stayed live: the pair's
    /// binding exchange did not finish, no stream could be opened, the request could not be
    /// written, or the answer's stream ended with nothing on it — whether the start's budget
    /// passed first or the stream ended first. A machine that answered anything at all is never
    /// this class, and a connection that closed is [`Self::NotConnected`].
    Silent,
    /// The exchange carried something this build does not read: the watched machine's answer, an
    /// answer that stopped part-way — its half ended, or a budget passed, before the frame was
    /// whole — or a request the watched machine could not decode and answered as much.
    Unreadable,
}

/// What asking for a view did.
///
/// A view already running for this pair in this direction is a status, not a refusal: nothing is
/// wrong, and a person has nothing to answer.
#[non_exhaustive]
#[derive(Debug)]
pub enum ViewStart {
    /// The view started; this handle reads its frames.
    Started(View),
    /// A view is already running for this pair in this direction, or one is being decided right
    /// now: either way there is nothing for a second start to do.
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

/// One of this machine's outgoing views, as the product holds it.
///
/// Cheap to clone: the state is shared with the task that reads the frames. Dropping the handle
/// does not stop the view and leaves nothing that can: [`Self::stop`] is the only way this
/// machine's product can end a view it started — [`Views::stop`] is the other direction's, and the
/// watched machine, a dropped connection and every other class end one without asking — so a
/// product keeps the handle for as long as it wants the picture.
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
    /// The peer whose screen this view shows.
    #[must_use]
    pub fn peer(&self) -> &Fingerprint {
        &self.shared.peer
    }

    /// The size and pace the watched machine applied, which is what the picture really arrives at.
    #[must_use]
    pub fn applied(&self) -> Want {
        self.shared.want
    }

    /// Where it stands now.
    #[must_use]
    pub fn state(&self) -> ViewState {
        self.shared.state()
    }

    /// Stop it, as this machine's own person stopping it does.
    ///
    /// The view ends at once, here or in the task reading it — whichever notices the flag first —
    /// and [`Self::state`] answers [`ViewOutcome::Stopped`] unless something ended it first, in
    /// which case the earlier cause stands. The watched machine is told within a tenth of a second
    /// of it: every read and write this task makes is sliced at that pace, so the stop is not
    /// parked behind a frame body being read, an acknowledgement or a consent prompt. What it
    /// cannot interrupt is a product call that has not returned — a sink inside its own
    /// [`Frames::take`], a capture supply being asked — and, on the watched machine, a frame
    /// already begun, which is finished rather than abandoned. A start that reaches the watched
    /// machine before it has noticed the stop is answered [`ViewStart::AlreadyRunning`], so a
    /// product that stops a view and starts another at once asks again rather than assuming the new
    /// one runs. Nothing of the right changes either way: the pair keeps whatever grant it holds,
    /// and a fresh start is a new view.
    pub fn stop(&self) {
        self.shared.stop();
        self.shared.finish(ViewOutcome::Stopped);
    }
}

/// Which side of a view this machine is on.
///
/// The pair is carried only by the side that serves a view, so a view's direction and its pair
/// cannot disagree: a watched view always has the pair it was allowed under, and a viewer's view
/// never has one.
enum Side {
    /// This machine watches the peer's screen.
    Viewer,
    /// The peer watches this machine's screen, under this pair.
    Watched {
        /// The pair the view was allowed under.
        pair: Pair,
        /// When the right was last re-read. One clock for every wait of the served side, so a
        /// viewer that holds each frame just under the round cannot stretch it to two.
        checked: Mutex<Instant>,
    },
}

/// What one view's task and its handles share.
struct Shared {
    peer: Fingerprint,
    side: Side,
    want: Want,
    /// How many frames the view has carried: the one place the count is kept.
    frames: AtomicU64,
    stopping: AtomicBool,
    /// `None` while the view runs, and the cause once it ended. The first writer wins: a stop by
    /// this machine's person is as final as a drop.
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
    ///
    /// The first ask is the one that records a person's stop. The stop ends the view where it is
    /// asked ([`Views::stop`]) and the served task ends it as soon as it sees the flag, whichever
    /// comes first, so a later ask finds a view that has already ended and has no act of its own to
    /// record.
    fn stop(&self) -> bool {
        !self.stopping.swap(true, Ordering::SeqCst)
    }

    fn stopped(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// Write the outcome, unless the view already ended: whatever was noticed first is the cause.
    /// Answers whether this call is the one that ended the view.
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

/// Why a view the watched machine was serving ended, as the watched machine says it.
enum Ending {
    /// The viewer is told, with this word.
    Word(End),
    /// This machine could not finish writing on the view's half: a frame it had begun is one a
    /// reliable stream cannot unsend, and there is no word to tell the viewer with.
    Unsent,
    /// The view ended with no word for the viewer; [`ViewOutcome::Unknown`] is the class it
    /// becomes, and names the causes this layer cannot tell apart.
    Silence,
}

/// What one request got: the answer to send, and the view to serve when it was allowed.
struct Claimed {
    answer: Answer,
    /// The registered view and the supply that serves it.
    view: Option<(Arc<Shared>, Arc<dyn Capture>)>,
}

impl Claimed {
    /// A request answered without a view.
    fn refused(answer: Answer) -> Self {
        Self { answer, view: None }
    }
}

/// One view's place in one direction, claimed while it is being decided and given back however the
/// decision ends.
struct Claim<'a> {
    claiming: &'a Mutex<BTreeSet<(PeerId, Direction)>>,
    key: (PeerId, Direction),
}

impl<'a> Claim<'a> {
    /// Take `key`'s claim, or `None` when that view is already being decided.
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

/// What one write of a frame's bytes produced.
enum Wrote {
    /// Every byte was accepted.
    Whole,
    /// Nothing was accepted: the budget passed, or the viewer stopped, before the first byte.
    Nothing,
    /// Some bytes were accepted and the rest were not.
    Partial,
    /// The stream is closed or reset.
    Broken,
}

/// Why a read of a view's stream produced none of the bytes it was asked for.
///
/// The stream ending and the budget passing are two facts, not one: an ending is the watched
/// machine's half going away, and a budget is this machine's own patience, and a caller that has
/// to name one of them cannot do it from a class that says either. Both carry whether any of the
/// frame had arrived, which is the other fact a caller needs: nothing at all is a far side that
/// said nothing, and a fragment is a frame this build could not finish.
#[derive(Clone, Copy)]
enum Unread {
    /// The viewer's own product stopped the view first.
    Stopped,
    /// The stream ended or was reset before the bytes arrived.
    Ended {
        /// Whether any byte of the frame arrived before the stream went.
        begun: bool,
    },
    /// The budget passed with the bytes still missing.
    Late {
        /// Whether any byte of the frame arrived before the budget went.
        begun: bool,
    },
    /// The bytes are not a frame this build reads: another magic or version, or a body longer than
    /// the caller takes.
    Unreadable,
}

impl Unread {
    /// What one failed read means, wherever it was read: the same bytes never name two facts.
    fn outcome(self, traffic: &Traffic) -> ViewOutcome {
        match self {
            Self::Stopped => ViewOutcome::Stopped,
            // The half went with nothing of a frame on it: the watched machine's view ended without
            // a word, whatever ended it.
            Self::Ended { begun: false } => unless_closed(traffic, ViewOutcome::PeerGone),
            // Nothing arrived for the whole backstop on a connection that stayed live.
            Self::Late { begun: false } => unless_closed(traffic, ViewOutcome::Unanswered),
            // A frame or a word that began arriving and stopped.
            Self::Ended { begun: true } | Self::Late { begun: true } => {
                ViewOutcome::FrameIncomplete
            }
            // Bytes that are not a frame this build reads.
            Self::Unreadable => ViewOutcome::Unreadable,
        }
    }
}

/// What the watched machine's half of the stream carries next.
enum Carried {
    /// One frame of picture, in the product's own format.
    Picture(Vec<u8>),
    /// The word that ends the view.
    End(End),
}

/// What one of the watched side's waits is waiting for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Awaiting {
    /// The viewer's acknowledgement of the frame just written: a `1` byte ends the wait, and a
    /// wait that runs out its bound is a viewer that never took the frame.
    Ack,
    /// A pace, or a person being asked: a byte this build does not expect is ignored and the wait
    /// runs out its bound.
    Pace,
}

/// One view's registration, given back when the task that serves it goes away, however it goes
/// away: a return, an error, or a panic the layer did not catch.
///
/// The transfer layer's own place is the precedent: a task that panicked would otherwise leave
/// `Views::running` naming a view that is not there, and every later start for the pair refused
/// as already running. A task ends its own view here and nowhere else, and only supplies a cause
/// when it knows one: a view that ended with a cause of its own has already been concluded.
struct Place {
    views: Arc<Views>,
    shared: Arc<Shared>,
    /// The cause the task knows, set before the guard drops when the task is about to end the view
    /// itself; `None` leaves the fallback to a task that died without one.
    outcome: Option<ViewOutcome>,
}

impl Drop for Place {
    fn drop(&mut self) {
        // A task that ends without a cause of its own is one this layer cannot name: an ending
        // with no word for the viewer (`Ending::Silence`), a panic it did not catch, or a task
        // dropped with the machine. The class says so rather than naming a cause this machine does
        // not know.
        let outcome = self.outcome.unwrap_or(ViewOutcome::Unknown);
        self.views.conclude(&self.shared, outcome);
        self.views.forget(&self.shared);
    }
}

/// The screen layer: the viewer's starts and the watched machine's service, over one root.
pub struct Views {
    rights: Rights,
    floor: Arc<dyn Floor>,
    moment: Arc<dyn Moment>,
    capture: Option<Arc<dyn Capture>>,
    frames: Option<Arc<dyn Frames>>,
    watcher: Option<Arc<dyn Watcher>>,
    runtime: Arc<dyn Runtime>,
    /// The views this machine runs now, one per peer per direction.
    running: Mutex<BTreeMap<(PeerId, Direction), Arc<Shared>>>,
    /// The views being decided right now, one per pair per direction, so that "no view runs" and
    /// "this view runs" are one step for a view.
    ///
    /// Per view, not one lock for the machine: a decision reads a record, appends to the log and
    /// asks the product's capture supply, and one start must not hold another while it does.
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

/// `live`, unless the pair's connection is gone: a connection that closed is the pair's own fact
/// and outranks whatever the caller would otherwise name.
fn unless_closed(traffic: &Traffic, live: ViewOutcome) -> ViewOutcome {
    if closed(traffic) {
        ViewOutcome::Dropped
    } else {
        live
    }
}

/// Whether the pair's connection is gone: what a stream that produced nothing means differs with
/// it, and each caller names the fact it observed for a live one.
fn closed(traffic: &Traffic) -> bool {
    traffic.connection().close_reason().is_some()
}

impl Views {
    /// Build the layer over the records and the log the decision reads, and the product's
    /// supplies.
    ///
    /// The records and the log must be built from the **same** storage root, and the floor and the
    /// moment must be the ones every other layer was given: a floor that differs would allow a
    /// view and refuse a file in one place and not the other. `capture` is the watched machine's
    /// supply, and `None` there is a machine that cannot serve "see the screen" — the rights
    /// decision refuses the grant, and refuses a row granted earlier at use with
    /// [`Refusal::NotSupplied`](crate::peer::Refusal::NotSupplied), which is the recorded refusal
    /// the viewer reads as [`ViewRefusal::Refused`] at the floor step. The frame sink and the
    /// watcher are the viewer's and the watched machine's product surfaces.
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
            // The capture this layer was handed is what serves "see the screen": a machine without
            // one is refused the grant. The machine's own `Rights` is built from the same field,
            // so the grant and the use agree.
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
    ///
    /// A view this machine serves is what its person is shown: for which peer, at what size and
    /// pace, and how many frames it has carried. A view this machine started is listed once it
    /// runs, and the listing is the only public view of one that a product has left if it dropped
    /// its [`View`] handle — which is why the handle is worth keeping: a listing cannot stop what
    /// it names, and a start still waiting for its answer is not listed at all. A pair that is both
    /// watching and being watched appears twice, once per [`Direction`].
    #[must_use]
    pub fn running(&self) -> Vec<Running> {
        self.map()
            .values()
            .filter(|shared| !shared.state().is_over())
            .map(|shared| shared.running())
            .collect()
    }

    /// Stop the view of this machine's screen that `peer` runs.
    ///
    /// This is the watched side's stop, and the only one: a view this machine started is stopped
    /// through its own [`View::stop`], so a pair that is both watching and being watched has one
    /// call per direction and neither is ambiguous.
    ///
    /// The view ends here at once, or in the task serving it as soon as that task sees the flag,
    /// whichever comes first: [`Self::running`] no longer lists it, its person is told it ended,
    /// and a fresh start is not refused. The state and the one notice are written once, by
    /// whichever got there first. The viewer is told why within a tenth of a second, with the same
    /// waits it cannot interrupt.
    ///
    /// The act is recorded after the view has ended, by the first stop that asks, whichever task
    /// ends it: a person's stop outranks the log, so an entry that cannot be written is left behind
    /// and the view ends anyway. That append is blocking, on the caller's thread. It is recorded
    /// even when another cause — a withdrawal, a capture that failed — ended the view in the
    /// instant between finding it and asking, because what it says is that a person stopped a view
    /// they found running. One entry per stop, however many times the product asks. Answers whether
    /// there was a view to stop: one that already ended is answered as nothing to stop, not as a
    /// fault.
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

    /// Start one view of `peer`'s screen and answer the handle that reads it.
    ///
    /// This is the machine runner's path — it takes the manager no product can name — and the
    /// product's verb is [`Machine::view`](crate::peer::Machine::view).
    ///
    /// The request goes on the pair's live connection and nowhere else: a pair with no connection
    /// answers [`ViewRefusal::NotConnected`] at once, because a live picture is not a queue. The
    /// answer carries the size and pace the watched machine applied, and the frames follow on the
    /// same stream until one side ends the view.
    ///
    /// # Errors
    ///
    /// A [`ViewRefusal`], which names the cause.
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

    /// Ask the watched machine for a view on the pair's connection, and answer the clamp it
    /// applied with the stream the frames will arrive on.
    ///
    /// One budget for the whole ask: the wait for the binding exchange, the stream, the request
    /// and the answer all draw on `SCREEN_START_BUDGET`, so a slow exchange cannot hand the
    /// request a second allowance. A start whose connection is gone before any of the answer
    /// arrived is [`ViewRefusal::NotConnected`]; one whose budget passes on a live connection with
    /// nothing arrived is [`ViewRefusal::Silent`]; one answered with bytes this build does not
    /// read, or with an answer that stopped part-way, is [`ViewRefusal::Unreadable`].
    async fn ask(
        &self,
        traffic: &Traffic,
        asked: Want,
    ) -> Result<Option<(Want, SendStream, RecvStream)>, ViewRefusal> {
        let connection = traffic.connection().clone();
        let runtime = Arc::clone(&self.runtime);
        let deadline = self.runtime.now() + SCREEN_START_BUDGET;
        let left = || deadline.saturating_duration_since(self.runtime.now());
        // What a failed start means: a connection that closed is the pair's own fact and outranks
        // the failure the caller would otherwise name for a live one.
        let unanswered = |live: ViewRefusal| {
            if closed(traffic) {
                ViewRefusal::NotConnected
            } else {
                live
            }
        };
        // The binding exchange owns the first stream a kept connection carries, so a start waits
        // for it: a stream opened before it would be taken for the exchange's, and the viewer would
        // read the peer's binding fact as its answer.
        while !traffic.exchange_done() {
            if closed(traffic) {
                return Err(ViewRefusal::NotConnected);
            }
            // The exchange bounds itself by `EXCHANGE_BUDGET`, which is shorter than this budget, so
            // this wait ends there; the check is the backstop for an exchange task that never landed.
            if left().is_zero() {
                return Err(unanswered(ViewRefusal::Silent));
            }
            sleep(&*runtime, SCREEN_POLL).await;
        }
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
                // An answer that arrived and cannot be read is not a machine that said nothing,
                // whether it is a frame this build does not take or one that stopped half way: a
                // connection closing after it does not change what arrived.
                Unread::Unreadable
                | Unread::Ended { begun: true }
                | Unread::Late { begun: true } => ViewRefusal::Unreadable,
                // Nothing arrived: a stream that ended before any answer did, or a budget that
                // passed. A start is nobody's to stop, so the stop flag cannot end this read.
                Unread::Stopped
                | Unread::Ended { begun: false }
                | Unread::Late { begun: false } => unanswered(ViewRefusal::Silent),
            })?;
        let Some(answer) = wire::decode_answer(&body) else {
            return Err(ViewRefusal::Unreadable);
        };
        Ok(match answer {
            // The watched machine may claim any clamp it likes; this machine holds it to what it
            // asked for and to its own bounds, so a peer can neither report a size or a pace this
            // build would not have taken nor raise either past the ask.
            Answer::Allowed { want } => Some((
                Want::new(
                    want.bytes().min(asked.bytes()),
                    want.every().max(asked.every()),
                )
                .clamped(),
                send,
                recv,
            )),
            // A view already running on the watched machine is what happened, not a refusal.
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
    ///
    /// This is the inbox's path: one stream, one task, and every answer on that stream. A fault of
    /// the moment — a record another writer holds, a log that cannot be read this instant — is
    /// returned for the service to retry; every other fault is answered on the stream and ends
    /// there, because a view's faults are outcomes and never decisions: no screen failure may end
    /// the pair's runner or the services it carries.
    pub(crate) async fn receive(
        self: &Arc<Self>,
        peer: PeerId,
        traffic: Traffic,
        mut send: SendStream,
        mut recv: RecvStream,
        prefix: Vec<u8>,
    ) -> Result<(), RightsError> {
        // Counted at the request's first bytes, before the rest of it is read, so a peer that
        // dribbles one still spends a start; [`Windows::admit`] says where each service counts.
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
            // A request this build cannot read is answered as much: a viewer must not be left to
            // report a machine that stayed silent about one that did answer.
            Err(Unread::Unreadable) => {
                self.reply(send, &Answer::Unreadable).await;
                return Ok(());
            }
            // The request never arrived whole, or the viewer stopped: nobody is left to answer.
            Err(Unread::Stopped | Unread::Ended { .. } | Unread::Late { .. }) => return Ok(()),
        };
        let Some(want) = wire::decode_request(&request) else {
            self.reply(send, &Answer::Unreadable).await;
            return Ok(());
        };
        // The decision is stamped when it is made, not when the request began arriving: a peer
        // that dribbles its request must not be authorised under a term that expired while it
        // did.
        let Claimed { answer, view } = self.claim(peer, want, self.moment.now())?;
        let Some((shared, capture)) = view else {
            // A refused answer, or one the viewer left before it heard: there is no view to end.
            self.reply(send, &answer).await;
            return Ok(());
        };
        let mut place = Place {
            views: Arc::clone(self),
            shared: Arc::clone(&shared),
            outcome: None,
        };
        // The person is told the view started before the viewer is told it was allowed: a view that
        // is registered is one the log already holds as allowed, so an answer that never arrives
        // leaves a start and an end rather than a silence about an act that happened.
        self.announce_start(&shared);
        // The answer is written without finishing the stream: the frames and the end word follow
        // it on the same half.
        if !stream::write_whole(
            &*self.runtime,
            &mut send,
            &wire::answer(&answer),
            SCREEN_WORD,
        )
        .await
        {
            // The answer would not go: this machine's own half failed, and what the viewer was
            // doing is not something this layer observed.
            place.outcome = Some(ViewOutcome::Unsent);
            return Ok(());
        }
        match self
            .serve(&peer, &traffic, &shared, &*capture, &mut send, &mut recv)
            .await
        {
            Ending::Word(end) => {
                // The view ends, and its person is told, before the viewer is told why: the word
                // may take a moment to write, and a view that is over must not still be listed.
                place.outcome = Some(end.clone().into());
                drop(place);
                let _ =
                    stream::write_whole(&*self.runtime, &mut send, &wire::end(&end), SCREEN_WORD)
                        .await;
            }
            // A frame this machine could not finish writing: the fact is this machine's own, and
            // there is no word to tell the viewer with.
            Ending::Unsent => place.outcome = Some(ViewOutcome::Unsent),
            // No word went to the viewer, so the guard records the class for a view that ended
            // without the viewer being told why, and the person's notice carries no cause.
            Ending::Silence => {}
        }
        let _ = send.finish();
        Ok(())
    }

    /// Tell the watched machine's person that a view of its screen started, and nothing when the
    /// product supplied no [`Watcher`].
    fn announce_start(&self, shared: &Shared) {
        if let Some(watcher) = &self.watcher {
            // A product's notice is not a decision: a panic in it must not take the pair's
            // runner down, and the view it names goes on.
            let _ = panic::catch_unwind(AssertUnwindSafe(|| watcher.started(&shared.running())));
        }
    }

    /// Tell the watched machine's person that a view of its screen ended.
    fn announce_end(&self, shared: &Shared) {
        if let Some(watcher) = &self.watcher {
            let _ = panic::catch_unwind(AssertUnwindSafe(|| watcher.ended(&shared.peer)));
        }
    }

    /// End the view with `outcome`, unless something else ended it first, and answer whether this
    /// call is the one that did.
    ///
    /// This is the one place a **served** view's state and notice are written, so the person told
    /// a view of their screen started is told it ended exactly once. A viewer's view is ended by
    /// its own task, or by [`View::stop`], which holds no `Views` and finishes the state itself.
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
    ///
    /// The claim is held for the whole decision, so the check that no view runs and the
    /// registration that makes one run are one step for the pair: two requests that arrive
    /// together cannot both be allowed, and the loser cannot unregister the winner. The log entry
    /// is written before the answer and before the first capture.
    fn claim(&self, peer: PeerId, want: Want, now: Timestamp) -> Result<Claimed, RightsError> {
        let key = (peer, Direction::Watched);
        let Some(_claim) = Claim::take(&self.claiming, key) else {
            // A second request for the pair while the first is being decided: the closed set's
            // answer for a view that is there, or about to be, is this one.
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
            // Nobody proved which pair this is, so the authenticate step is the answer.
            Admission::Unbound => {
                return Ok(Claimed::refused(Answer::Refused {
                    step: Step::Authenticate,
                }));
            }
        };
        // The decision refuses a capability this machine cannot serve, and the supply it reads is
        // this same field, so an allowed admission is a machine with a capture.
        let capture = self
            .capture
            .clone()
            .expect("a view is allowed only when this machine has a capture");
        // The pre-flight never prompts. A supply that panics in it has no answer to give — the
        // machine may well have a screen — so the refusal names the failure and not a screen the
        // watched machine never said it lacked: a product's panic must not take the pair's runner
        // down, and must not be reported as a fact it did not state either.
        match panic::catch_unwind(AssertUnwindSafe(|| capture.available())) {
            Ok(Available::Ready) => {}
            Ok(Available::NoScreen) => return Ok(Claimed::refused(Answer::NoScreen)),
            Ok(Available::Locked) => return Ok(Claimed::refused(Answer::Locked)),
            Ok(Available::NotPermitted) => return Ok(Claimed::refused(Answer::NotPermitted)),
            Err(_) => return Ok(Claimed::refused(Answer::Failed)),
        }
        let applied = want.clamped();
        // The act is recorded before the first capture, so a machine with the right and no screen
        // leaves no "allowed" entry, and no screen is captured before the act is authorised.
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
                // The clock starts one pace back, so the first re-read falls a pace before the
                // first full round rather than on it: the view's check and the keeper's round are
                // not in lockstep, and a record that turns unreadable between two rounds is found
                // by the reader looking for it.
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
    ///
    /// The right is re-read on the keeper's round from whichever wait the view is in — between
    /// captures, inside the acknowledgement wait, and at the top of every pass — so neither a slow
    /// capture nor a viewer that holds a frame keeps a view alive past it.
    async fn serve(
        &self,
        peer: &PeerId,
        traffic: &Traffic,
        shared: &Shared,
        capture: &dyn Capture,
        send: &mut SendStream,
        recv: &mut RecvStream,
    ) -> Ending {
        // The view holds a round for its whole life, so the keeper reads it as the pair's use
        // only once a frame is on the stream: a view that has written nothing yet is, for the
        // keeper, a connection that carried nothing.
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
            // Nothing the viewer could see for the stall bound ends the view, whether the supply
            // had nothing to show or only something larger than the viewer will take. A prompt
            // moves `quiet` and is never counted against it.
            if now.saturating_duration_since(quiet) >= SCREEN_STALL {
                return Ending::Word(End::NoPicture);
            }
            if let Some(wait) = (last + shared.want.every()).checked_duration_since(now)
                && !wait.is_zero()
            {
                // The pause is also where a viewer that left is noticed: a prompt belongs to the
                // person, and it should not outlive the view that asked for it.
                if let Err(ending) = self.wait(peer, shared, recv, wait, Awaiting::Pace).await {
                    return ending;
                }
                continue;
            }
            // A supply that panics is a capture that failed, not a pair that stops serving: a
            // view's faults are outcomes and never decisions.
            let captured =
                panic::catch_unwind(AssertUnwindSafe(|| capture.capture(&peer_key, shared.want)))
                    .unwrap_or(Captured::Failed);
            match captured {
                Captured::Frame(bytes) => {
                    last = self.runtime.now();
                    // A frame over the size the viewer will take is dropped before a byte of it
                    // is written, and counts for nothing: the stall clock is not moved, so a
                    // supply that only ever produces one ends as a capture that showed nothing.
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
                    // A person is being asked: the stall bound does not run while that is the
                    // honest state, and the viewer is not left with a dead picture for ever
                    // because its own silence bound is longer than a prompt.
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

    /// Re-read the right if a round has passed since the last read, whichever wait of the view
    /// gets here first.
    ///
    /// One clock, not one per wait: a viewer that holds each frame just under the round would
    /// otherwise reset the acknowledgement wait's clock every frame and stretch the round to two.
    /// A person's stop needs no round at all: the flag is this machine's own, so the check it
    /// asks for is made at once.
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
    ///
    /// This is the crate's one mid-effect rights read, and it is the screen's because a view is a
    /// live picture of a person's screen: the grant that allows it is the thing that must stop it,
    /// not the next request. The binding check is the one [`Rights::decide`] applies, so a rebind
    /// ends a view exactly as it ends a right.
    fn check(&self, peer: &PeerId, pair: &Pair, shared: &Shared) -> Result<(), Ending> {
        if shared.stopped() {
            return Err(Ending::Word(End::StoppedByWatch));
        }
        match self.rights.screen_standing(peer, pair, self.moment.now()) {
            Ok(Recheck::Withdrawn { at }) => Err(Ending::Word(End::RightWithdrawn { at })),
            Ok(Recheck::Ended { at }) => Err(Ending::Word(End::RightEnded { at })),
            Ok(Recheck::Rebound) => Err(Ending::Word(End::Rebound)),
            Ok(Recheck::Gone) => Err(Ending::Word(End::PairGone)),
            // A fault of the moment is not an answer: the record is read again on the next round,
            // and a view is not ended by a lock another writer holds. Anything else is a record
            // this build may not decide from, which the admission refuses as well.
            Err(error) if error.deferrable() => Ok(()),
            Err(_) => Err(Ending::Word(End::Unauthorised)),
            Ok(Recheck::Holds) => Ok(()),
        }
    }

    /// Wait on the viewer's half of the stream for up to `bound`, deciding the view while it waits.
    ///
    /// A frame is in flight until the viewer's sink takes it, and a sink may hold one for as long
    /// as its product likes; the wait is therefore where the right, the person's stop and the
    /// viewer's departure are noticed, rather than only at the top of the loop. It is also the
    /// pause that keeps the pace, and the wait on a consent prompt — the three are one loop, so
    /// there is one place a view decides whether it may go on. A viewer that never acknowledges is
    /// not waited on past `SCREEN_STALL` plus [`SCREEN_GRACE`]: a bound that runs out while
    /// waiting for the acknowledgement is a stream that said nothing, and ends the view rather than
    /// counting a frame nobody took. The loop is sliced at [`SCREEN_POLL`] so a stop and the round
    /// are seen inside it rather than after it.
    async fn wait(
        &self,
        peer: &PeerId,
        shared: &Shared,
        recv: &mut RecvStream,
        bound: Duration,
        awaiting: Awaiting,
    ) -> Result<(), Ending> {
        // The bound is measured on the clock, not counted in slices: a slice that reads a byte this
        // build does not expect ends early, so a count would not be the bound it looks like.
        let start = self.runtime.now();
        while self.runtime.now().saturating_duration_since(start) < bound {
            self.check_due(peer, shared)?;
            let mut byte = [0u8; 1];
            match timeout(&*self.runtime, SCREEN_POLL, recv.read(&mut byte)).await {
                Some(Ok(Some(1))) if awaiting == Awaiting::Ack => return Ok(()),
                // A slice with nothing to read, or a byte this build does not expect: the viewer
                // is still there.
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
    ///
    /// `false` is a picture dropped before a single byte of it: the viewer's credit is not there,
    /// so the picture is worthless and the next interval is tried. A frame already begun must
    /// finish, because a reliable stream cannot unsend, and one that cannot is a broken picture in
    /// front of every later frame.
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
            // A frame that cannot state itself is one this machine could not write; a stream that
            // went is [`Wrote::Broken`]'s own fact.
            Wrote::Partial => return Err(Ending::Unsent),
            Wrote::Broken => return Err(Ending::Silence),
        }
        traffic.took();
        match self.write(send, bytes, SCREEN_STALL, None).await {
            Wrote::Whole => Ok(true),
            Wrote::Broken => Err(Ending::Silence),
            // Some of the frame is on the stream and the rest is not, or the header is and no body
            // is: the picture is broken either way, and the fact is this machine's own write.
            Wrote::Nothing | Wrote::Partial => Err(Ending::Unsent),
        }
    }

    /// The viewer's loop: read a frame, hand it to the sink, acknowledge it, and repeat.
    async fn read_frames(
        &self,
        traffic: &Traffic,
        mut send: SendStream,
        mut recv: RecvStream,
        shared: &Shared,
        frames: &dyn Frames,
    ) -> ViewOutcome {
        // The same hold as the served side's, for the same reason: a frame the sink takes counts as
        // the pair's use.
        let _round = traffic.round();
        let outcome = self
            .frames_loop(traffic, &mut send, &mut recv, shared, frames)
            .await;
        // A reset is how the watched machine is told the view is over. It is skipped when the
        // connection is gone, and when the watched machine's own half went with no word: there is
        // nothing left to tell in either case.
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
            // The picture is the sink's from here on: it is counted before the acknowledgement, so
            // a viewer whose acknowledgement fails still counts the frame it took.
            shared.count();
            traffic.took();
            match self.write(send, &[1u8], SCREEN_STALL, Some(shared)).await {
                Wrote::Whole => {}
                _ if shared.stopped() => return ViewOutcome::Stopped,
                // The acknowledgement could not be written, but the watched machine may have ended
                // the view at the same moment: its own word is the cause if it is there, and what
                // it said otherwise is the same class it would have been at the top of the loop.
                _ => {
                    if let Some(outcome) = self.heard(recv, shared, traffic).await {
                        return outcome;
                    }
                    // Nothing was heard within the slice: this machine's own write is the only fact,
                    // and a connection that closed outranks it.
                    return unless_closed(traffic, ViewOutcome::Unsent);
                }
            }
        }
    }

    /// Read whichever frame the watched machine's half carries next.
    ///
    /// The viewer reads a magic before it knows which frame it has, and a frame of picture states
    /// its size inside it. The first byte may take as long as a person takes to answer a prompt, up
    /// to `SCREEN_SILENCE`; everything after it is a frame in flight and is held to
    /// `SCREEN_STALL`.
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
            // The watched machine is held to the clamp it published: a body larger than the size
            // this view applied is a stream this build does not take, whatever the wire's own cap
            // allows.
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
    ///
    /// A frame is read by the length its own header states, never to the end of the stream: a
    /// view's stream stays open for the frames and the words that follow the one being read.
    /// `bytes` is what the caller has already read of it — the inbox's prefix for a request, the
    /// magic for a word whose opening was read to tell it from a frame of picture — and `cap` is
    /// the largest body this caller takes. One budget covers the header and the body, so a far side
    /// that dribbles the header cannot give itself a second allowance. The ways it can fail — the
    /// stream ending before any of the frame arrived, ending half way through it, a budget that
    /// passes, the viewer's stop, and bytes that are not this frame — stay separate facts, so a
    /// caller that has to name one of them can.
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
        // A frame is exactly the length its header states. A caller's prefix that ran past it —
        // the viewer reads a magic before it knows which frame it has — is cut here rather than
        // read as a frame that never arrives.
        bytes.truncate(whole);
        Ok(bytes.split_off(header))
    }

    /// Read the rest of an end word whose magic has already been read, and answer what it says.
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
    ///
    /// The slices are what let a stop reach the watched machine while it waits on a capture or a
    /// consent prompt: without them this task would be parked on the stream for as long as
    /// `SCREEN_SILENCE`, and the far side's prompt would outlive the view that asked for it. The
    /// budget is measured on the clock, and `begun` answers whether any byte of the frame is there
    /// — a caller's prefix is part of the frame it reads.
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
    ///
    /// The wait is also where the watched machine's ending is heard: while the sink holds a frame
    /// the watched machine may still end the view — its right withdrawn, its person's stop — and
    /// the word reaches the viewer here rather than after an acknowledgement it never gives.
    async fn take(
        &self,
        traffic: &Traffic,
        recv: &mut RecvStream,
        frames: &dyn Frames,
        shared: &Shared,
        body: &[u8],
    ) -> Result<(), ViewOutcome> {
        // The bound is measured on the clock, not counted in slices: the wait for an end word
        // inside one pass may take the stall bound itself, so a count of slices would not be the
        // bound it looks like.
        let start = self.runtime.now();
        loop {
            // A sink that panics is a sink that refused: a product's panic must not take the
            // pair's runner down, and the watched machine is told the viewer failed.
            let taken = panic::catch_unwind(AssertUnwindSafe(|| frames.take(&shared.peer, body)))
                .unwrap_or(Taken::Refused);
            match taken {
                Taken::Accepted => return Ok(()),
                Taken::Refused => return Err(ViewOutcome::SinkRefused),
                Taken::NotNow => {
                    // A sink that holds a frame must not keep a stopped view alive: the stop is
                    // this machine's own and outranks a picture its product is still chewing on.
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

    /// Listen for one end word, answering the outcome it names, or `None` when nothing arrived
    /// within [`SCREEN_POLL`].
    ///
    /// The watched machine's half carries nothing else while a frame waits for its acknowledgement,
    /// or once the acknowledgement could not be written, so a byte is either the end word or a
    /// stream this build does not speak. Its failures are named by the same mapping as the top of
    /// the loop's, so the same bytes never name two facts.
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
            // Its half went before a word did.
            Some(_) => return Some(Unread::Ended { begun: false }.outcome(traffic)),
        }
        Some(match self.end_word(recv, magic, shared).await {
            Ok(end) => end.into(),
            Err(unread) => unread.outcome(traffic),
        })
    }

    /// Write one word on the view's stream, answering what the stream took.
    ///
    /// The write is sliced by [`SCREEN_POLL`] when `stop` is given, so a viewer's stop is noticed
    /// while an acknowledgement waits for credit rather than only after the whole budget.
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

    /// Answer one request on its own stream and finish it: nothing follows an answer that ends
    /// the exchange.
    async fn reply(&self, send: SendStream, answer: &Answer) {
        stream::write_reply(&*self.runtime, send, &wire::answer(answer), SCREEN_WORD).await;
    }

    /// The views this machine runs, one per peer per direction.
    fn map(&self) -> MutexGuard<'_, BTreeMap<(PeerId, Direction), Arc<Shared>>> {
        self.running
            .lock()
            .expect("the running views are not poisoned")
    }

    /// Forget `shared`'s view, and only that one: a stop followed by a fresh start replaces the
    /// entry, and the old task unwinding must not remove its successor.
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

    /// Whether a view that has not ended holds `key`.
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
    /// Whether a person's act can change this: a pairing, a right, a layer decision, and a person
    /// at the watched machine unlocking its screen or granting capture are a person's; a
    /// connection, a supply this machine or the watched machine lacks, a throttle and a fault of
    /// the moment are not.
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
