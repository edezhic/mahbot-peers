//! A whole file moved over the pair's connection, one bidirectional stream per attempt, told from
//! a message by the frame's magic.
//! A transfer whose connection goes away is `Waiting` and resumes when the pair reconnects, the
//! receiver stating what it holds and the sender continuing from there.
//! The receiving machine verifies SHA-256 over the whole file.
//! A name is never a path: `TransferName::new` refuses separators, drive designators, `.` and `..`.
//! One chunk's buffer is charged to the peer's shared in-flight budget before it is allocated; a
//! receiver that cannot admit it answers with a retrying limit, and a sender waits locally until
//! its own outgoing budget has room, up to `TRANSFER_WAIT`.

mod sink;
mod wire;

pub use sink::{Directory, MAX_UNFINISHED_BYTES, SinkError, Unfinished};
// The rig names both; a default build re-exports them for nobody.
#[cfg_attr(not(feature = "internals"), allow(unused_imports))]
pub use sink::{MAX_PUBLISHED_NAMES, UNFINISHED_DIR};
pub(crate) use wire::OFFER_MAGIC;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use quinn::{Endpoint, ReadError, RecvStream, Runtime, SendStream, VarInt};

use crate::beacon::{sleep, timeout};
use crate::hex;
use crate::identity::Fingerprint;
use crate::peer::MIN_THROTTLE_WAIT;
use crate::peer::access::{Label, LabelError, Pair, Right};
use crate::peer::audit::{Act, AuditError, AuditLog, Entry};
use crate::peer::budget::{BUDGET_RETRY, Budget, Direction};
use crate::peer::connect::{Connections, Traffic};
use crate::peer::moment::Moment;
use crate::peer::record::{RecordError, RecordStore, Timestamp, Untrusted};
use crate::peer::refusal::Refusal;
use crate::peer::rights::{Admission, Floor, Rights, RightsError, Step, Supplies};
use crate::peer::stream;
use crate::peer::window::Windows;
use crate::retry::Retry;

/// One gibibyte, inclusive, enforced on both sides before a byte moves.
/// A larger file is refused locally, and answered [`TransferFailure::TooLarge`] before the name
/// is used.
pub const MAX_TRANSFER_BYTES: u64 = 1024 * 1024 * 1024;

/// One chunk is also the most of a file this machine holds while it moves one.
pub const TRANSFER_CHUNK: usize = 64 * 1024;

/// A bound on *no progress*: only the receiving machine's stated offset growing clears it, and
/// a round stating no further offset is charged the whole of it.
pub const TRANSFER_STALL: Duration = Duration::from_secs(60);

/// The margin past the receiving machine's worst honest silence — its bound, one look and an
/// answer written within it — so a receiver that spent its bound is heard, not timed out.
pub const TRANSFER_GRACE: Duration = Duration::from_secs(5);

/// The one spelling of the number the verdict and the write loop both read.
const TRANSFER_SENDER_BOUND: Duration = TRANSFER_STALL.saturating_add(TRANSFER_GRACE);

/// A budget the transfer spends over every wait and never restarts: a pair that keeps coming
/// back and moving nothing exhausts it rather than parking the transfer.
pub const TRANSFER_WAIT: Duration = Duration::from_secs(600);

/// Paces every wait measured in looks, and is the longest a progress word may take.
pub(crate) const TRANSFER_POLL: Duration = Duration::from_secs(1);

/// Starts at [`TRANSFER_POLL`], doubles after each offer the pair left unanswered, and caps
/// here: a pair that never binds is not offered a file once a second for the whole wait.
pub(crate) const TRANSFER_RETRY_CAP: Duration = Duration::from_secs(8);

/// The peer's delay is clamped once, where a start limit is taken as the throttle it means: no
/// longer than a start window, never below [`MIN_THROTTLE_WAIT`]; a streak is bounded by
/// `TRANSFER_WAIT`, and an offset that grew ends it.
pub const TRANSFER_THROTTLE_CAP: Duration = TRANSFER_START_WINDOW;

/// A frame still arriving inside it is waited for, not called a refusal; the verdict after the
/// bytes is read on the receiver's stall bound plus `TRANSFER_GRACE`.
pub(crate) const TRANSFER_ANSWER_BUDGET: Duration = Duration::from_secs(30);

/// The receiver's count and its record of the new transfer are one decision under one lock, so
/// two offers arriving together cannot both take the last place.
pub const MAX_RUNNING_TRANSFERS: usize = 1024;

/// How many transfers one peer may start per `TRANSFER_START_WINDOW`.
pub const MAX_TRANSFER_STARTS: u32 = 1024;

/// A liveness bound: when the wait bound expires, a transfer that made at least this many
/// unanswered offers names `NoPair` rather than `Limit`. It is not derived from the start window.
pub(crate) const SILENT_OFFERS: u32 = 6;

/// The window `MAX_TRANSFER_STARTS` is counted over.
pub const TRANSFER_START_WINDOW: Duration = Duration::from_secs(60);

/// A resume spends no start, so it has a rate of its own: without one a peer could loop
/// reconnects and make this machine reread the record, re-check the binding and walk the place.
pub const MAX_TRANSFER_RESUMES: u32 = 1024;

// A resume rate below the start rate would throttle a reconnecting transfer a fresh one escapes.
const _: () = assert!(
    MAX_TRANSFER_RESUMES >= MAX_TRANSFER_STARTS,
    "a peer may resume a transfer at least as often as it may start one"
);

/// A reset is the one signal a reader cannot mistake for file bytes, which are unframed.
pub(crate) const TRANSFER_STOP_CODE: u32 = 1;

/// Deliberately not [`TRANSFER_STOP_CODE`]: the two halves of one stream must not say the same
/// thing about a stop and a broken answer.
const TRANSFER_BROKEN_CODE: u32 = 0;

/// A SHA-256 digest, as a product supplies it and as a transfer carries it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest([u8; 32]);

impl Digest {
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(Self)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex::write(f, &self.0)
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// A name, never a path: one a person can be shown, built only through [`TransferName::new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransferName(Label);

impl TransferName {
    /// Refuses a name holding `/`, `\` or a drive designator's `:`, the names `.` and `..`, and
    /// whatever [`Label::new`] refuses.
    pub fn new(text: &str) -> Result<Self, TransferNameError> {
        let label = Label::new(text)?;
        if reads_as_a_path(text) {
            return Err(TransferNameError::NotOneComponent);
        }
        Ok(Self(label))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_str().as_bytes()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransferNameError {
    Label(LabelError),
    NotOneComponent,
}

impl fmt::Display for TransferNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // One sentence for both, because the two are one fact: the host passed a name this machine
        // cannot use. The rule the name broke follows the colon.
        f.write_str("a transfer's name cannot be used")?;
        match self {
            Self::Label(error) => write!(f, ": {error}"),
            Self::NotOneComponent => f.write_str(
                ": it is not one path component — it holds a separator or a drive designator, or \
                 it is `.` or `..`",
            ),
        }
    }
}

impl std::error::Error for TransferNameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Label(error) => Some(error),
            Self::NotOneComponent => None,
        }
    }
}

impl From<LabelError> for TransferNameError {
    fn from(error: LabelError) -> Self {
        Self::Label(error)
    }
}

/// A control character is not repeated here: [`Label::new`] already refuses every one.
fn reads_as_a_path(text: &str) -> bool {
    text == "."
        || text == ".."
        || text
            .chars()
            .any(|letter| matches!(letter, '/' | '\\' | ':'))
}

impl fmt::Display for TransferName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Read {
    /// This many bytes were written into the caller's buffer, at least one.
    Bytes(usize),
    NotNow,
    Ended,
    /// The folder holds no file under this name; only [`crate::peer::Folder`] answers it.
    Missing,
    /// The product refuses this read; the caller sees a product refusal, not a store failure.
    Refused,
    /// The crate carries the class; the product's own reason stays its own.
    Failed,
}

/// The crate reads one `TRANSFER_CHUNK` at a time; [`Read::NotNow`] exists because a source
/// that blocks the runtime would stall the pair's other services too.
pub trait Source: Send + Sync {
    /// The offset is absolute, so the same source is read from it again after a reconnect.
    fn read(&self, name: &TransferName, offset: u64, into: &mut [u8]) -> Read;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    pub bytes: u64,
    /// `None` only when [`Self::bytes`] is zero; a name holding bytes must name one, or `conflict`.
    pub toward: Option<Digest>,
    /// Answered `conflict` before a byte moves: the sink will not publish over a file it cannot
    /// vouch for — another peer's file, or what a restart cost.
    pub taken: bool,
    /// This machine's own state, answered [`TransferLimit::Unfinished`]; only a keeper is ever
    /// full.
    pub full: bool,
}

impl Held {
    /// Bytes held toward another digest, or bytes held toward no digest at all; the protocol adds
    /// its own verdict for a name [`Self::taken`] or holding more than it offered.
    #[must_use]
    pub(crate) fn conflicts_with(&self, digest: &Digest) -> bool {
        self.toward.is_some_and(|toward| toward != *digest)
            || (self.toward.is_none() && self.bytes > 0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stored {
    Accepted,
    /// A sink that answers this stops this machine reading, which stops the sender through QUIC's
    /// flow control instead of growing memory or stalling the pair's other services.
    NotNow,
    /// The product refused this write; the far side sees a typed product refusal.
    Refused,
    /// The store could not keep the bytes; the far side sees a store failure. The sink's answer
    /// carries no cause, so the library reports it as a person's to repair and not retryable.
    Failed,
}

/// A stop, a failure and a pair that went away are all [`Self::Unfinished`] to a sink.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransferOutcome {
    Matched,
    Mismatched,
    Unfinished,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Settled {
    Done,
    /// A [`TransferOutcome::Matched`] that could not be published is a failed transfer: the far
    /// side is told `store failed`, never `complete`.
    Failed,
}

/// Where a transfer's bytes land; the crate's transfer logic never writes a file.
/// Every name handed here is the peer's word: one path component, proved by
/// [`TransferName::new`], and still untrusted input for the reasons a filesystem adds.
/// A sink is a product's code and can panic; every call except [`Sink::refuses`] is caught and
/// answered as this machine's store failing, while a panic in `refuses` is caught and refuses.
pub trait Sink: Send + Sync {
    /// The product's decision on an offered transfer, asked per peer after the right and the
    /// floor and before any bytes move. `false` accepts; a panic is caught and refuses.
    fn refuses(&self, _peer: &Fingerprint, _name: &TransferName, _length: u64) -> bool {
        false
    }

    /// `length` is the offered file's length, because a bound on the place is a bound on what an
    /// offer would add; bytes the sink already holds count once. `toward` is the offered file's
    /// digest: a sink may discard a partial held toward another digest and answer what it holds
    /// for this offer, while one that keeps it reports the other digest and answers `conflict`.
    fn held(&self, peer: &Fingerprint, name: &TransferName, length: u64, toward: &Digest) -> Held;

    /// `toward` is the digest the whole file must have: the first write of a name is where the sink
    /// learns what the bytes are assembled toward.
    fn write(
        &self,
        peer: &Fingerprint,
        name: &TransferName,
        toward: &Digest,
        offset: u64,
        bytes: &[u8],
    ) -> Stored;

    /// Asked only once every byte has arrived. `None` is [`TransferFailure::StoreFailed`]; another
    /// digest is [`TransferFailure::DigestMismatch`].
    /// A sink that keeps a file across a restart answers for a name it already holds every byte of,
    /// and must publish it here.
    fn assembled(&self, peer: &Fingerprint, name: &TransferName) -> Option<Digest>;

    /// Called exactly once on every terminal path for a transfer that took at least one byte, and
    /// before the far side is answered.
    /// Required rather than defaulted: a no-op would leave a name whose digest did not
    /// match unusable for ever.
    fn ended(&self, peer: &Fingerprint, name: &TransferName, outcome: TransferOutcome) -> Settled;
}

/// A [`TransferName`], so a name holding a path separator, a drive designator, a control
/// character, or exactly `.` or `..`, cannot be offered at all.
pub struct Offering {
    pub name: TransferName,
    pub length: u64,
    pub digest: Digest,
    pub source: Arc<dyn Source>,
}

impl fmt::Debug for Offering {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Offering")
            .field("name", &self.name)
            .field("length", &self.length)
            .field("digest", &self.digest)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransferState {
    /// The pair's connection or this machine's own record is not usable yet. Nothing was lost.
    Waiting,
    Running {
        /// On the sending side, bytes handed to the transport, which runs ahead of what the
        /// receiver holds by up to the peer's stream window; on the receiving side, bytes stored.
        moved: u64,
        of: u64,
    },
    Finished {
        bytes: u64,
    },
    Failed {
        failure: TransferFailure,
    },
    Throttled {
        retry_after: Duration,
    },
    /// A transfer under that name is already running there: nothing is wrong, and this offer has
    /// nothing to do.
    AlreadyRunning,
    /// A product stopped it: this machine's own on the sending side, the peer's on the receiving
    /// one, where a reset of the stream is the word.
    Stopped,
}

impl TransferState {
    #[must_use]
    pub const fn is_over(&self) -> bool {
        matches!(
            self,
            Self::Finished { .. } | Self::Failed { .. } | Self::AlreadyRunning | Self::Stopped
        )
    }

    pub(crate) const fn failed(failure: TransferFailure) -> Self {
        Self::Failed { failure }
    }

    const fn moved(&self) -> u64 {
        match self {
            Self::Running { moved, .. } => *moved,
            _ => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransferLimit {
    Transfers,
    /// The peer started too many transfers in one `TRANSFER_START_WINDOW`, or an in-flight
    /// budget had no room for another chunk.
    Starts,
    Resumes,
    /// The place holds what [`MAX_UNFINISHED_BYTES`] allows, and a person there clears it.
    Unfinished,
}

impl TransferLimit {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub const fn retry(self) -> Retry {
        match self {
            Self::Transfers | Self::Starts | Self::Resumes => Retry::Later,
            Self::Unfinished => Retry::Never,
        }
    }

    /// The retryable limits ask this machine to ask again in a while: a rate window, or an
    /// in-flight budget. The count of running transfers ends it, because this machine's own
    /// ceiling refuses a new place locally; a full place ends it because nothing the sender does
    /// clears it.
    const fn throttles(self) -> bool {
        matches!(self, Self::Starts | Self::Resumes)
    }
}

impl fmt::Display for TransferLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Transfers => "the limit on running transfers",
            Self::Starts => "the limit on transfer starts or in-flight capacity",
            Self::Resumes => "the limit on how often a transfer may be resumed",
            Self::Unfinished => "the bound on the unfinished files a machine keeps",
        })
    }
}

/// A closed set, every cause its own: a refusal is never a link failure, and an offer the
/// receiver could not understand is never a peer that does not know transfers.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransferFailure {
    NotUnderstood,
    Malformed,
    Refused {
        step: Step,
        retry: Retry,
    },
    /// The receiving machine's product refused the offer; a person cannot mend it.
    RefusedByProduct,
    /// The receiving machine could not record the act; `retry` is its log fault's own.
    NotRecorded {
        retry: Retry,
    },
    Limit {
        which: TransferLimit,
        /// The relative wait the receiver named with the limit, clamped to what this machine
        /// honours; `None` when the limit names none.
        retry_after: Option<Duration>,
    },
    Conflict,
    TooLarge,
    DigestMismatch,
    StoreFailed,
    StoppedByReceiver,
    /// The connection is live and the transfer made no progress for `TRANSFER_STALL`, or this
    /// machine could not read its own record for `TRANSFER_WAIT`.
    NoProgress,
    /// The pair never answered: no connection back, a binding exchange that never finished, or
    /// offers unanswered for the rest of the wait bound.
    /// A pair that answers and then goes silent ends this way too — the accepted residual, not a
    /// claim that the pair was absent.
    NoPair,
    /// The sending side's source ended early or failed: on the sending machine its own product, on
    /// the receiving one the peer's.
    SourceUnreadable,
    TrustWithdrawn,
}

impl fmt::Display for TransferFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotUnderstood => f.write_str("the peer answered nothing this build understands"),
            Self::Malformed => f.write_str("the receiving machine could not understand the offer"),
            Self::Refused { step, .. } => write!(f, "refused at {step}"),
            Self::RefusedByProduct => f.write_str("a product refused the transfer"),
            Self::NotRecorded { .. } => {
                f.write_str("the receiving machine could not record the act")
            }
            Self::Limit { which, retry_after } => {
                write!(f, "{which} was reached")?;
                if let Some(after) = retry_after {
                    write!(f, "; ask again in {} s", after.as_secs())?;
                }
                Ok(())
            }
            Self::Conflict => f.write_str("that name is already held with different content"),
            Self::TooLarge => f.write_str("the file is larger than a transfer may carry"),
            Self::DigestMismatch => f.write_str("what arrived does not match the digest"),
            Self::StoreFailed => f.write_str("the receiving machine could not store it"),
            Self::StoppedByReceiver => f.write_str("the receiving machine's person stopped it"),
            Self::NoProgress => f.write_str("the transfer stopped moving bytes"),
            Self::NoPair => f.write_str("the pair never answered"),
            Self::SourceUnreadable => f.write_str("this machine's source could not be read"),
            Self::TrustWithdrawn => f.write_str("this machine no longer trusts the peer"),
        }
    }
}

impl std::error::Error for TransferFailure {}

/// The closed set, all of it the receiver's word: the sending side's own stop is a stream reset,
/// not a frame, because file bytes are unframed.
/// A status byte this build does not know reaches the sender as "not understood".
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TransferAnswer {
    Complete,
    AlreadyComplete,
    /// A transfer under that name is already running there; `have` lets the sender tell a receiver
    /// still working from one that stopped.
    Running {
        have: u64,
    },
    Refused {
        step: Step,
        retry: Retry,
    },
    /// The receiving machine's product refused the offer; a person cannot mend it.
    RefusedByProduct,
    NotRecorded {
        retry: Retry,
    },
    Limit {
        which: TransferLimit,
        retry_after: Option<Duration>,
    },
    Conflict,
    DigestMismatch,
    StoreFailed,
    Stopped,
    Resume {
        have: u64,
    },
    /// A malformed frame, a name this build refuses, an offset past the file's end, or a length
    /// contradicting what the sink already holds.
    Malformed,
    TooLarge,
}

/// The frame a look left half-read travels with its stream, so an answer the budget cut in half
/// is continued by the next look rather than read as a new magic.
struct Words<'a> {
    recv: &'a mut RecvStream,
    partial: Vec<u8>,
}

impl<'a> Words<'a> {
    fn new(recv: &'a mut RecvStream, partial: Vec<u8>) -> Self {
        Self { recv, partial }
    }
}

enum Frame {
    Whole(Vec<u8>),
    Quiet,
    Gone,
    Broken,
}

enum Heard {
    Answer(TransferAnswer),
    Other,
    Silent,
    Gone,
}

enum Word {
    /// The only thing that moves the stall clock.
    Progress,
    Ended(TransferAnswer),
    /// Nothing this machine has not already seen: a word repeating an offset, or a look that waited
    /// out its budget.
    Quiet,
    Gone,
    Other,
}

enum Look {
    Grew,
    Quiet,
    Over(Sent),
}

#[derive(Debug)]
#[non_exhaustive]
pub enum TransferError {
    Refused(Refusal),
    Limit { peer: Fingerprint },
    Empty,
    TooLarge,
    NoSource,
    Record(RecordError),
    Audit(AuditError),
    Rights(RightsError),
}

impl TransferError {
    /// The rule is [`RecordError::deferrable`]'s; [`Self::Limit`] is a decision too, and passes
    /// when the transfers already running finish.
    #[must_use]
    pub(crate) fn deferrable(&self) -> bool {
        match self {
            Self::Record(error) => error.deferrable(),
            Self::Audit(error) => error.deferrable(),
            Self::Rights(error) => error.deferrable(),
            Self::Refused(refusal) => refusal.retry().possible(),
            Self::Limit { .. } | Self::Empty | Self::TooLarge | Self::NoSource => false,
        }
    }

    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::Refused(refusal) => refusal.retry(),
            Self::Record(error) => error.retry(),
            Self::Audit(error) => error.retry(),
            Self::Rights(error) => error.retry(),
            Self::Limit { .. } => Retry::Later,
            Self::Empty | Self::TooLarge | Self::NoSource => Retry::Never,
        }
    }
}

impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => refusal.fmt(f),
            Self::Limit { peer } => write!(
                f,
                "this machine already has {MAX_RUNNING_TRANSFERS} transfers with {peer:?}"
            ),
            Self::Empty => f.write_str("a zero-length file is not a transfer"),
            Self::TooLarge => write!(
                f,
                "a file is at most {MAX_TRANSFER_BYTES} bytes, and this one is larger"
            ),
            Self::NoSource => f.write_str("this machine has no source to offer a file from"),
            Self::Record(error) => error.fmt(f),
            Self::Audit(error) => error.fmt(f),
            Self::Rights(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for TransferError {}

impl From<RecordError> for TransferError {
    fn from(error: RecordError) -> Self {
        Self::Record(error)
    }
}

impl From<RightsError> for TransferError {
    fn from(error: RightsError) -> Self {
        Self::Rights(error)
    }
}

impl From<Untrusted> for TransferError {
    fn from(why: Untrusted) -> Self {
        Self::Refused(why.into())
    }
}

/// Cheap to clone: the state is shared with the task that moves the file; dropping the handle
/// does not stop the transfer.
#[derive(Clone)]
pub struct Transfer {
    name: TransferName,
    shared: Arc<Shared>,
}

impl fmt::Debug for Transfer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transfer")
            .field("name", &self.name)
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}

impl Transfer {
    #[must_use]
    pub const fn name(&self) -> &TransferName {
        &self.name
    }

    #[must_use]
    pub fn state(&self) -> TransferState {
        self.shared.lock().clone()
    }

    /// A transfer waiting for its answer stops at once — the answer is read in polls — one moving
    /// bytes stops at its next chunk, and one whose bytes are all written stops at its next look at
    /// the receiver's word.
    /// Two waits are not polled: a dial under way, and a stream the peer has not made room for; a
    /// stop made during one takes effect when that wait returns. A transfer this machine stopped
    /// stays stopped.
    pub fn stop(&self) {
        self.shared.stopping.store(true, Ordering::SeqCst);
        let mut state = self.shared.lock();
        if !state.is_over() {
            *state = TransferState::Stopped;
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Incoming {
    pub name: TransferName,
    pub state: TransferState,
}

struct Shared {
    state: Mutex<TransferState>,
    stopping: AtomicBool,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, TransferState> {
        self.state
            .lock()
            .expect("a transfer's state is not poisoned")
    }

    fn set(&self, state: TransferState) {
        let mut current = self.lock();
        // A stop this machine's own product made is final: only `Stopped` may be written once
        // `stopping` is set, and `stop` has already written it.
        if self.stopped() && state != TransferState::Stopped {
            return;
        }
        *current = state;
    }

    fn stopped(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }
}

enum Attempt {
    /// Nothing left this machine, so the pair can hold nothing from this attempt and it is not an
    /// offer.
    Unusable,
    Unanswered,
    Done(TransferState),
    /// `have` is the furthest the receiving side said it holds: a re-send from the receiver's own
    /// offset moves bytes without moving the file.
    Again {
        have: u64,
    },
    /// Not an end: a rate limit is the receiving machine pacing the sender, not refusing the file.
    Wait {
        which: TransferLimit,
        after: Duration,
        /// Only a limit that is the whole answer to an offer can be a window this machine's own
        /// unanswered offers filled.
        took: bool,
        have: u64,
    },
    /// Local capacity is full: no offer left, so the transfer waits without a peer fault.
    Pause {
        after: Duration,
    },
}

enum Decided {
    Go(Run),
    /// `under` is the pair and right the decision was made under: a refusal at the right step has
    /// none.
    Answered {
        under: Option<(Pair, Right)>,
        answer: TransferAnswer,
    },
    /// Like [`Decided::Answered`], and then the service stops with `error` after the answer.
    AnsweredThen {
        under: Option<(Pair, Right)>,
        answer: TransferAnswer,
        error: TransferError,
    },
    /// Nothing is answered at all: the sender asks again.
    Nothing,
}

struct Run {
    pair: Pair,
    right: Right,
    have: u64,
    resumed: bool,
}

enum Sent {
    /// Every byte was written, or the stream broke part-way; either way the receiver may have
    /// written its answer before it stopped reading, so the attempt reads it rather than opening a
    /// stream the receiver would call `running`.
    Moved { have: u64 },
    /// This machine's source failed, its own person stopped it, the receiving side ended it, or the
    /// stream took nothing for `TRANSFER_STALL`.
    Over(TransferState),
    /// The attempt is over and the transfer waits the delay it named; `have` is the furthest offset
    /// that side stated before it throttled.
    Wait {
        which: TransferLimit,
        after: Duration,
        have: u64,
    },
}

/// `stalled` is time on a live connection without the receiver's offset growing; `waited` is
/// time with no pair. The offset growing is the only thing that clears either.
struct Bounds {
    stalled: Duration,
    waited: Duration,
    since: Instant,
}

impl Bounds {
    fn new(now: Instant) -> Self {
        Self {
            stalled: Duration::ZERO,
            waited: Duration::ZERO,
            since: now,
        }
    }

    fn grew(&mut self, now: Instant) {
        self.stalled = Duration::ZERO;
        self.waited = Duration::ZERO;
        self.since = now;
    }

    fn spent_stalling(&mut self, now: Instant) {
        self.stalled += now.duration_since(self.since);
        self.since = now;
    }

    fn spent_waiting(&mut self, now: Instant) {
        self.waited += now.duration_since(self.since);
        self.since = now;
    }

    fn paced(&mut self, now: Instant) {
        self.since = now;
    }

    fn stalled_out(&self) -> bool {
        self.stalled >= TRANSFER_STALL
    }

    fn waited_out(&self) -> bool {
        self.waited >= TRANSFER_WAIT
    }
}

pub struct Transfers {
    pub(crate) rights: Rights,
    floor: Arc<dyn Floor>,
    moment: Arc<dyn Moment>,
    sink: Option<Arc<dyn Sink>>,
    runtime: Arc<dyn Runtime>,
    outgoing: Mutex<BTreeMap<Fingerprint, BTreeSet<TransferName>>>,
    remembered: Mutex<BTreeMap<(Fingerprint, TransferName), Authorised>>,
    deciding: Mutex<BTreeSet<(Fingerprint, TransferName)>>,
    windows: Windows,
    resumes: Windows,
    /// The bytes this peer holds in flight across every service, shared with the other layers.
    budget: Arc<Budget>,
}

impl fmt::Debug for Transfers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transfers")
            .field("sink", &self.sink.is_some())
            .finish_non_exhaustive()
    }
}

impl Drop for Transfers {
    /// A transfer layer dropped while a transfer still holds bytes leaves its sink told
    /// `unfinished`, so a sink's partial is not stranded locked by a layer that is gone.
    fn drop(&mut self) {
        let pending: Vec<(Fingerprint, TransferName)> = {
            let remembered = match self.remembered.lock() {
                Ok(remembered) => remembered,
                Err(poisoned) => poisoned.into_inner(),
            };
            remembered
                .iter()
                .filter(|(_, authorised)| !authorised.told && authorised.wrote)
                .map(|(key, _)| key.clone())
                .collect()
        };
        for (peer, name) in pending {
            self.tell(&peer, &name, TransferOutcome::Unfinished);
        }
    }
}

#[derive(Clone)]
struct Authorised {
    pair: Pair,
    right: Right,
    length: u64,
    digest: Digest,
    seen: Timestamp,
    state: TransferState,
    stopped_here: bool,
    wrote: bool,
    told: bool,
}

impl Authorised {
    fn running(&self) -> bool {
        matches!(
            self.state,
            TransferState::Waiting | TransferState::Running { .. }
        )
    }

    fn take_unfinished(&mut self) -> Option<TransferOutcome> {
        if self.told || !self.wrote {
            return None;
        }
        self.told = true;
        Some(TransferOutcome::Unfinished)
    }

    fn take_outcome(&mut self) -> Option<TransferOutcome> {
        if self.told || !self.wrote {
            return None;
        }
        let outcome = match &self.state {
            TransferState::Finished { .. } => TransferOutcome::Matched,
            TransferState::Failed {
                failure: TransferFailure::DigestMismatch,
            } => TransferOutcome::Mismatched,
            state if state.is_over() => TransferOutcome::Unfinished,
            _ => return None,
        };
        self.told = true;
        Some(outcome)
    }
}

fn replace(
    remembered: &mut BTreeMap<(Fingerprint, TransferName), Authorised>,
    key: &(Fingerprint, TransferName),
    next: Authorised,
) -> Option<TransferOutcome> {
    let outcome = remembered
        .get_mut(key)
        .and_then(Authorised::take_unfinished);
    remembered.insert(key.clone(), next);
    outcome
}

struct Place {
    transfers: Arc<Transfers>,
    peer: Fingerprint,
    name: TransferName,
    owned: bool,
}

impl Drop for Place {
    fn drop(&mut self) {
        if !self.owned {
            return;
        }
        let mut outgoing = self.transfers.outgoing();
        if let Some(names) = outgoing.get_mut(&self.peer) {
            names.remove(&self.name);
            if names.is_empty() {
                outgoing.remove(&self.peer);
            }
        }
    }
}

struct Claim<'a> {
    transfers: &'a Transfers,
    key: (Fingerprint, TransferName),
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.transfers
            .deciding
            .lock()
            .expect("the deciding transfers are not poisoned")
            .remove(&self.key);
    }
}

impl Transfers {
    #[must_use]
    pub(crate) fn open(
        records: RecordStore,
        audit: AuditLog,
        floor: Arc<dyn Floor>,
        moment: Arc<dyn Moment>,
        sink: Option<Arc<dyn Sink>>,
        runtime: Arc<dyn Runtime>,
        budget: Arc<Budget>,
    ) -> Self {
        Self {
            // The file sink this layer was handed is what serves "put files on me": a machine
            // with none refuses every offer at the floor step.
            rights: Rights::new(
                records,
                audit,
                Supplies {
                    put_files: sink.is_some(),
                    ..Supplies::NONE
                },
                Arc::clone(&moment),
            ),
            floor,
            moment,
            sink,
            runtime,
            outgoing: Mutex::new(BTreeMap::new()),
            remembered: Mutex::new(BTreeMap::new()),
            deciding: Mutex::new(BTreeSet::new()),
            windows: Windows::new(),
            resumes: Windows::new(),
            budget,
        }
    }

    pub(crate) fn send(
        self: &Arc<Self>,
        connections: &Arc<Connections>,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        offering: Offering,
    ) -> Result<Transfer, TransferError> {
        if offering.length == 0 {
            return Err(TransferError::Empty);
        }
        if offering.length > MAX_TRANSFER_BYTES {
            return Err(TransferError::TooLarge);
        }
        if let Some(why) = self.rights.untrusted(peer)? {
            return Err(why.into());
        }
        let owned = {
            let mut outgoing = self.outgoing();
            let names = outgoing.entry(*peer).or_default();
            if names.get(&offering.name).is_some() {
                false
            } else {
                if names.len() >= MAX_RUNNING_TRANSFERS {
                    return Err(TransferError::Limit { peer: *peer });
                }
                names.insert(offering.name.clone());
                true
            }
        };
        let shared = Arc::new(Shared {
            state: Mutex::new(TransferState::Waiting),
            stopping: AtomicBool::new(false),
        });
        let transfer = Transfer {
            name: offering.name.clone(),
            shared: Arc::clone(&shared),
        };
        let this = Arc::clone(self);
        let connections = Arc::clone(connections);
        let endpoint = endpoint.clone();
        let peer = *peer;
        let place = Place {
            transfers: Arc::clone(self),
            peer,
            name: offering.name.clone(),
            owned,
        };
        self.runtime.spawn(Box::pin(async move {
            let _place = place;
            let state = this
                .run(&connections, &endpoint, peer, &offering, &shared)
                .await;
            shared.set(state);
        }));
        Ok(transfer)
    }

    /// Stop a transfer this machine is receiving from `peer`, as its own person stopping it does.
    pub fn stop_incoming(&self, peer: &Fingerprint, name: &TransferName) -> bool {
        let now = self.moment.now();
        self.expire(now);
        let outcome = {
            let mut remembered = self.remembered();
            let Some(authorised) = remembered.get_mut(&(*peer, name.clone())) else {
                return false;
            };
            if !authorised.running() {
                return false;
            }
            authorised.state = TransferState::Stopped;
            authorised.stopped_here = true;
            authorised.seen = now;
            authorised.take_outcome()
        };
        if let Some(outcome) = outcome {
            self.tell(peer, name, outcome);
        }
        true
    }

    /// Fill the start window for `peer`, so a witness can test its limit without 1024 offers.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn seed_starts(&self, peer: &Fingerprint, now: Timestamp) {
        self.windows.fill(peer, now, MAX_TRANSFER_STARTS);
    }

    /// Fill the resume window for `peer` to `used`, so a witness can test its limit without 1024
    /// resume offers.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn seed_resumes(&self, peer: &Fingerprint, now: Timestamp, used: u32) {
        self.resumes.fill(peer, now, used);
    }

    /// Seed the names this machine is already offering `peer`, so a witness can reach the running
    /// ceiling without starting a transfer per name.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn seed_outgoing(&self, peer: Fingerprint, names: Vec<TransferName>) {
        self.outgoing().insert(peer, names.into_iter().collect());
    }

    /// Seed a running place for a witness that tests the resume window or the running ceiling
    /// without moving a file.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    #[expect(
        clippy::too_many_arguments,
        reason = "one argument per fact a seeded transfer holds"
    )]
    pub(crate) fn seed_running(
        &self,
        peer: Fingerprint,
        name: TransferName,
        pair: Pair,
        right: Right,
        length: u64,
        digest: Digest,
        now: Timestamp,
    ) {
        self.remembered().insert(
            (peer, name),
            Authorised {
                pair,
                right,
                length,
                digest,
                seen: now,
                state: TransferState::Running {
                    moved: 0,
                    of: length,
                },
                stopped_here: false,
                wrote: false,
                told: false,
            },
        );
    }

    /// End every transfer that has waited out `TRANSFER_WAIT`, so a product that never looks still
    /// has its sink told and its name released.
    pub(crate) fn sweep(&self) {
        self.expire(self.moment.now());
    }

    #[must_use]
    pub fn incoming(&self, peer: &Fingerprint) -> Vec<Incoming> {
        self.expire(self.moment.now());
        self.remembered
            .lock()
            .expect("the remembered transfers are not poisoned")
            .iter()
            .filter(|((each, _), _)| each == peer)
            .map(|((_, name), authorised)| Incoming {
                name: name.clone(),
                state: authorised.state.clone(),
            })
            .collect()
    }

    fn outgoing(&self) -> MutexGuard<'_, BTreeMap<Fingerprint, BTreeSet<TransferName>>> {
        self.outgoing
            .lock()
            .expect("the outgoing transfers are not poisoned")
    }

    fn remembered(&self) -> MutexGuard<'_, BTreeMap<(Fingerprint, TransferName), Authorised>> {
        self.remembered
            .lock()
            .expect("the remembered transfers are not poisoned")
    }

    fn claim(&self, key: (Fingerprint, TransferName)) -> Option<Claim<'_>> {
        let mut deciding = self
            .deciding
            .lock()
            .expect("the deciding transfers are not poisoned");
        if !deciding.insert(key.clone()) {
            return None;
        }
        drop(deciding);
        Some(Claim {
            transfers: self,
            key,
        })
    }

    fn expire(&self, now: Timestamp) {
        let mut ended = Vec::new();
        {
            let mut remembered = self.remembered();
            for (key, authorised) in &mut *remembered {
                if authorised.running() && elapsed(now, authorised.seen) >= TRANSFER_WAIT {
                    authorised.state = TransferState::failed(TransferFailure::NoPair);
                    authorised.seen = now;
                    if let Some(outcome) = authorised.take_outcome() {
                        ended.push((key.clone(), outcome));
                    }
                }
            }
            remembered.retain(|_, authorised| {
                !authorised.state.is_over() || elapsed(now, authorised.seen) < TRANSFER_WAIT
            });
        }
        for ((peer, name), outcome) in ended {
            self.tell(&peer, &name, outcome);
        }
    }

    fn tell(&self, peer: &Fingerprint, name: &TransferName, outcome: TransferOutcome) -> Settled {
        self.sink.as_ref().map_or(Settled::Done, |sink| {
            stream::settled_of(|| sink.ended(peer, name, outcome))
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the loop is the order of the waits: trust, the pair, its binding exchange, the stall bound, then one attempt, each with the bound that ends it"
    )]
    async fn run(
        &self,
        connections: &Arc<Connections>,
        endpoint: &Endpoint,
        peer: Fingerprint,
        offering: &Offering,
        shared: &Shared,
    ) -> TransferState {
        let mut bounds = Bounds::new(self.runtime.now());
        let mut hurried = false;
        let mut offered = false;
        let mut stored = 0u64;
        let mut throttled: Option<Instant> = None;
        let mut retry = TRANSFER_POLL;
        let mut unanswered = 0u32;
        loop {
            if shared.stopped() {
                return TransferState::Stopped;
            }
            match self.rights.reread(&peer) {
                Ok(Some(record)) if record.is_withdrawn() => {
                    return TransferState::failed(TransferFailure::TrustWithdrawn);
                }
                Ok(Some(_)) => {}
                Ok(None) => {
                    return TransferState::failed(TransferFailure::TrustWithdrawn);
                }
                // A failed record read is paced with the pair's episode, like any other failure:
                // the file is not read again until the policy's wait is over.
                Err(RightsError::Paced(_)) => {
                    let pause = connections.record_pause(&peer, TRANSFER_POLL);
                    if let Some(state) = self
                        .wait_out(shared, &mut bounds, pause, TransferFailure::NoProgress)
                        .await
                    {
                        return state;
                    }
                    continue;
                }
                // A record a person must repair is a decision, not a retry: the wait bound ends
                // the transfer without the file being read again.
                Err(_) => {
                    let left = TRANSFER_WAIT.saturating_sub(bounds.waited);
                    if let Some(state) = self
                        .wait_out(shared, &mut bounds, left, TransferFailure::NoProgress)
                        .await
                    {
                        return state;
                    }
                    continue;
                }
            }
            let Some(traffic) = connections.traffic(&peer) else {
                if !hurried {
                    connections.hurry(&peer);
                    hurried = true;
                }
                let _ = connections.ensure(endpoint, &peer).await;
                if let Some(state) = self
                    .wait_out(shared, &mut bounds, TRANSFER_POLL, TransferFailure::NoPair)
                    .await
                {
                    return state;
                }
                continue;
            };
            if bounds.stalled_out() {
                return TransferState::failed(TransferFailure::NoProgress);
            }
            let attempt = self
                .attempt(&peer, &traffic, offering, shared, offered)
                .await;
            match attempt {
                Attempt::Done(state) => return state,
                Attempt::Pause { after } => {
                    if !shared.stopped() {
                        shared.set(TransferState::Throttled { retry_after: after });
                    }
                    if self.pause(shared, after).await {
                        return TransferState::Stopped;
                    }
                    let now = self.runtime.now();
                    bounds.spent_waiting(now);
                    if bounds.waited_out() {
                        return TransferState::failed(TransferFailure::Limit {
                            which: TransferLimit::Starts,
                            retry_after: Some(after),
                        });
                    }
                }
                Attempt::Wait {
                    which,
                    after,
                    took,
                    have,
                } => {
                    offered = true;
                    let grew = have > stored;
                    stored = stored.max(have);
                    if took {
                        unanswered = 0;
                    }
                    if grew {
                        throttled = None;
                    }
                    let now = self.runtime.now();
                    let since_throttle = *throttled.get_or_insert(now);
                    if now.duration_since(since_throttle) >= TRANSFER_WAIT {
                        return TransferState::failed(if unanswered >= SILENT_OFFERS {
                            TransferFailure::NoPair
                        } else {
                            TransferFailure::Limit {
                                which,
                                retry_after: Some(after),
                            }
                        });
                    }
                    if !shared.stopped() {
                        shared.set(TransferState::Throttled { retry_after: after });
                    }
                    if self.pause(shared, after).await {
                        return TransferState::Stopped;
                    }
                    bounds.paced(self.runtime.now());
                }
                Attempt::Unusable => {
                    if let Some(state) = self
                        .wait_out(shared, &mut bounds, TRANSFER_POLL, TransferFailure::NoPair)
                        .await
                    {
                        return state;
                    }
                }
                Attempt::Unanswered => {
                    offered = true;
                    unanswered += 1;
                    if let Some(state) = self
                        .wait_out(shared, &mut bounds, retry, TransferFailure::NoPair)
                        .await
                    {
                        return state;
                    }
                    retry = (retry * 2).min(TRANSFER_RETRY_CAP);
                }
                Attempt::Again { have } => {
                    offered = true;
                    unanswered = 0;
                    retry = TRANSFER_POLL;
                    let grew = have > stored;
                    stored = stored.max(have);
                    if self.pause(shared, retry).await {
                        return TransferState::Stopped;
                    }
                    if grew {
                        bounds.grew(self.runtime.now());
                        throttled = None;
                    } else {
                        // Any answer ends the count; growth, and only growth, clears
                        // both bounds and ends the throttle streak.
                        bounds.spent_stalling(self.runtime.now());
                    }
                }
            }
        }
    }

    async fn pause(&self, shared: &Shared, after: Duration) -> bool {
        let until = self.runtime.now() + after;
        loop {
            if shared.stopped() {
                return true;
            }
            let now = self.runtime.now();
            if now >= until {
                return false;
            }
            sleep(&*self.runtime, (until - now).min(TRANSFER_POLL)).await;
        }
    }

    /// Wait out `pause` in polls, noticing a stop, spend it on the wait bound, and answer the state
    /// that ends the wait once that bound has passed.
    async fn wait_out(
        &self,
        shared: &Shared,
        bounds: &mut Bounds,
        pause: Duration,
        ends: TransferFailure,
    ) -> Option<TransferState> {
        shared.set(TransferState::Waiting);
        if self.pause(shared, pause).await {
            return Some(TransferState::Stopped);
        }
        bounds.spent_waiting(self.runtime.now());
        bounds.waited_out().then_some(TransferState::failed(ends))
    }

    async fn attempt(
        &self,
        peer: &Fingerprint,
        traffic: &Traffic,
        offering: &Offering,
        shared: &Shared,
        offered: bool,
    ) -> Attempt {
        let _round = traffic.round();
        // One chunk's buffer is charged before the attempt can allocate it; local capacity pauses
        // the attempt without an offer reaching the pair.
        let Some(_charge) = self
            .budget
            .charge(peer, Direction::Outbound, TRANSFER_CHUNK)
        else {
            return Attempt::Pause {
                after: BUDGET_RETRY,
            };
        };
        let connection = traffic.connection();
        let opened = timeout(&*self.runtime, TRANSFER_ANSWER_BUDGET, connection.open_bi()).await;
        let Some(Ok((mut send, mut recv))) = opened else {
            return Attempt::Unusable;
        };
        let offer = wire::encode_offer(&offering.name, offering.length, &offering.digest);
        if !stream::write_whole(&*self.runtime, &mut send, &offer, TRANSFER_ANSWER_BUDGET).await {
            return Attempt::Unusable;
        }
        let started = self.runtime.now();
        let mut words = Words::new(&mut recv, Vec::new());
        let answer = loop {
            if shared.stopped() {
                let _ = send.reset(VarInt::from_u32(TRANSFER_STOP_CODE));
                return Attempt::Done(TransferState::Stopped);
            }
            let left =
                TRANSFER_ANSWER_BUDGET.saturating_sub(self.runtime.now().duration_since(started));
            if left.is_zero() {
                return Attempt::Unanswered;
            }
            match self.read_answer(&mut words, left.min(TRANSFER_POLL)).await {
                Heard::Answer(answer) => break answer,
                Heard::Other => {
                    return Attempt::Done(TransferState::failed(TransferFailure::NotUnderstood));
                }
                Heard::Gone => return Attempt::Unanswered,
                Heard::Silent => {}
            }
        };
        match answer {
            TransferAnswer::Resume { have } if have <= offering.length => {
                shared.set(TransferState::Running {
                    moved: have,
                    of: offering.length,
                });
                let pass = self
                    .send_bytes(peer, &mut send, &mut words, offering, shared, have, traffic)
                    .await;
                match pass {
                    Sent::Moved { have } => {
                        let _ = send.finish();
                        self.verdict(&mut send, &mut words, offering.length, have, shared)
                            .await
                    }
                    Sent::Over(state) => Attempt::Done(state),
                    Sent::Wait { which, after, have } => Attempt::Wait {
                        which,
                        after,
                        took: true,
                        have,
                    },
                }
            }
            TransferAnswer::Resume { .. } => {
                Attempt::Done(TransferState::failed(TransferFailure::NotUnderstood))
            }
            // Once an offer of this transfer has left, a transfer running under this name is its
            // own earlier attempt: the sender waits for it to let go, and the offset it states
            // keeps a slow sink from looking stopped.
            TransferAnswer::Running { have } if offered => Attempt::Again {
                have: have.min(offering.length),
            },
            // A rate limit is a throttle wherever it is read; the other limits end the transfer.
            other => match throttle_of(&other) {
                Some((which, after)) => Attempt::Wait {
                    which,
                    after,
                    took: false,
                    have: 0,
                },
                None => Attempt::Done(state_of(&other, offering.length)),
            },
        }
    }

    async fn verdict(
        &self,
        send: &mut SendStream,
        words: &mut Words<'_>,
        length: u64,
        mut landed: u64,
        shared: &Shared,
    ) -> Attempt {
        let mut last = self.runtime.now();
        loop {
            if shared.stopped() {
                let _ = send.reset(VarInt::from_u32(TRANSFER_STOP_CODE));
                return Attempt::Done(TransferState::Stopped);
            }
            match self.word(words, &mut landed, length).await {
                Word::Progress => last = self.runtime.now(),
                Word::Quiet => {}
                Word::Ended(answer) => {
                    return match throttle_of(&answer) {
                        Some((which, after)) => Attempt::Wait {
                            which,
                            after,
                            took: true,
                            have: landed,
                        },
                        None => Attempt::Done(state_of(&answer, length)),
                    };
                }
                Word::Other => {
                    return Attempt::Done(TransferState::failed(TransferFailure::NotUnderstood));
                }
                Word::Gone => return Attempt::Again { have: landed },
            }
            if self.runtime.now().duration_since(last) >= TRANSFER_SENDER_BOUND {
                return Attempt::Done(TransferState::failed(TransferFailure::NoProgress));
            }
        }
    }

    async fn word(&self, words: &mut Words<'_>, landed: &mut u64, length: u64) -> Word {
        match self.read_answer(words, TRANSFER_POLL).await {
            Heard::Answer(TransferAnswer::Running { have }) => {
                let have = have.min(length);
                if have > *landed {
                    *landed = have;
                    Word::Progress
                } else {
                    Word::Quiet
                }
            }
            Heard::Answer(answer) => Word::Ended(answer),
            Heard::Silent => Word::Quiet,
            Heard::Gone => Word::Gone,
            Heard::Other => Word::Other,
        }
    }

    async fn read_answer(&self, words: &mut Words<'_>, budget: Duration) -> Heard {
        let frame = read_frame(
            &*self.runtime,
            words,
            wire::ANSWER_MAGIC,
            wire::ANSWER_HEADER_BYTES,
            wire::ANSWER_CAP,
            budget,
        )
        .await;
        match frame {
            Frame::Whole(bytes) => match wire::decode_answer(&bytes) {
                Some(answer) => Heard::Answer(answer),
                None => Heard::Other,
            },
            Frame::Quiet => Heard::Silent,
            Frame::Gone => Heard::Gone,
            Frame::Broken => Heard::Other,
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the peer, the stream halves, the offer, the shared state, the offset and the traffic are each the caller's own"
    )]
    async fn send_bytes(
        &self,
        peer: &Fingerprint,
        send: &mut SendStream,
        words: &mut Words<'_>,
        offering: &Offering,
        shared: &Shared,
        have: u64,
        traffic: &Traffic,
    ) -> Sent {
        let mut offset = have;
        let mut buffer = vec![0u8; TRANSFER_CHUNK];
        // The stall clock: when the receiving side last said the file got further, and nothing
        // else. The receiver's own worst honest silence is the bound here too.
        let mut last = self.runtime.now();
        let mut landed = have;
        let mut counted = false;
        while offset < offering.length {
            if shared.stopped() {
                let _ = send.reset(VarInt::from_u32(TRANSFER_STOP_CODE));
                return Sent::Over(TransferState::Stopped);
            }
            let room = usize::try_from(offering.length - offset)
                .unwrap_or(TRANSFER_CHUNK)
                .min(TRANSFER_CHUNK);
            // A source is a product's code and can panic; its panic is a read that failed, this
            // machine's own `source unreadable`, and the transfer's task survives it.
            let read = stream::read_of(|| {
                offering
                    .source
                    .read(&offering.name, offset, &mut buffer[..room])
            });
            match read {
                Read::Bytes(count) if count > 0 && count <= room => {
                    let mut written = 0;
                    while written < count {
                        // One `write`, not `write_all`: a parked write must leave the
                        // count of what the stream took, or the rest would be sent twice.
                        match timeout(
                            &*self.runtime,
                            TRANSFER_POLL,
                            send.write(&buffer[written..count]),
                        )
                        .await
                        {
                            Some(Ok(taken)) => {
                                if !counted {
                                    counted = true;
                                    traffic.took();
                                }
                                written += taken;
                            }
                            Some(Err(_)) => return Sent::Moved { have: landed },
                            None => {
                                // Parked: listen for the progress word, and end the transfer
                                // only when the offset it states has not grown for the bound.
                                match self.listen(words, &mut landed, offering.length).await {
                                    Look::Grew => last = self.runtime.now(),
                                    Look::Quiet => {}
                                    Look::Over(ended) => return ended,
                                }
                                if shared.stopped() {
                                    let _ = send.reset(VarInt::from_u32(TRANSFER_STOP_CODE));
                                    return Sent::Over(TransferState::Stopped);
                                }
                                if self.runtime.now().duration_since(last) >= TRANSFER_SENDER_BOUND
                                {
                                    return Sent::Over(TransferState::failed(
                                        TransferFailure::NoProgress,
                                    ));
                                }
                            }
                        }
                    }
                    offset += u64::try_from(count).expect("a chunk is far below a u64");
                    shared.set(TransferState::Running {
                        moved: offset,
                        of: offering.length,
                    });
                }
                // The stream is dropped, not reset with the stop code, so the receiver does
                // not read this machine's own source failing as a person's stop.
                Read::Refused => {
                    let failure = match self.rights.audit_local_put_refusal(peer, None) {
                        Ok(()) => TransferFailure::RefusedByProduct,
                        Err(error) => TransferFailure::NotRecorded {
                            retry: error.retry(),
                        },
                    };
                    return Sent::Over(TransferState::failed(failure));
                }
                Read::Bytes(_) | Read::Ended | Read::Missing | Read::Failed => {
                    return Sent::Over(TransferState::failed(TransferFailure::SourceUnreadable));
                }
                Read::NotNow => {
                    if shared.stopped() {
                        let _ = send.reset(VarInt::from_u32(TRANSFER_STOP_CODE));
                        return Sent::Over(TransferState::Stopped);
                    }
                    match self.listen(words, &mut landed, offering.length).await {
                        Look::Grew => last = self.runtime.now(),
                        Look::Quiet => {}
                        Look::Over(ended) => return ended,
                    }
                    if self.runtime.now().duration_since(last) >= TRANSFER_SENDER_BOUND {
                        return Sent::Over(TransferState::failed(TransferFailure::NoProgress));
                    }
                }
            }
        }
        Sent::Moved { have: landed }
    }

    async fn listen(&self, words: &mut Words<'_>, landed: &mut u64, length: u64) -> Look {
        match self.word(words, landed, length).await {
            Word::Progress => Look::Grew,
            Word::Quiet => Look::Quiet,
            Word::Ended(answer) => Look::Over(match throttle_of(&answer) {
                Some((which, after)) => Sent::Wait {
                    which,
                    after,
                    have: *landed,
                },
                None => Sent::Over(state_of(&answer, length)),
            }),
            Word::Other => Look::Over(Sent::Over(TransferState::failed(
                TransferFailure::NotUnderstood,
            ))),
            Word::Gone => Look::Over(Sent::Moved { have: *landed }),
        }
    }

    /// Answer one offer on `send`/`recv`, whose first bytes are `prefix`. The connection's
    /// presented key was checked by the inbox that called this.
    #[expect(
        clippy::too_many_lines,
        reason = "one offer's life is the read, the claim, the decision, the budget charge and \
                  the answer, each with the bound that ends it"
    )]
    pub(crate) async fn receive(
        &self,
        peer: Fingerprint,
        mut send: SendStream,
        mut recv: RecvStream,
        prefix: Vec<u8>,
    ) -> Result<(), TransferError> {
        if prefix.is_empty() {
            return Ok(());
        }
        // An offer this build can see is broken is answered, so the sender learns its offer was not
        // understood instead of asking again for ever.
        let mut words = Words::new(&mut recv, prefix);
        let offered = match read_frame(
            &*self.runtime,
            &mut words,
            wire::OFFER_MAGIC,
            wire::HEADER_BYTES,
            wire::OFFER_CAP,
            TRANSFER_ANSWER_BUDGET,
        )
        .await
        {
            Frame::Whole(frame) => wire::decode_offer(&frame).filter(|offer| offer.length > 0),
            Frame::Quiet | Frame::Gone | Frame::Broken => None,
        };
        let Some(offer) = offered else {
            return answer(&*self.runtime, send, &TransferAnswer::Malformed).await;
        };
        if offer.length > MAX_TRANSFER_BYTES {
            return answer(&*self.runtime, send, &TransferAnswer::TooLarge).await;
        }
        let now = self.moment.now();
        self.expire(now);
        let key = (peer, offer.name.clone());
        // One stream per name: the claim, the decision and the place are taken with no await
        // between them, so two offers of one name are answered by one and refused as `running`.
        let Some(_claim) = self.claim(key.clone()) else {
            let have = self
                .remembered()
                .get(&key)
                .map_or(0, |authorised| authorised.state.moved());
            return answer(&*self.runtime, send, &TransferAnswer::Running { have }).await;
        };
        // A transfer this machine's person stopped stays stopped until the wait bound frees
        // the name; one the *sending* side stopped is not this machine's decision.
        if self.stopped(&key) {
            return answer(&*self.runtime, send, &TransferAnswer::Stopped).await;
        }
        match self.judge(&peer, now, &offer, &key)? {
            Decided::Go(run) => {
                let Some(_charge) = self
                    .budget
                    .charge(&peer, Direction::Inbound, TRANSFER_CHUNK)
                else {
                    return answer(
                        &*self.runtime,
                        send,
                        &TransferAnswer::Limit {
                            which: TransferLimit::Starts,
                            retry_after: Some(BUDGET_RETRY),
                        },
                    )
                    .await;
                };
                // This machine's running place for the peer and the transfer's record are one
                // decision, taken before the first byte moves, so two offers arriving together
                // cannot both take the last place.
                if !self.occupy(&key, &offer, &run, now) {
                    return answer(
                        &*self.runtime,
                        send,
                        &TransferAnswer::Limit {
                            which: TransferLimit::Transfers,
                            retry_after: None,
                        },
                    )
                    .await;
                }
                // Recorded before the first byte moves: a name that turns out complete or in
                // conflict leaves no entry, and an entry the log cannot take means it is not run.
                if !run.resumed
                    && let Err(error) = self.record(&run.pair, &run.right, &offer, now)
                {
                    self.forget(&key);
                    let retry = error.retry();
                    let _ =
                        answer(&*self.runtime, send, &TransferAnswer::NotRecorded { retry }).await;
                    return Err(TransferError::Audit(error));
                }
                let have = run.have;
                if !stream::write_whole(
                    &*self.runtime,
                    &mut send,
                    &wire::encode_answer(&TransferAnswer::Resume { have }),
                    TRANSFER_ANSWER_BUDGET,
                )
                .await
                {
                    return Ok(());
                }
                let sink = self
                    .sink
                    .clone()
                    .expect("the floor refuses file ingress when the product has no sink");
                if let Some(verdict) = self
                    .read_bytes(&offer, &*sink, &mut send, &mut recv, &key, &run, now)
                    .await
                {
                    let _ = answer(&*self.runtime, send, &verdict).await;
                }
                Ok(())
            }
            Decided::Answered {
                under,
                answer: owed,
            } => {
                self.respond(&key, &offer, now, send, under, owed).await;
                Ok(())
            }
            Decided::AnsweredThen {
                under,
                answer: owed,
                error,
            } => {
                self.respond(&key, &offer, now, send, under, owed).await;
                Err(error)
            }
            Decided::Nothing => Ok(()),
        }
    }

    /// Remember an answered decision and send its answer; [`Decided::AnsweredThen`] carries any
    /// error the caller returns after the answer.
    async fn respond(
        &self,
        key: &(Fingerprint, TransferName),
        offer: &wire::Offer,
        now: Timestamp,
        send: SendStream,
        under: Option<(Pair, Right)>,
        owed: TransferAnswer,
    ) {
        if let Some((pair, right)) = under {
            let state = state_of(&owed, offer.length);
            self.remember(key, pair, right, offer, state, now);
        }
        let _ = answer(&*self.runtime, send, &owed).await;
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one offer's judgement is the order of its answers: the resume rate or the start limit, the running limit, the right, the floor, the product's refusal, then what the sink holds"
    )]
    fn judge(
        &self,
        peer: &Fingerprint,
        now: Timestamp,
        offer: &wire::Offer,
        key: &(Fingerprint, TransferName),
    ) -> Result<Decided, TransferError> {
        // The order is the start limit (or, for a resume, the resume rate), the running limit,
        // the right, the floor (also where a product with no sink is refused), the product's
        // refusal, then what the sink already holds — stated only after the transfer is
        // authorised.
        // The running limit is counted again under the record's own lock, which makes it hold
        // when two offers arrive together.
        let remembered = self.remembered().get(key).cloned().filter(|authorised| {
            authorised.running()
                && authorised.length == offer.length
                && authorised.digest == offer.digest
        });
        let resumed = remembered.is_some();
        let (pair, right) = if let Some(authorised) = remembered {
            // A resume is charged to its own rate here, before the binding is re-checked: the walk
            // of the record and of the unfinished place is the work the rate bounds.
            if let Some(retry_after) =
                self.resumes
                    .admit(peer, now, TRANSFER_START_WINDOW, MAX_TRANSFER_RESUMES)
            {
                return Ok(Decided::Answered {
                    under: None,
                    answer: TransferAnswer::Limit {
                        which: TransferLimit::Resumes,
                        retry_after: Some(retry_after),
                    },
                });
            }
            if self.same_pair(peer, &authorised.pair)? {
                (authorised.pair, authorised.right)
            } else {
                self.settle(
                    key,
                    TransferState::failed(TransferFailure::Refused {
                        step: Step::Right,
                        retry: Retry::Never,
                    }),
                );
                return Ok(Decided::Answered {
                    under: None,
                    answer: TransferAnswer::Refused {
                        step: Step::Right,
                        retry: Retry::Never,
                    },
                });
            }
        } else {
            if let Some(retry_after) =
                self.windows
                    .admit(peer, now, TRANSFER_START_WINDOW, MAX_TRANSFER_STARTS)
            {
                return Ok(Decided::Answered {
                    under: None,
                    answer: TransferAnswer::Limit {
                        which: TransferLimit::Starts,
                        retry_after: Some(retry_after),
                    },
                });
            }
            if Self::running_elsewhere(&self.remembered(), key) >= MAX_RUNNING_TRANSFERS {
                return Ok(Decided::Answered {
                    under: None,
                    answer: TransferAnswer::Limit {
                        which: TransferLimit::Transfers,
                        retry_after: None,
                    },
                });
            }
            match self.rights.may_put_file(peer, &*self.floor, now, None)? {
                Admission::Allowed { pair, right, .. } => (pair, right),
                Admission::Unbound => return Ok(Decided::Nothing),
                Admission::Refused(refusal) => {
                    return Ok(Decided::Answered {
                        under: None,
                        answer: TransferAnswer::Refused {
                            step: refusal.wire_step(),
                            retry: refusal.retry(),
                        },
                    });
                }
            }
        };
        // Neither a binding nor a claim has arrived, so there is no pair to name yet: the
        // sender is told nothing and asks again.
        let sink = self
            .sink
            .clone()
            .expect("the decision refuses file ingress when the product has no sink");
        if stream::caught(|| sink.refuses(peer, &offer.name, offer.length), true) {
            if let Err(error) =
                self.rights
                    .audit_product_refusal(now, &pair, right.capability(), None)
            {
                return Ok(Decided::AnsweredThen {
                    under: None,
                    answer: TransferAnswer::NotRecorded {
                        retry: error.retry(),
                    },
                    error: TransferError::Rights(error),
                });
            }
            return Ok(Decided::Answered {
                under: Some((pair, right)),
                answer: TransferAnswer::RefusedByProduct,
            });
        }
        let Some(held) =
            stream::caught_option(|| sink.held(peer, &offer.name, offer.length, &offer.digest))
        else {
            return Ok(Decided::Answered {
                under: Some((pair, right)),
                answer: TransferAnswer::StoreFailed,
            });
        };
        // A sink is a product's code and can panic; its panic is this machine's store
        // failing, never a guess about what the sink holds, and the task survives it.
        let reply = if held.taken || held.conflicts_with(&offer.digest) {
            TransferAnswer::Conflict
        } else if held.full {
            TransferAnswer::Limit {
                which: TransferLimit::Unfinished,
                retry_after: None,
            }
        } else if held.bytes > offer.length {
            TransferAnswer::Malformed
        } else if held.bytes < offer.length {
            TransferAnswer::Resume { have: held.bytes }
        } else {
            match stream::assembled_of(|| sink.assembled(peer, &offer.name)) {
                Some(digest) if digest == offer.digest => TransferAnswer::AlreadyComplete,
                Some(_) => TransferAnswer::DigestMismatch,
                // The order is the point: a name it will not publish over, or held toward another
                // digest, is a conflict before a byte moves; a place that cannot take the file is
                // this machine's own limit; more bytes than the file has toward *this* digest is an
                // offer this build cannot believe; every byte toward it is the one case only the
                // sink can settle; anything less is a resume.
                // The sink holds every byte and cannot say what it assembled; the crate has no
                // evidence either way, so this is "the receiver could not store it" and not a
                // digest mismatch.
                None => TransferAnswer::StoreFailed,
            }
        };
        Ok(match reply {
            TransferAnswer::Resume { have } => Decided::Go(Run {
                pair,
                right,
                have,
                resumed,
            }),
            answer => Decided::Answered {
                under: Some((pair, right)),
                answer,
            },
        })
    }

    fn record(
        &self,
        pair: &Pair,
        right: &Right,
        offer: &wire::Offer,
        now: Timestamp,
    ) -> Result<(), AuditError> {
        self.rights.audit().append(&Entry {
            at: now,
            act: Act::TransferAllowed {
                pair: pair.clone(),
                capability: right.capability(),
                name: offer.name.as_bytes().to_vec(),
                length: offer.length,
                digest: *offer.digest.as_bytes(),
                issuer: right.issuer().clone(),
                expires_at: right.expires_at(),
            },
        })
    }

    fn remember(
        &self,
        key: &(Fingerprint, TransferName),
        pair: Pair,
        right: Right,
        offer: &wire::Offer,
        state: TransferState,
        now: Timestamp,
    ) {
        let outcome = {
            let mut remembered = self.remembered();
            replace(
                &mut remembered,
                key,
                Authorised {
                    pair,
                    right,
                    length: offer.length,
                    digest: offer.digest,
                    seen: now,
                    state,
                    stopped_here: false,
                    wrote: false,
                    told: false,
                },
            )
        };
        if let Some(outcome) = outcome {
            self.tell(&key.0, &key.1, outcome);
        }
    }

    /// How many transfers `key`'s peer has running under *other* names; the entry under `key`
    /// is not counted, because a new decision replaces it.
    fn running_elsewhere(
        remembered: &BTreeMap<(Fingerprint, TransferName), Authorised>,
        key: &(Fingerprint, TransferName),
    ) -> usize {
        remembered
            .iter()
            .filter(|((peer, name), authorised)| {
                *peer == key.0 && *name != key.1 && authorised.running()
            })
            .count()
    }

    /// Take one of this machine's running places for the peer — or, for a resume, keep the one
    /// it already holds — and record it as running from `have`.
    fn occupy(
        &self,
        key: &(Fingerprint, TransferName),
        offer: &wire::Offer,
        run: &Run,
        now: Timestamp,
    ) -> bool {
        let outcome = {
            let mut remembered = self.remembered();
            let running = Self::running_elsewhere(&remembered, key);
            if !run.resumed && running >= MAX_RUNNING_TRANSFERS {
                return false;
            }
            let earlier = remembered.get(key).filter(|_| run.resumed);
            let wrote = earlier.is_some_and(|earlier| earlier.wrote);
            let told = earlier.is_some_and(|earlier| earlier.told);
            let stopped_here = earlier.is_some_and(|earlier| earlier.stopped_here);
            let state = match earlier {
                Some(earlier) if earlier.stopped_here => earlier.state.clone(),
                _ => TransferState::Running {
                    moved: run.have,
                    of: offer.length,
                },
            };
            let next = Authorised {
                pair: run.pair.clone(),
                right: run.right.clone(),
                length: offer.length,
                digest: offer.digest,
                seen: now,
                state,
                stopped_here,
                wrote,
                told,
            };
            // A resume is the same transfer: what the sink already took or was told carries over
            // the attempt that ended, and so does a stop this machine's person made.
            if run.resumed {
                remembered.insert(key.clone(), next);
                None
            } else {
                replace(&mut remembered, key, next)
            }
        };
        if let Some(outcome) = outcome {
            self.tell(&key.0, &key.1, outcome);
        }
        true
    }

    fn forget(&self, key: &(Fingerprint, TransferName)) {
        self.remembered().remove(key);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one chunk's life is the order: the stop, the read, the sink's three answers, the progress word and the one last look at the stream, each with the bound that ends it"
    )]
    #[expect(
        clippy::too_many_arguments,
        reason = "the offer, sink, both stream halves, key, run and request moment are each the caller's own"
    )]
    async fn read_bytes(
        &self,
        offer: &wire::Offer,
        sink: &dyn Sink,
        send: &mut SendStream,
        recv: &mut RecvStream,
        key: &(Fingerprint, TransferName),
        run: &Run,
        now: Timestamp,
    ) -> Option<TransferAnswer> {
        let mut offset = run.have;
        let mut buffer = vec![0u8; TRANSFER_CHUNK];
        let mut last = self.runtime.now();
        // Read the file's bytes into the sink, and answer the verdict the sender is owed.
        // `None` is no answer at all: the sending side stopped it, or the connection went
        // away and the transfer waits for the pair. The sender knows or will ask again.
        let mut stated = last;
        while offset < offer.length {
            if self.stopped(key) {
                return Some(TransferAnswer::Stopped);
            }
            let room = usize::try_from(offer.length - offset)
                .unwrap_or(TRANSFER_CHUNK)
                .min(TRANSFER_CHUNK);
            let read = timeout(
                &*self.runtime,
                TRANSFER_STALL,
                recv.read(&mut buffer[..room]),
            )
            .await;
            let count = match read {
                Some(Ok(Some(count))) if count > 0 => count,
                Some(Err(ReadError::Reset(code)))
                    if code == VarInt::from_u32(TRANSFER_STOP_CODE) =>
                {
                    self.settle(key, TransferState::Stopped);
                    return None;
                }
                Some(Ok(_) | Err(ReadError::Reset(_))) => {
                    self.settle(
                        key,
                        TransferState::failed(TransferFailure::SourceUnreadable),
                    );
                    return None;
                }
                Some(Err(_)) => {
                    self.settle(key, TransferState::Waiting);
                    return None;
                }
                None => {
                    self.settle(key, TransferState::failed(TransferFailure::NoProgress));
                    return None;
                }
            };
            let mut waited = false;
            loop {
                if self.stopped(key) {
                    return Some(TransferAnswer::Stopped);
                }
                match stream::stored_of(|| {
                    sink.write(&key.0, &offer.name, &offer.digest, offset, &buffer[..count])
                }) {
                    Stored::Accepted => break,
                    Stored::NotNow => {
                        // The sink has answered "not now" for the whole stall bound. Before
                        // calling that a store failure, look at the stream once more: a stop from
                        // the sending side is a reset, and a reset is only visible by reading.
                        waited = true;
                        if self.runtime.now().duration_since(last) >= TRANSFER_STALL {
                            if let Some(state) =
                                last_look(&*self.runtime, recv, &mut buffer[..count]).await
                            {
                                self.settle(key, state);
                                return None;
                            }
                            self.settle(key, TransferState::failed(TransferFailure::StoreFailed));
                            return Some(TransferAnswer::StoreFailed);
                        }
                        sleep(&*self.runtime, TRANSFER_POLL).await;
                    }
                    Stored::Refused => {
                        if let Err(error) = self.rights.audit_product_refusal(
                            now,
                            &run.pair,
                            run.right.capability(),
                            None,
                        ) {
                            let retry = error.retry();
                            self.settle(
                                key,
                                TransferState::failed(TransferFailure::NotRecorded { retry }),
                            );
                            return Some(TransferAnswer::NotRecorded { retry });
                        }
                        self.settle(
                            key,
                            TransferState::failed(TransferFailure::RefusedByProduct),
                        );
                        return Some(TransferAnswer::RefusedByProduct);
                    }
                    Stored::Failed => {
                        self.settle(key, TransferState::failed(TransferFailure::StoreFailed));
                        return Some(TransferAnswer::StoreFailed);
                    }
                }
            }
            offset += u64::try_from(count).expect("a chunk is far below a u64");
            last = self.runtime.now();
            self.settle(
                key,
                TransferState::Running {
                    moved: offset,
                    of: offer.length,
                },
            );
            if waited || self.runtime.now().duration_since(stated) >= TRANSFER_POLL {
                let word = wire::encode_answer(&TransferAnswer::Running { have: offset });
                if !stream::write_whole(&*self.runtime, send, &word, TRANSFER_POLL).await {
                    let _ = send.reset(VarInt::from_u32(TRANSFER_BROKEN_CODE));
                    let state = last_look(&*self.runtime, recv, &mut buffer[..count])
                        .await
                        .unwrap_or(TransferState::Waiting);
                    self.settle(key, state);
                    return None;
                }
                stated = self.runtime.now();
            }
        }
        let verdict = match stream::assembled_of(|| sink.assembled(&key.0, &offer.name)) {
            Some(digest) if digest == offer.digest => TransferAnswer::Complete,
            Some(_) => TransferAnswer::DigestMismatch,
            None => TransferAnswer::StoreFailed,
        };
        let settled = self.settle(key, state_of(&verdict, offer.length));
        if verdict == TransferAnswer::Complete && settled == Settled::Failed {
            let failed = TransferAnswer::StoreFailed;
            self.note(key, state_of(&failed, offer.length));
            return Some(failed);
        }
        Some(verdict)
    }

    fn stopped(&self, key: &(Fingerprint, TransferName)) -> bool {
        self.remembered()
            .get(key)
            .is_some_and(|authorised| authorised.stopped_here)
    }

    /// Record where a receiving transfer stands, tell the sink if it just ended, and answer the
    /// sink's verdict, so a file it could not publish fails the transfer before the far side is
    /// answered.
    fn settle(&self, key: &(Fingerprint, TransferName), state: TransferState) -> Settled {
        self.note(key, state)
            .map_or(Settled::Done, |outcome| self.tell(&key.0, &key.1, outcome))
    }

    fn note(
        &self,
        key: &(Fingerprint, TransferName),
        state: TransferState,
    ) -> Option<TransferOutcome> {
        let now = self.moment.now();
        let mut remembered = self.remembered();
        let authorised = remembered.get_mut(key)?;
        authorised.wrote |= matches!(&state, TransferState::Running { moved, .. } if *moved > 0);
        if !authorised.stopped_here {
            authorised.state = state;
        }
        authorised.seen = now;
        authorised.take_outcome()
    }

    fn same_pair(&self, peer: &Fingerprint, pair: &Pair) -> Result<bool, TransferError> {
        let Some(record) = self.rights.reread(peer)? else {
            return Ok(false);
        };
        Ok(record.pair().as_ref() == Some(pair))
    }
}

fn elapsed(now: Timestamp, earlier: Timestamp) -> Duration {
    Duration::from_secs(now.unix_seconds().saturating_sub(earlier.unix_seconds()))
}

/// The limit a throttling answer names, and the delay it named, when the answer is one; a limit
/// that ends the transfer is not a throttle, and its delay is a number nothing acts on.
fn throttle_of(answer: &TransferAnswer) -> Option<(TransferLimit, Duration)> {
    match *answer {
        TransferAnswer::Limit { which, retry_after } if which.throttles() => Some((
            which,
            retry_after
                .unwrap_or_default()
                .clamp(MIN_THROTTLE_WAIT, TRANSFER_THROTTLE_CAP),
        )),
        _ => None,
    }
}

fn state_of(answer: &TransferAnswer, length: u64) -> TransferState {
    match answer {
        TransferAnswer::Complete | TransferAnswer::AlreadyComplete => {
            TransferState::Finished { bytes: length }
        }
        TransferAnswer::Running { .. } => TransferState::AlreadyRunning,
        TransferAnswer::Refused { step, retry } => {
            TransferState::failed(TransferFailure::Refused {
                step: *step,
                retry: *retry,
            })
        }
        TransferAnswer::RefusedByProduct => {
            TransferState::failed(TransferFailure::RefusedByProduct)
        }
        TransferAnswer::NotRecorded { retry } => {
            TransferState::failed(TransferFailure::NotRecorded { retry: *retry })
        }
        TransferAnswer::Limit { which, retry_after } => {
            TransferState::failed(TransferFailure::Limit {
                which: *which,
                retry_after: *retry_after,
            })
        }
        TransferAnswer::Conflict => TransferState::failed(TransferFailure::Conflict),
        TransferAnswer::TooLarge => TransferState::failed(TransferFailure::TooLarge),
        TransferAnswer::DigestMismatch => TransferState::failed(TransferFailure::DigestMismatch),
        TransferAnswer::StoreFailed => TransferState::failed(TransferFailure::StoreFailed),
        TransferAnswer::Stopped => TransferState::failed(TransferFailure::StoppedByReceiver),
        TransferAnswer::Malformed => TransferState::failed(TransferFailure::Malformed),
        TransferAnswer::Resume { .. } => TransferState::failed(TransferFailure::NotUnderstood),
    }
}

/// The one look at the stream a receiver takes before calling a sink's "not now" a store
/// failure: a stop from the sending side is a reset, and a reset is only visible by reading.
async fn last_look(
    runtime: &dyn Runtime,
    recv: &mut RecvStream,
    buffer: &mut [u8],
) -> Option<TransferState> {
    match timeout(runtime, TRANSFER_POLL, recv.read(buffer)).await {
        Some(Err(ReadError::Reset(code))) if code == VarInt::from_u32(TRANSFER_STOP_CODE) => {
            Some(TransferState::Stopped)
        }
        Some(Err(ReadError::Reset(_))) => {
            Some(TransferState::failed(TransferFailure::SourceUnreadable))
        }
        Some(Err(_)) => Some(TransferState::Waiting),
        Some(Ok(Some(_) | None)) | None => None,
    }
}

/// Write one transfer answer back; always `Ok(())`, so a caller can tail-return the call.
async fn answer(
    runtime: &dyn Runtime,
    send: SendStream,
    answer: &TransferAnswer,
) -> Result<(), TransferError> {
    stream::write_reply(
        runtime,
        send,
        &wire::encode_answer(answer),
        TRANSFER_ANSWER_BUDGET,
    )
    .await;
    Ok(())
}

/// Read one whole frame, its magic first: the bytes an earlier look left, then the body its
/// header states. `magic` is the frame's own opening — an answer's is longer than an offer's —
/// and `cap` the most the body may take.
async fn read_frame(
    runtime: &dyn Runtime,
    words: &mut Words<'_>,
    magic: &[u8],
    header: usize,
    cap: usize,
    budget: Duration,
) -> Frame {
    let started = runtime.now();
    let left = || budget.saturating_sub(runtime.now().duration_since(started));
    let recv = &mut *words.recv;
    let partial = &mut words.partial;
    let mut ended = stream::read_upto(runtime, recv, partial, magic.len(), left()).await;
    if !stream::is_open_magic(magic, partial) {
        return Frame::Broken;
    }
    if partial.len() < magic.len() {
        return if ended { Frame::Gone } else { Frame::Quiet };
    }
    ended = stream::read_upto(runtime, recv, partial, header, left()).await;
    if partial.len() < header {
        return if ended { Frame::Gone } else { Frame::Quiet };
    }
    let Some(body) = stream::body_length(partial, header) else {
        return Frame::Broken;
    };
    if body > cap {
        return Frame::Broken;
    }
    let total = header + body;
    ended = stream::read_upto(runtime, recv, partial, total, left()).await;
    if partial.len() < total {
        return if ended { Frame::Gone } else { Frame::Quiet };
    }
    partial.truncate(total);
    Frame::Whole(std::mem::take(partial))
}

impl TransferError {
    /// Whether a person's act can change this.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Refused(refusal) => refusal.person_can_help(),
            Self::Record(error) => error.person_can_help(),
            Self::Audit(error) => error.person_can_help(),
            Self::Rights(error) => error.person_can_help(),
            Self::Empty | Self::TooLarge => true,
            Self::Limit { .. } | Self::NoSource => false,
        }
    }
}

impl TransferFailure {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::Refused { retry, .. } | Self::NotRecorded { retry } => *retry,
            Self::NoProgress => Retry::Later,
            Self::NoPair | Self::SourceUnreadable => Retry::Now,
            Self::Limit { which, retry_after } => retry_after.map_or(which.retry(), Retry::After),
            Self::NotUnderstood
            | Self::Malformed
            | Self::RefusedByProduct
            | Self::Conflict
            | Self::TooLarge
            | Self::DigestMismatch
            | Self::StoreFailed
            | Self::StoppedByReceiver
            | Self::TrustWithdrawn => Retry::Never,
        }
    }

    /// Whether a person's act can change this.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Refused { step, .. } => step.person_can_help(),
            Self::Limit { which, .. } => which.person_can_help(),
            Self::Conflict
            | Self::TooLarge
            | Self::SourceUnreadable
            | Self::StoreFailed
            | Self::TrustWithdrawn
            | Self::StoppedByReceiver
            | Self::NotRecorded { .. } => true,
            Self::NotUnderstood
            | Self::Malformed
            | Self::RefusedByProduct
            | Self::DigestMismatch
            | Self::NoProgress
            | Self::NoPair => false,
        }
    }
}

impl TransferNameError {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed:
    /// the host passed the name, so a retry cannot help.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        Retry::Never
    }

    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        false
    }
}

impl TransferLimit {
    #[must_use]
    pub const fn person_can_help(self) -> bool {
        matches!(self, Self::Unfinished)
    }
}
