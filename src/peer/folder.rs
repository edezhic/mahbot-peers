//! A folder one machine exposes to a peer, and the files in it: one bidirectional stream per
//! operation, told from a message, an action, a listing, a transfer, a view or a byte stream by the
//! frame's magic.
//! The receiver decides every operation on its own machine, in one order: authenticate, right,
//! the floor; the one audit row is written before the effect. Listing, reading, fetching and
//! watching are "take files from me"; writing, replacing, deleting and renaming are "put files on
//! me". A watch is one live stream that ends when the right is withdrawn or ended, the pair is
//! rebound or gone, or the queue falls behind; it keeps no state on disk.
//! The library knows nothing about sync policy: it moves the bytes a product's folder answers for,
//! sorts a listing by name and bounds it, and never decides what a change means. The product's
//! folder is the security boundary — the library proves only that a name is a relative sequence
//! of ordinary components.

mod wire;

pub(crate) use wire::REQUEST_MAGIC;

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use quinn::{Endpoint, ReadError, RecvStream, Runtime, SendStream, VarInt, WriteError};

use crate::beacon::{sleep, timeout};
use crate::identity::{Fingerprint, PeerId};
use crate::peer::MIN_THROTTLE_WAIT;
use crate::peer::access::{Pair, Right, breaks_a_line};
use crate::peer::audit::{Act, AuditError, AuditLog, Entry};
use crate::peer::connect::{
    Connections, DIAL_BUDGET, REQUEST_RECORD_READ, TRUST_POLL, Traffic, Unvouched,
};
use crate::peer::moment::Moment;
use crate::peer::record::{RecordError, RecordStore, Timestamp, Untrusted};
use crate::peer::refusal::{Refusal, Step};
use crate::peer::rights::{Admission, Floor, Recheck, Rights, RightsError, Supplies};
use crate::peer::stream;
use crate::peer::transfer::{
    self, Digest, Held, MAX_TRANSFER_BYTES, Read, Settled, Stored, TRANSFER_CHUNK, TransferOutcome,
};
use crate::peer::window::Windows;

/// The most bytes a whole folder path may have.
pub const MAX_FOLDER_PATH_BYTES: usize = 1024;

/// The most bytes one component of a folder path may have.
pub const MAX_FOLDER_COMPONENT_BYTES: usize = 255;

/// The most components a folder path may have.
pub const MAX_FOLDER_DEPTH: usize = 32;

/// The most entries one listing may carry.
pub const MAX_FOLDER_ENTRIES: usize = 4096;

/// The most bytes an encoded listing may take.
pub const MAX_FOLDER_LISTING_BYTES: usize = 1024 * 1024;

/// The most bytes one read may ask for.
pub const MAX_FILE_READ_BYTES: usize = 256 * 1024;

/// The most changes one watch queues before it ends as [`FolderError::Lagged`].
pub const MAX_WATCH_QUEUE: usize = 64;

/// The most watches one machine serves at once.
pub const MAX_WATCHES: usize = 64;

/// How many folder operations one peer may start in one [`FOLDER_START_WINDOW`]. One walk of a
/// full listing (`MAX_FOLDER_ENTRIES`) with one read per entry fits inside it.
pub(crate) const MAX_FOLDER_STARTS: u32 = 8192;

/// The window [`MAX_FOLDER_STARTS`] is counted over.
pub(crate) const FOLDER_START_WINDOW: Duration = Duration::from_secs(60);

/// A delay longer than the window it is measured in would hold a start back longer than the peer's
/// own limit, so a throttle is clamped to this.
pub(crate) const FOLDER_THROTTLE_CAP: Duration = FOLDER_START_WINDOW;

/// The whole answer to one operation is bounded by it.
pub(crate) const FOLDER_ANSWER_BUDGET: Duration = Duration::from_secs(30);

/// How long reaching the pair may take: the record read and the dial share it, as an action's.
pub const FOLDER_BUDGET: Duration = Duration::from_secs(185);

// The published total is the two halves: a stage added to either without re-arguing it fails here.
const _: () = assert!(
    FOLDER_BUDGET.as_secs() == REQUEST_RECORD_READ.as_secs() + DIAL_BUDGET.as_secs(),
    "the folder budget is not the record read's window plus one dial"
);
const _: () = assert!(
    DIAL_BUDGET.as_nanos() < FOLDER_BUDGET.as_nanos(),
    "the folder budget is not longer than the dial its record read reserves"
);
const _: () = assert!(
    MIN_THROTTLE_WAIT.as_secs() <= FOLDER_START_WINDOW.as_secs(),
    "the shortest wait a folder start can name is longer than its window"
);
const _: () = assert!(MAX_FOLDER_COMPONENT_BYTES < MAX_FOLDER_PATH_BYTES);
const _: () = assert!(
    MAX_FOLDER_STARTS as usize > MAX_FOLDER_ENTRIES,
    "a full folder walk must fit in one start window"
);
const _: () = assert!(MAX_WATCH_QUEUE > 0 && MAX_WATCHES > 0);
const _: () = assert!(WATCH_POLL.as_millis() < transfer::TRANSFER_STALL.as_millis());

/// A bound on no progress while a product's source or folder answers
/// [`Read::NotNow`] or [`Stored::NotNow`].
pub(crate) const FOLDER_STALL: Duration = transfer::TRANSFER_STALL;

/// Paces every wait measured in looks.
pub(crate) const FOLDER_POLL: Duration = transfer::TRANSFER_POLL;

/// How often a watch wakes to notice a change, a stop or a due right re-read.
pub(crate) const WATCH_POLL: Duration = Duration::from_millis(200);

/// The reset code this layer uses for a stream, a request or an answer.
pub(crate) const FOLDER_STOP_CODE: u32 = 1;

/// A far-side folder failure after a fetch's raw bytes began; distinct from a local stop.
const FOLDER_FAILED_CODE: u32 = 2;

/// A relative path inside the exposed folder: a sequence of ordinary components joined by `/`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FolderPath(String);

impl FolderPath {
    /// Refuse an empty path, one over [`MAX_FOLDER_PATH_BYTES`], one with a leading or trailing
    /// `/` or an empty component, one deeper than [`MAX_FOLDER_DEPTH`], a component longer than
    /// [`MAX_FOLDER_COMPONENT_BYTES`], `.` or `..`, a component ending in `.` or a space, and any
    /// `\`, `:`, `<`, `>`, `"`, `|`, `?`, `*` or character that breaks or reorders a line.
    pub fn new(text: &str) -> Result<Self, FolderPathError> {
        if text.is_empty() {
            return Err(FolderPathError::Empty);
        }
        if text.len() > MAX_FOLDER_PATH_BYTES {
            return Err(FolderPathError::TooLong { bytes: text.len() });
        }
        if text.starts_with('/') || text.ends_with('/') {
            return Err(FolderPathError::ComponentEmpty);
        }
        let depth = text.split('/').count();
        if depth > MAX_FOLDER_DEPTH {
            return Err(FolderPathError::TooDeep { components: depth });
        }
        for component in text.split('/') {
            if component.is_empty() {
                return Err(FolderPathError::ComponentEmpty);
            }
            if component.len() > MAX_FOLDER_COMPONENT_BYTES {
                return Err(FolderPathError::ComponentTooLong {
                    bytes: component.len(),
                });
            }
            if component == "." || component == ".." {
                return Err(FolderPathError::DotComponent);
            }
            if component.ends_with('.') || component.ends_with(' ') {
                return Err(FolderPathError::TrailingDotOrSpace);
            }
            if let Some(character) = component.chars().find(|character| {
                matches!(*character, '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
                    || breaks_a_line(*character)
            }) {
                return Err(FolderPathError::Character { character });
            }
        }
        Ok(Self(text.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Display for FolderPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderPathError {
    Empty,
    TooLong { bytes: usize },
    TooDeep { components: usize },
    ComponentEmpty,
    ComponentTooLong { bytes: usize },
    DotComponent,
    TrailingDotOrSpace,
    Character { character: char },
}

impl FolderPathError {
    /// A path the host passed is the host's to fix, never a person's act on the pair.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        false
    }
}

impl fmt::Display for FolderPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("a folder path cannot be empty"),
            Self::TooLong { bytes } => write!(
                f,
                "a folder path of {bytes} bytes is longer than {MAX_FOLDER_PATH_BYTES}"
            ),
            Self::TooDeep { components } => write!(
                f,
                "a folder path of {components} components is deeper than {MAX_FOLDER_DEPTH}"
            ),
            Self::ComponentEmpty => f.write_str("a folder path cannot hold an empty component"),
            Self::ComponentTooLong { bytes } => write!(
                f,
                "a folder path component of {bytes} bytes is longer than \
                 {MAX_FOLDER_COMPONENT_BYTES}"
            ),
            Self::DotComponent => f.write_str("a folder path cannot hold `.` or `..`"),
            Self::TrailingDotOrSpace => {
                f.write_str("a folder path component cannot end in `.` or a space")
            }
            Self::Character { character } => {
                write!(f, "a folder path cannot hold {character:?}")
            }
        }
    }
}

impl std::error::Error for FolderPathError {}

/// One file a folder holds, as its listing answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderEntry {
    pub name: FolderPath,
    pub size: u64,
    pub digest: Digest,
}

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChangeKind {
    Changed,
    Removed,
    Renamed { to: FolderPath },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderChange {
    pub name: FolderPath,
    pub kind: ChangeKind,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderDone {
    Done,
    Missing,
    Conflict,
    Refused,
}

/// The folder a product exposes to peers.
///
/// The product's folder is the security boundary: it must resolve every [`FolderPath`] component
/// inside the one directory it exposed and must never follow a symbolic link out of it. The
/// library proves only that the name is a relative sequence of ordinary components — no leading
/// or trailing separator, no empty, `.` or `..` component, no separator or drive designator inside
/// one, and no control or bidi character.
///
/// Every call is untrusted product code and can panic; the layer catches every panic and treats
/// it as a refusal or a store failure.
pub trait Folder: Send + Sync {
    /// The truth at the moment it is called; the library sorts by name and bounds the count and
    /// encoded size.
    fn listing(&self) -> Vec<FolderEntry>;

    /// Whether this folder currently holds `name`; the library asks before delete and rename so
    /// checking one name does not require a listing.
    fn holds(&self, name: &FolderPath) -> bool;

    /// Fill `into` from `offset`; the library loops until the requested bound or [`Read::Ended`].
    /// An absent name answers [`Read::Missing`].
    fn read(&self, name: &FolderPath, offset: u64, into: &mut [u8]) -> Read;

    /// For `replace` false an existing file must be reported `taken: true`; for `replace` true a
    /// complete existing file is not taken and reports zero bytes and `toward: None` unless
    /// resuming a partial of the same digest.
    fn held(&self, name: &FolderPath, length: u64, replace: bool) -> Held;

    /// Same chunk, [`Stored::NotNow`] and [`Stored::Refused`] semantics as
    /// [`crate::peer::Sink::write`].
    fn write(
        &self,
        name: &FolderPath,
        toward: &Digest,
        replace: bool,
        offset: u64,
        bytes: &[u8],
    ) -> Stored;

    /// Commit and publish the bytes; answer the digest the receiver computed, or `None` when the
    /// store failed. The library compares it with the digest the sender named.
    fn assembled(&self, name: &FolderPath, replace: bool) -> Option<Digest>;

    /// Called once on every terminal path; same contract as [`crate::peer::Sink::ended`].
    fn ended(&self, name: &FolderPath, outcome: TransferOutcome) -> Settled;

    fn remove(&self, name: &FolderPath) -> FolderDone;

    /// Must not overwrite another name: answer [`FolderDone::Conflict`] when `to` exists and
    /// differs from `from`; renaming a name to itself answers [`FolderDone::Done`].
    fn rename(&self, from: &FolderPath, to: &FolderPath) -> FolderDone;
}

/// The bytes a sender reads from its own side; every call is caught and a panic is [`Read::Failed`].
pub trait FolderSource: Send + Sync {
    fn read(&self, name: &FolderPath, offset: u64, into: &mut [u8]) -> Read;
}

/// Where fetched bytes land on the requester; mirrors [`crate::peer::Sink`] with a [`FolderPath`].
/// Every call is untrusted product code and a panic is a store failure.
pub trait FolderSink: Send + Sync {
    fn held(&self, peer: &Fingerprint, name: &FolderPath, length: u64) -> Held;

    fn write(
        &self,
        peer: &Fingerprint,
        name: &FolderPath,
        toward: &Digest,
        offset: u64,
        bytes: &[u8],
    ) -> Stored;

    fn assembled(&self, peer: &Fingerprint, name: &FolderPath) -> Option<Digest>;

    fn ended(&self, peer: &Fingerprint, name: &FolderPath, outcome: TransferOutcome) -> Settled;
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnStale {
    Refuse,
    Restart,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileRead {
    pub bytes: Vec<u8>,
    pub eof: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fetched {
    pub bytes: u64,
    pub digest: Digest,
}

#[derive(Debug)]
#[non_exhaustive]
pub enum FolderError {
    Refused(Refusal),
    Record(RecordError),
    Audit(AuditError),
    Rights(RightsError),
    RefusedByPeer { step: Step },
    NotReached,
    NoFetchSink,
    NotFound,
    Conflict,
    EmptyRead,
    TooLarge { bytes: Option<u64>, limit: u64 },
    TooManyEntries { limit: usize },
    DigestMismatch,
    StoreFailed,
    Stale,
    SinkTaken,
    SinkFull,
    Malformed,
    Lost,
    Ended,
    Busy,
    RightWithdrawn { at: Timestamp },
    RightEnded { at: Timestamp },
    Rebound,
    PairGone,
    Lagged,
    Limit { retry_after: Option<Duration> },
    Unauthorised,
}

impl FolderError {
    #[must_use]
    pub fn deferrable(&self) -> bool {
        match self {
            Self::Record(error) => error.deferrable(),
            Self::Audit(error) => error.deferrable(),
            Self::Rights(error) => error.deferrable(),
            _ => false,
        }
    }

    /// Whether a person's act can change this.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Refused(refusal) => refusal.person_can_help(),
            Self::Record(error) => error.person_can_help(),
            Self::Audit(error) => error.person_can_help(),
            Self::Rights(error) => error.person_can_help(),
            Self::RefusedByPeer { step } => step.person_can_help(),
            Self::RightWithdrawn { .. }
            | Self::RightEnded { .. }
            | Self::Rebound
            | Self::PairGone
            | Self::NotFound
            | Self::Conflict
            | Self::TooLarge { .. }
            | Self::TooManyEntries { .. }
            | Self::Stale
            | Self::SinkTaken
            | Self::SinkFull
            | Self::Ended => true,
            Self::NotReached
            | Self::NoFetchSink
            | Self::EmptyRead
            | Self::DigestMismatch
            | Self::StoreFailed
            | Self::Malformed
            | Self::Lost
            | Self::Busy
            | Self::Lagged
            | Self::Limit { .. }
            | Self::Unauthorised => false,
        }
    }
}

impl fmt::Display for FolderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => refusal.fmt(f),
            Self::Record(error) => error.fmt(f),
            Self::Audit(error) => error.fmt(f),
            Self::Rights(error) => error.fmt(f),
            Self::RefusedByPeer { step } => {
                write!(f, "the peer refused the folder operation at step {step}")
            }
            Self::NotReached => f.write_str("the peer could not be reached"),
            Self::NoFetchSink => f.write_str("this machine has no sink for fetched files"),
            Self::NotFound => f.write_str("the peer's folder holds no such file"),
            Self::Conflict => f.write_str("the peer's folder refused to overwrite the file"),
            Self::EmptyRead => f.write_str("a read must ask for at least one byte"),
            Self::TooLarge {
                bytes: Some(bytes),
                limit,
            } => write!(f, "the operation names {bytes} bytes, more than {limit}"),
            Self::TooLarge { bytes: None, .. } => {
                f.write_str("the operation is larger than the peer allows")
            }
            Self::TooManyEntries { limit } => {
                write!(f, "the listing has more than {limit} entries")
            }
            Self::DigestMismatch => f.write_str("the file's digest does not match the one named"),
            Self::StoreFailed => {
                f.write_str("the product's folder or source could not store or read the file")
            }
            Self::Stale => f.write_str("the sink holds a partial file of another digest"),
            Self::SinkTaken => {
                f.write_str("this machine's fetch sink refuses to overwrite the file")
            }
            Self::SinkFull => {
                f.write_str("this machine's fetch sink cannot take the operation now")
            }
            Self::Malformed => f.write_str("the peer's answer was not one this build reads"),
            Self::Lost => f.write_str("the operation was lost before it finished"),
            Self::Ended => f.write_str("the watch ended"),
            Self::Busy => f.write_str("the watch already has a read in flight"),
            Self::RightWithdrawn { at } => write!(
                f,
                "the right was withdrawn at unix second {}",
                at.unix_seconds()
            ),
            Self::RightEnded { at } => {
                write!(f, "the right ended at unix second {}", at.unix_seconds())
            }
            Self::Rebound => f.write_str("the pair was rebound to another assistant"),
            Self::PairGone => f.write_str("the pair is gone"),
            Self::Lagged => f.write_str("the watch fell behind and lost changes"),
            Self::Limit { retry_after } => match retry_after {
                Some(after) => write!(
                    f,
                    "the peer is limiting this operation; retry after {after:?}"
                ),
                None => f.write_str("the peer's folder cannot take this operation now"),
            },
            Self::Unauthorised => {
                f.write_str("the operation was not authorised or could not be recorded")
            }
        }
    }
}

impl std::error::Error for FolderError {}

impl From<RecordError> for FolderError {
    fn from(error: RecordError) -> Self {
        Self::Record(error)
    }
}

impl From<AuditError> for FolderError {
    fn from(error: AuditError) -> Self {
        Self::Audit(error)
    }
}

impl From<RightsError> for FolderError {
    fn from(error: RightsError) -> Self {
        Self::Rights(error)
    }
}

impl From<Untrusted> for FolderError {
    fn from(why: Untrusted) -> Self {
        match why {
            Untrusted::Withdrawn(_) => Self::Refused(Refusal::TrustWithdrawn),
            Untrusted::Closed(_) => Self::Refused(Refusal::Closed),
            Untrusted::NotPaired(_) => Self::Refused(Refusal::NotPaired),
        }
    }
}

/// One live watch of a peer's folder. Dropping the last handle stops the watch.
#[derive(Clone)]
pub struct FolderWatch {
    inner: Arc<WatchInner>,
}

impl fmt::Debug for FolderWatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderWatch")
            .field("peer", &self.inner.peer)
            .field("stopped", &self.inner.stopped.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl FolderWatch {
    #[must_use]
    pub fn peer(&self) -> &Fingerprint {
        &self.inner.peer
    }

    /// Read the next change frame; an end event is the typed error that ended the watch, a clean
    /// end or local stop is [`FolderError::Ended`], a concurrent call is [`FolderError::Busy`],
    /// and a broken stream is [`FolderError::Lost`].
    pub async fn next(&self) -> Result<FolderChange, FolderError> {
        if self.inner.stopped.load(Ordering::SeqCst) {
            return Err(FolderError::Ended);
        }
        let Some(borrowed) = self.inner.take() else {
            return Err(FolderError::Busy);
        };
        let result = self.inner.read_event(borrowed).await;
        if result.is_err() {
            self.inner.stop();
        }
        result
    }

    /// Finish this watch; idempotent. Dropping the last handle does the same.
    pub fn stop(&self) {
        self.inner.stop();
    }
}

struct WatchStream {
    recv: Option<RecvStream>,
    partial: Vec<u8>,
}

struct WatchInner {
    peer: Fingerprint,
    send: Mutex<Option<SendStream>>,
    stream: Mutex<WatchStream>,
    stopped: AtomicBool,
    runtime: Arc<dyn Runtime>,
}

impl WatchInner {
    fn new(
        peer: Fingerprint,
        send: SendStream,
        recv: RecvStream,
        runtime: Arc<dyn Runtime>,
    ) -> Self {
        Self {
            peer,
            send: Mutex::new(Some(send)),
            stream: Mutex::new(WatchStream {
                recv: Some(recv),
                partial: Vec::new(),
            }),
            stopped: AtomicBool::new(false),
            runtime,
        }
    }

    fn stop(&self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        let send = self
            .send
            .lock()
            .expect("a watch's stream is not poisoned")
            .take();
        if let Some(mut send) = send {
            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
        }
    }

    fn take(&self) -> Option<Borrowed<'_>> {
        let mut stream = self
            .stream
            .lock()
            .expect("a watch's stream is not poisoned");
        let recv = stream.recv.take()?;
        let partial = std::mem::take(&mut stream.partial);
        drop(stream);
        Some(Borrowed {
            inner: self,
            recv: Some(recv),
            partial,
        })
    }

    async fn read_event(&self, mut borrowed: Borrowed<'_>) -> Result<FolderChange, FolderError> {
        let runtime = &*self.runtime;
        loop {
            if self.stopped.load(Ordering::SeqCst) {
                return Err(FolderError::Ended);
            }
            let magic = wire::EVENT_MAGIC;
            if borrowed.partial.len() < magic.len() {
                match read_slice(
                    runtime,
                    &mut borrowed.recv,
                    &mut borrowed.partial,
                    magic.len(),
                )
                .await
                {
                    Slice::Got => {}
                    Slice::Timeout => continue,
                    Slice::Ended => return Err(FolderError::Ended),
                    Slice::Lost => return Err(FolderError::Lost),
                }
            }
            if !stream::is_open_magic(magic, &borrowed.partial) {
                return Err(FolderError::Lost);
            }
            let header = wire::EVENT_HEADER_BYTES;
            if borrowed.partial.len() < header {
                match read_slice(runtime, &mut borrowed.recv, &mut borrowed.partial, header).await {
                    Slice::Got => {}
                    Slice::Timeout => continue,
                    Slice::Ended => return Err(FolderError::Ended),
                    Slice::Lost => return Err(FolderError::Lost),
                }
            }
            let Some(body) = stream::body_length(&borrowed.partial, header) else {
                return Err(FolderError::Malformed);
            };
            if body > wire::EVENT_CAP {
                return Err(FolderError::Malformed);
            }
            let total = header + body;
            if borrowed.partial.len() < total {
                match read_slice(runtime, &mut borrowed.recv, &mut borrowed.partial, total).await {
                    Slice::Got => {}
                    Slice::Timeout => continue,
                    Slice::Ended => return Err(FolderError::Ended),
                    Slice::Lost => return Err(FolderError::Lost),
                }
            }
            let frame = std::mem::take(&mut borrowed.partial);
            let Some(event) = wire::decode_event(&frame) else {
                return Err(FolderError::Malformed);
            };
            return match event {
                wire::Event::Change(change) => Ok(change),
                wire::Event::End(reason) => Err(map_end(reason)),
            };
        }
    }
}

impl Drop for WatchInner {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        let send = self.send.get_mut().ok().and_then(Option::take);
        if let Some(mut send) = send {
            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
        }
    }
}

struct Borrowed<'a> {
    inner: &'a WatchInner,
    recv: Option<RecvStream>,
    partial: Vec<u8>,
}

impl Drop for Borrowed<'_> {
    fn drop(&mut self) {
        if let Some(recv) = self.recv.take()
            && let Ok(mut stream) = self.inner.stream.lock()
        {
            stream.recv = Some(recv);
            stream.partial = std::mem::take(&mut self.partial);
        }
    }
}

enum Slice {
    Got,
    Timeout,
    Ended,
    Lost,
}

async fn read_slice(
    runtime: &dyn Runtime,
    recv: &mut Option<RecvStream>,
    bytes: &mut Vec<u8>,
    want: usize,
) -> Slice {
    let Some(stream) = recv.as_mut() else {
        return Slice::Lost;
    };
    let started = runtime.now();
    let mut buffer = [0u8; 4096];
    while bytes.len() < want {
        let elapsed = runtime.now().saturating_duration_since(started);
        if elapsed >= WATCH_POLL {
            return Slice::Timeout;
        }
        let room = (want - bytes.len()).min(buffer.len());
        match timeout(
            runtime,
            WATCH_POLL.saturating_sub(elapsed),
            stream.read(&mut buffer[..room]),
        )
        .await
        {
            None => return Slice::Timeout,
            Some(Ok(Some(count))) if count > 0 => bytes.extend_from_slice(&buffer[..count]),
            Some(Ok(None | Some(_))) => return Slice::Ended,
            Some(Err(_)) => return Slice::Lost,
        }
    }
    Slice::Got
}

fn map_end(reason: wire::EndReason) -> FolderError {
    match reason {
        wire::EndReason::RightWithdrawn { at } => FolderError::RightWithdrawn { at },
        wire::EndReason::RightEnded { at } => FolderError::RightEnded { at },
        wire::EndReason::Rebound => FolderError::Rebound,
        wire::EndReason::PairGone => FolderError::PairGone,
        wire::EndReason::TooMany => FolderError::Lagged,
        wire::EndReason::Unauthorised => FolderError::Unauthorised,
    }
}

struct WatchState {
    queue: Mutex<VecDeque<FolderChange>>,
    overflowed: AtomicBool,
    stopping: AtomicBool,
}

impl WatchState {
    fn new() -> Self {
        Self {
            queue: Mutex::new(VecDeque::new()),
            overflowed: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
        }
    }
}

/// The live watches and the places reserved for watches whose audit and permission are not yet
/// written. A place is reserved before either side effect, so a watch that is answered Allowed is
/// guaranteed a place and a refused one writes no audit row.
#[derive(Default)]
struct WatchTable {
    live: BTreeMap<PeerId, Arc<WatchState>>,
    pending: BTreeMap<PeerId, usize>,
}

impl WatchTable {
    fn reserve(&mut self, peer: PeerId) -> bool {
        if !self.pending.contains_key(&peer) && !self.live.contains_key(&peer) {
            let used = self.live.len()
                + self
                    .pending
                    .keys()
                    .filter(|pending| !self.live.contains_key(*pending))
                    .count();
            if used >= MAX_WATCHES {
                return false;
            }
        }
        *self.pending.entry(peer).or_insert(0) += 1;
        true
    }

    fn release(&mut self, peer: PeerId) {
        let Some(count) = self.pending.get_mut(&peer) else {
            return;
        };
        *count -= 1;
        if *count == 0 {
            self.pending.remove(&peer);
        }
    }

    fn commit(&mut self, peer: PeerId, state: Arc<WatchState>) {
        self.release(peer);
        if let Some(previous) = self.live.insert(peer, state) {
            previous.stopping.store(true, Ordering::SeqCst);
        }
    }

    fn forget(&mut self, peer: PeerId, state: &Arc<WatchState>) {
        if self
            .live
            .get(&peer)
            .is_some_and(|current| Arc::ptr_eq(current, state))
        {
            self.live.remove(&peer);
        }
    }
}

/// The folder layer of one machine: the exposed folder, where fetched files land, the rights that
/// gate every operation, the watches currently open and the window a peer answers in.
pub(crate) struct Folders {
    rights: Rights,
    floor: Arc<dyn Floor>,
    moment: Arc<dyn Moment>,
    folder: Option<Arc<dyn Folder>>,
    fetch_sink: Option<Arc<dyn FolderSink>>,
    runtime: Arc<dyn Runtime>,
    windows: Windows,
    watches: Mutex<WatchTable>,
}

impl fmt::Debug for Folders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Folders")
            .field("folder", &self.folder.is_some())
            .field("fetch_sink", &self.fetch_sink.is_some())
            .finish_non_exhaustive()
    }
}

enum Gate {
    Allowed(Pair, Right),
    Answer(wire::Answer),
    Failed {
        answer: wire::Answer,
        error: Box<FolderError>,
    },
}

impl Folders {
    /// Build the layer over the records and the log; a supplied folder serves both file
    /// capabilities, and without one every folder operation is refused at the floor step.
    #[must_use]
    pub(crate) fn open(
        records: RecordStore,
        audit: AuditLog,
        floor: Arc<dyn Floor>,
        moment: Arc<dyn Moment>,
        folder: Option<Arc<dyn Folder>>,
        fetch_sink: Option<Arc<dyn FolderSink>>,
        runtime: Arc<dyn Runtime>,
    ) -> Self {
        let supplies = Supplies {
            take_files: folder.is_some(),
            put_files: folder.is_some(),
            ..Supplies::NONE
        };
        Self {
            rights: Rights::new(records, audit, supplies, Arc::clone(&moment)),
            floor,
            moment,
            folder,
            fetch_sink,
            runtime,
            windows: Windows::new(),
            watches: Mutex::new(WatchTable::default()),
        }
    }

    /// Push `change` to every open watch; a queue at its bound is marked overflowed and ends as
    /// [`FolderError::Lagged`].
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the product hands a change by value at the one call site, and every watch \
                  receives its own copy"
    )]
    pub(crate) fn announce(&self, change: FolderChange) {
        let watches = self
            .watches
            .lock()
            .expect("the folder watches are not poisoned");
        for state in watches.live.values() {
            let mut queue = state.queue.lock().expect("a watch's queue is not poisoned");
            if queue.len() >= MAX_WATCH_QUEUE {
                state.overflowed.store(true, Ordering::SeqCst);
            } else {
                queue.push_back(change.clone());
            }
        }
    }

    fn admit(admission: Result<Admission, RightsError>) -> Gate {
        match admission {
            Ok(Admission::Allowed { pair, right, .. }) => Gate::Allowed(pair, right),
            Ok(Admission::Unbound) => Gate::Answer(wire::Answer::Refused {
                step: Step::Authenticate,
            }),
            Ok(Admission::Refused(refusal)) => Gate::Answer(wire::Answer::Refused {
                step: refusal.wire_step(),
            }),
            Err(error) => Gate::Failed {
                answer: wire::Answer::Unauthorised,
                error: Box::new(FolderError::Rights(error)),
            },
        }
    }

    async fn reach(
        &self,
        connections: &Connections,
        endpoint: &Endpoint,
        peer: &Fingerprint,
    ) -> Result<(Traffic, Instant), FolderError> {
        let now = self.runtime.now();
        let deadline = now + FOLDER_BUDGET;
        let reading = now + REQUEST_RECORD_READ;
        match connections.vouched(peer, reading).await {
            Ok(_) => {}
            Err(Unvouched::Unreadable(error)) => return Err(error.into()),
            Err(Unvouched::Refused(refusal)) => return Err(FolderError::Refused(refusal)),
        }
        match connections.reach(endpoint, peer, deadline).await {
            Ok(traffic) => Ok((traffic, deadline)),
            Err(unreached) => Err(match unreached.refusal() {
                Some(refusal) => FolderError::Refused(refusal),
                None => FolderError::NotReached,
            }),
        }
    }

    async fn open_stream(
        &self,
        traffic: &Traffic,
        deadline: Instant,
    ) -> Result<(SendStream, RecvStream), FolderError> {
        let left = deadline.saturating_duration_since(self.runtime.now());
        match timeout(&*self.runtime, left, traffic.connection().open_bi()).await {
            Some(Ok(stream)) => Ok(stream),
            _ => Err(FolderError::NotReached),
        }
    }

    async fn ask(
        &self,
        traffic: &Traffic,
        request: &wire::Request,
        answer_cap: usize,
        deadline: Instant,
    ) -> Result<wire::Reply, FolderError> {
        let runtime = &*self.runtime;
        let (mut send, mut recv) = self.open_stream(traffic, deadline).await?;
        let left = || deadline.saturating_duration_since(runtime.now());
        let bytes = wire::encode_request(request);
        if !stream::write_whole(runtime, &mut send, &bytes, left()).await {
            stream::abandon(send, recv, FOLDER_STOP_CODE);
            return Err(FolderError::NotReached);
        }
        let _ = send.finish();
        match stream::read_frame(
            runtime,
            &mut recv,
            wire::ANSWER_MAGIC,
            answer_cap,
            Vec::new(),
            deadline,
        )
        .await
        .map_err(frame_error)
        {
            Ok(frame) => wire::decode_reply(&frame).ok_or(FolderError::Malformed),
            Err(error) => {
                let _ = recv.stop(VarInt::from_u32(FOLDER_STOP_CODE));
                Err(error)
            }
        }
    }

    /// Ask `peer` for its folder listing.
    pub(crate) async fn list(
        &self,
        connections: &Arc<Connections>,
        endpoint: &Endpoint,
        peer: &Fingerprint,
    ) -> Result<Vec<FolderEntry>, FolderError> {
        let (traffic, deadline) = self.reach(connections, endpoint, peer).await?;
        let _round = traffic.round();
        let answer = self
            .ask(
                &traffic,
                &wire::Request::List,
                wire::LISTING_ANSWER_CAP,
                deadline,
            )
            .await?;
        match answer {
            wire::Reply::Listing(entries) => {
                if entries.len() > MAX_FOLDER_ENTRIES {
                    return Err(FolderError::TooManyEntries {
                        limit: MAX_FOLDER_ENTRIES,
                    });
                }
                traffic.took();
                Ok(entries)
            }
            wire::Reply::Answer(wire::Answer::Refused { step }) => {
                Err(FolderError::RefusedByPeer { step })
            }
            wire::Reply::Answer(wire::Answer::SlowDown { retry_after }) => {
                Err(FolderError::Limit {
                    retry_after: Some(retry_after),
                })
            }
            wire::Reply::Answer(wire::Answer::Limit { retry_after }) => {
                Err(FolderError::Limit { retry_after })
            }
            wire::Reply::Answer(wire::Answer::TooLarge) => Err(FolderError::TooLarge {
                bytes: None,
                limit: u64::try_from(MAX_FOLDER_LISTING_BYTES).unwrap_or(u64::MAX),
            }),
            wire::Reply::Answer(wire::Answer::TooManyEntries) => Err(FolderError::TooManyEntries {
                limit: MAX_FOLDER_ENTRIES,
            }),
            wire::Reply::Answer(wire::Answer::Unauthorised) => Err(FolderError::Unauthorised),
            wire::Reply::Answer(wire::Answer::StoreFailed) => Err(FolderError::StoreFailed),
            wire::Reply::Answer(_) => Err(FolderError::Malformed),
        }
    }

    /// Ask `peer` for at most `length` bytes of `name` from `offset`.
    pub(crate) async fn read(
        &self,
        connections: &Arc<Connections>,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        name: &FolderPath,
        offset: u64,
        length: usize,
    ) -> Result<FileRead, FolderError> {
        if length == 0 {
            return Err(FolderError::EmptyRead);
        }
        if length > MAX_FILE_READ_BYTES {
            return Err(FolderError::TooLarge {
                bytes: Some(u64::try_from(length).unwrap_or(u64::MAX)),
                limit: u64::try_from(MAX_FILE_READ_BYTES).unwrap_or(u64::MAX),
            });
        }
        let want = u32::try_from(length).expect("a read length is bounded by MAX_FILE_READ_BYTES");
        let (traffic, deadline) = self.reach(connections, endpoint, peer).await?;
        let _round = traffic.round();
        let answer = answer_of(
            self.ask(
                &traffic,
                &wire::Request::Read {
                    name: name.clone(),
                    offset,
                    want,
                },
                wire::READ_ANSWER_CAP,
                deadline,
            )
            .await?,
        )
        .ok_or(FolderError::Malformed)?;
        match answer {
            wire::Answer::Read { bytes, eof } => {
                if bytes.len() > length {
                    return Err(FolderError::Malformed);
                }
                traffic.took();
                Ok(FileRead { bytes, eof })
            }
            wire::Answer::Refused { step } => Err(FolderError::RefusedByPeer { step }),
            wire::Answer::TooLarge => Err(FolderError::TooLarge {
                bytes: None,
                limit: u64::try_from(MAX_FILE_READ_BYTES).unwrap_or(u64::MAX),
            }),
            wire::Answer::Missing => Err(FolderError::NotFound),
            wire::Answer::Limit { retry_after } => Err(FolderError::Limit { retry_after }),
            wire::Answer::SlowDown { retry_after } => Err(FolderError::Limit {
                retry_after: Some(retry_after),
            }),
            wire::Answer::Unauthorised => Err(FolderError::Unauthorised),
            wire::Answer::StoreFailed => Err(FolderError::StoreFailed),
            _ => Err(FolderError::Malformed),
        }
    }

    /// Push a whole file into `peer`'s folder; `replace` chooses write or replace.
    #[expect(
        clippy::too_many_arguments,
        reason = "the connection, the peer, the name, the source and the file's three facts are \
                  each the caller's own, and no two share a type"
    )]
    #[expect(
        clippy::too_many_lines,
        reason = "one write is the request, the resume decision, the bounded byte loop and the \
                  verdict, each with the bound that ends it"
    )]
    pub(crate) async fn write(
        &self,
        connections: &Arc<Connections>,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        name: FolderPath,
        source: Arc<dyn FolderSource>,
        length: u64,
        digest: Digest,
        replace: bool,
    ) -> Result<(), FolderError> {
        if length > MAX_TRANSFER_BYTES {
            return Err(FolderError::TooLarge {
                bytes: Some(length),
                limit: MAX_TRANSFER_BYTES,
            });
        }
        let (traffic, deadline) = self.reach(connections, endpoint, peer).await?;
        let _round = traffic.round();
        let runtime = &*self.runtime;
        let (mut send, mut recv) = self.open_stream(&traffic, deadline).await?;
        let left = || deadline.saturating_duration_since(runtime.now());
        let request = wire::encode_request(&wire::Request::Write {
            name: name.clone(),
            length,
            digest,
            replace,
        });
        if !stream::write_whole(runtime, &mut send, &request, left()).await {
            stream::abandon(send, recv, FOLDER_STOP_CODE);
            return Err(FolderError::NotReached);
        }
        let frame = match stream::read_frame(
            runtime,
            &mut recv,
            wire::ANSWER_MAGIC,
            wire::ANSWER_CAP,
            Vec::new(),
            deadline,
        )
        .await
        .map_err(frame_error)
        {
            Ok(frame) => frame,
            Err(error) => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(error);
            }
        };
        let Some(answer) = wire::decode_reply(&frame).and_then(answer_of) else {
            stream::abandon(send, recv, FOLDER_STOP_CODE);
            return Err(FolderError::Malformed);
        };
        let have = match answer {
            wire::Answer::Resume { have } => {
                traffic.took();
                have
            }
            wire::Answer::Refused { step } => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(FolderError::RefusedByPeer { step });
            }
            wire::Answer::Conflict => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(FolderError::Conflict);
            }
            wire::Answer::Missing => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(FolderError::NotFound);
            }
            wire::Answer::TooLarge => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(FolderError::TooLarge {
                    bytes: None,
                    limit: MAX_TRANSFER_BYTES,
                });
            }
            wire::Answer::Limit { retry_after } => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(FolderError::Limit { retry_after });
            }
            wire::Answer::SlowDown { retry_after } => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(FolderError::Limit {
                    retry_after: Some(retry_after),
                });
            }
            wire::Answer::Unauthorised => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(FolderError::Unauthorised);
            }
            wire::Answer::StoreFailed => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(FolderError::StoreFailed);
            }
            _ => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(FolderError::Malformed);
            }
        };
        if have > length {
            stream::abandon(send, recv, FOLDER_STOP_CODE);
            return Err(FolderError::Malformed);
        }
        match self
            .send_bytes(&mut send, &*source, &name, have, length)
            .await
        {
            WriteEnd::Done => {}
            WriteEnd::Stopped => {
                return read_write_verdict(
                    runtime,
                    &mut recv,
                    runtime.now() + transfer::TRANSFER_WAIT,
                )
                .await;
            }
            WriteEnd::Failed(error) => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(error);
            }
        }
        let _ = send.finish();
        read_write_verdict(runtime, &mut recv, runtime.now() + transfer::TRANSFER_WAIT).await
    }

    async fn send_bytes(
        &self,
        send: &mut SendStream,
        source: &dyn FolderSource,
        name: &FolderPath,
        from: u64,
        length: u64,
    ) -> WriteEnd {
        let runtime = &*self.runtime;
        let mut offset = from;
        let mut buffer = vec![0u8; TRANSFER_CHUNK];
        let mut last = runtime.now();
        while offset < length {
            let room = usize::try_from(length - offset)
                .unwrap_or(TRANSFER_CHUNK)
                .min(TRANSFER_CHUNK);
            match stream::read_of(|| source.read(name, offset, &mut buffer[..room])) {
                Read::Bytes(count) if count > 0 && count <= room => {
                    match write_stream(runtime, send, &buffer[..count], &mut last).await {
                        WriteEnd::Done => {}
                        WriteEnd::Stopped => return WriteEnd::Stopped,
                        WriteEnd::Failed(error) => return WriteEnd::Failed(error),
                    }
                    offset += u64::try_from(count).expect("a chunk is far below a u64");
                    last = runtime.now();
                }
                Read::NotNow => {
                    if runtime.now().saturating_duration_since(last) >= FOLDER_STALL {
                        return WriteEnd::Failed(FolderError::StoreFailed);
                    }
                    sleep(runtime, FOLDER_POLL).await;
                }
                Read::Bytes(_) | Read::Ended | Read::Missing | Read::Failed => {
                    return WriteEnd::Failed(FolderError::StoreFailed);
                }
            }
        }
        WriteEnd::Done
    }

    /// Ask `peer` to remove `name` from its folder.
    pub(crate) async fn delete(
        &self,
        connections: &Arc<Connections>,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        name: &FolderPath,
    ) -> Result<(), FolderError> {
        let (traffic, deadline) = self.reach(connections, endpoint, peer).await?;
        let _round = traffic.round();
        let answer = answer_of(
            self.ask(
                &traffic,
                &wire::Request::Delete { name: name.clone() },
                wire::ANSWER_CAP,
                deadline,
            )
            .await?,
        )
        .ok_or(FolderError::Malformed)?;
        match answer {
            wire::Answer::Complete => {
                traffic.took();
                Ok(())
            }
            wire::Answer::Missing => Err(FolderError::NotFound),
            wire::Answer::Conflict => Err(FolderError::Conflict),
            wire::Answer::Refused { step } => Err(FolderError::RefusedByPeer { step }),
            wire::Answer::Limit { retry_after } => Err(FolderError::Limit { retry_after }),
            wire::Answer::SlowDown { retry_after } => Err(FolderError::Limit {
                retry_after: Some(retry_after),
            }),
            wire::Answer::Unauthorised => Err(FolderError::Unauthorised),
            wire::Answer::StoreFailed => Err(FolderError::StoreFailed),
            _ => Err(FolderError::Malformed),
        }
    }

    /// Ask `peer` to rename `from` to `to` in its folder; it never overwrites.
    pub(crate) async fn rename(
        &self,
        connections: &Arc<Connections>,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        from: &FolderPath,
        to: &FolderPath,
    ) -> Result<(), FolderError> {
        let (traffic, deadline) = self.reach(connections, endpoint, peer).await?;
        let _round = traffic.round();
        let answer = answer_of(
            self.ask(
                &traffic,
                &wire::Request::Rename {
                    from: from.clone(),
                    to: to.clone(),
                },
                wire::ANSWER_CAP,
                deadline,
            )
            .await?,
        )
        .ok_or(FolderError::Malformed)?;
        match answer {
            wire::Answer::Complete => {
                traffic.took();
                Ok(())
            }
            wire::Answer::Missing => Err(FolderError::NotFound),
            wire::Answer::Conflict => Err(FolderError::Conflict),
            wire::Answer::Refused { step } => Err(FolderError::RefusedByPeer { step }),
            wire::Answer::Limit { retry_after } => Err(FolderError::Limit { retry_after }),
            wire::Answer::SlowDown { retry_after } => Err(FolderError::Limit {
                retry_after: Some(retry_after),
            }),
            wire::Answer::Unauthorised => Err(FolderError::Unauthorised),
            wire::Answer::StoreFailed => Err(FolderError::StoreFailed),
            _ => Err(FolderError::Malformed),
        }
    }

    /// Fetch `name` from `peer`'s folder into this machine's fetch sink.
    #[expect(
        clippy::too_many_lines,
        reason = "one fetch is the stale decision, the second frame, the bounded byte loop and the \
                  one terminal verdict, each with the bound that ends it"
    )]
    pub(crate) async fn fetch(
        &self,
        connections: &Arc<Connections>,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        name: &FolderPath,
        on_stale: OnStale,
    ) -> Result<Fetched, FolderError> {
        let Some(sink) = self.fetch_sink.as_deref() else {
            return Err(FolderError::NoFetchSink);
        };
        let (traffic, deadline) = self.reach(connections, endpoint, peer).await?;
        let _round = traffic.round();
        let runtime = &*self.runtime;
        let (mut send, mut recv) = self.open_stream(&traffic, deadline).await?;
        let left = || deadline.saturating_duration_since(runtime.now());
        let request = wire::encode_request(&wire::Request::Fetch { name: name.clone() });
        if !stream::write_whole(runtime, &mut send, &request, left()).await {
            stream::abandon(send, recv, FOLDER_STOP_CODE);
            return Err(FolderError::NotReached);
        }
        let frame = match stream::read_frame(
            runtime,
            &mut recv,
            wire::ANSWER_MAGIC,
            wire::ANSWER_CAP,
            Vec::new(),
            deadline,
        )
        .await
        .map_err(frame_error)
        {
            Ok(frame) => frame,
            Err(error) => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(error);
            }
        };
        let Some(answer) = wire::decode_reply(&frame).and_then(answer_of) else {
            stream::abandon(send, recv, FOLDER_STOP_CODE);
            return Err(FolderError::Malformed);
        };
        let (length, digest) = match answer {
            wire::Answer::File { length, digest } => {
                traffic.took();
                (length, digest)
            }
            wire::Answer::Refused { step } => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(FolderError::RefusedByPeer { step });
            }
            wire::Answer::Missing => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(FolderError::NotFound);
            }
            wire::Answer::TooLarge => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(FolderError::TooLarge {
                    bytes: None,
                    limit: MAX_TRANSFER_BYTES,
                });
            }
            wire::Answer::TooManyEntries => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(FolderError::TooManyEntries {
                    limit: MAX_FOLDER_ENTRIES,
                });
            }
            wire::Answer::Limit { retry_after } => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(FolderError::Limit { retry_after });
            }
            wire::Answer::SlowDown { retry_after } => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(FolderError::Limit {
                    retry_after: Some(retry_after),
                });
            }
            wire::Answer::Unauthorised => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(FolderError::Unauthorised);
            }
            wire::Answer::StoreFailed => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(FolderError::StoreFailed);
            }
            _ => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(FolderError::Malformed);
            }
        };
        if length > MAX_TRANSFER_BYTES {
            stream::abandon(send, recv, FOLDER_STOP_CODE);
            return Err(FolderError::TooLarge {
                bytes: Some(length),
                limit: MAX_TRANSFER_BYTES,
            });
        }
        let Some(held) = stream::held_of(|| sink.held(peer, name, length)) else {
            stream::abandon(send, recv, FOLDER_STOP_CODE);
            return Err(FolderError::StoreFailed);
        };
        if held.taken {
            stream::abandon(send, recv, FOLDER_STOP_CODE);
            return Err(FolderError::SinkTaken);
        }
        if held.full {
            stream::abandon(send, recv, FOLDER_STOP_CODE);
            return Err(FolderError::SinkFull);
        }
        let stale = held.bytes > length
            || (held.bytes > 0 && held.toward != Some(digest))
            || (held.bytes == 0 && held.toward.is_some() && held.toward != Some(digest));
        let offset = if stale {
            match on_stale {
                OnStale::Refuse => {
                    stream::abandon(send, recv, FOLDER_STOP_CODE);
                    return Err(FolderError::Stale);
                }
                OnStale::Restart => {
                    let _ =
                        stream::settled_of(|| sink.ended(peer, name, TransferOutcome::Unfinished));
                    0
                }
            }
        } else {
            held.bytes.min(length)
        };
        let start = wire::encode_request(&wire::Request::FetchStart { offset });
        if !stream::write_whole(runtime, &mut send, &start, left()).await {
            stream::abandon(send, recv, FOLDER_STOP_CODE);
            return Err(FolderError::NotReached);
        }
        let _ = send.finish();
        let mut pos = offset;
        let mut buffer = vec![0u8; TRANSFER_CHUNK];
        let mut last = runtime.now();
        let mut wrote = false;
        if length == 0 {
            loop {
                match stream::stored_of(|| sink.write(peer, name, &digest, 0, &[])) {
                    Stored::Accepted => {
                        wrote = true;
                        break;
                    }
                    Stored::Refused => {
                        let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
                        return Err(FolderError::StoreFailed);
                    }
                    Stored::NotNow => {
                        if runtime.now().saturating_duration_since(last) >= FOLDER_STALL {
                            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
                            return Err(FolderError::StoreFailed);
                        }
                        sleep(runtime, FOLDER_POLL).await;
                    }
                }
            }
        }
        while pos < length {
            let room = usize::try_from(length - pos)
                .unwrap_or(TRANSFER_CHUNK)
                .min(TRANSFER_CHUNK);
            let read = timeout(runtime, FOLDER_STALL, recv.read(&mut buffer[..room])).await;
            let count = match read {
                Some(Ok(Some(count))) if count > 0 => count,
                Some(Err(ReadError::Reset(code)))
                    if code == VarInt::from_u32(FOLDER_FAILED_CODE) =>
                {
                    if wrote {
                        let _ = stream::settled_of(|| {
                            sink.ended(peer, name, TransferOutcome::Unfinished)
                        });
                    }
                    let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
                    return Err(FolderError::StoreFailed);
                }
                Some(Ok(None | Some(_)) | Err(_)) | None => {
                    if wrote {
                        let _ = stream::settled_of(|| {
                            sink.ended(peer, name, TransferOutcome::Unfinished)
                        });
                    }
                    let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
                    return Err(FolderError::Lost);
                }
            };
            loop {
                match stream::stored_of(|| sink.write(peer, name, &digest, pos, &buffer[..count])) {
                    Stored::Accepted => break,
                    Stored::Refused => {
                        if wrote {
                            let _ = stream::settled_of(|| {
                                sink.ended(peer, name, TransferOutcome::Unfinished)
                            });
                        }
                        let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
                        return Err(FolderError::StoreFailed);
                    }
                    Stored::NotNow => {
                        if runtime.now().saturating_duration_since(last) >= FOLDER_STALL {
                            if wrote {
                                let _ = stream::settled_of(|| {
                                    sink.ended(peer, name, TransferOutcome::Unfinished)
                                });
                            }
                            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
                            return Err(FolderError::StoreFailed);
                        }
                        sleep(runtime, FOLDER_POLL).await;
                    }
                }
            }
            wrote = true;
            pos += u64::try_from(count).expect("a chunk is far below a u64");
            last = runtime.now();
        }
        match stream::assembled_of(|| sink.assembled(peer, name)) {
            Some(found) if found == digest => {
                if stream::settled_of(|| sink.ended(peer, name, TransferOutcome::Matched))
                    == Settled::Failed
                {
                    return Err(FolderError::StoreFailed);
                }
                Ok(Fetched {
                    bytes: length,
                    digest,
                })
            }
            Some(_) => {
                let _ = stream::settled_of(|| sink.ended(peer, name, TransferOutcome::Mismatched));
                Err(FolderError::DigestMismatch)
            }
            None => {
                let _ = stream::settled_of(|| sink.ended(peer, name, TransferOutcome::Unfinished));
                Err(FolderError::StoreFailed)
            }
        }
    }

    /// Watch `peer`'s folder; the returned handle reads changes until it is stopped or ended.
    pub(crate) async fn watch(
        &self,
        connections: &Arc<Connections>,
        endpoint: &Endpoint,
        peer: &Fingerprint,
    ) -> Result<FolderWatch, FolderError> {
        let (traffic, deadline) = self.reach(connections, endpoint, peer).await?;
        let _round = traffic.round();
        let runtime = &*self.runtime;
        let (mut send, mut recv) = self.open_stream(&traffic, deadline).await?;
        let left = || deadline.saturating_duration_since(runtime.now());
        let request = wire::encode_request(&wire::Request::Watch);
        if !stream::write_whole(runtime, &mut send, &request, left()).await {
            stream::abandon(send, recv, FOLDER_STOP_CODE);
            return Err(FolderError::NotReached);
        }
        let frame = match stream::read_frame(
            runtime,
            &mut recv,
            wire::ANSWER_MAGIC,
            wire::ANSWER_CAP,
            Vec::new(),
            deadline,
        )
        .await
        .map_err(frame_error)
        {
            Ok(frame) => frame,
            Err(error) => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                return Err(error);
            }
        };
        let Some(answer) = wire::decode_reply(&frame).and_then(answer_of) else {
            stream::abandon(send, recv, FOLDER_STOP_CODE);
            return Err(FolderError::Malformed);
        };
        match answer {
            wire::Answer::Allowed => {
                traffic.took();
                Ok(FolderWatch {
                    inner: Arc::new(WatchInner::new(
                        *peer,
                        send,
                        recv,
                        Arc::clone(&self.runtime),
                    )),
                })
            }
            wire::Answer::Limit { retry_after } => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                Err(FolderError::Limit { retry_after })
            }
            wire::Answer::SlowDown { retry_after } => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                Err(FolderError::Limit {
                    retry_after: Some(retry_after),
                })
            }
            wire::Answer::Refused { step } => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                Err(FolderError::RefusedByPeer { step })
            }
            wire::Answer::Unauthorised => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                Err(FolderError::Unauthorised)
            }
            _ => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                Err(FolderError::Malformed)
            }
        }
    }

    /// Serve one folder request from the inbox: rate-limit, read the frame, decide and answer.
    pub(crate) async fn receive(
        &self,
        peer: PeerId,
        traffic: Traffic,
        send: SendStream,
        mut recv: RecvStream,
        prefix: Vec<u8>,
    ) -> Result<(), FolderError> {
        let now = self.moment.now();
        if let Some(retry_after) =
            self.windows
                .admit(&peer, now, FOLDER_START_WINDOW, MAX_FOLDER_STARTS)
        {
            let retry_after = retry_after.clamp(MIN_THROTTLE_WAIT, FOLDER_THROTTLE_CAP);
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::SlowDown { retry_after }),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Ok(());
        }
        let request = match stream::read_frame(
            &*self.runtime,
            &mut recv,
            wire::REQUEST_MAGIC,
            wire::REQUEST_CAP,
            prefix,
            self.runtime.now() + stream::REQUEST_BUDGET,
        )
        .await
        .map_err(frame_error)
        {
            Ok(frame) => frame,
            Err(FolderError::Malformed) => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&wire::Answer::Malformed),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Ok(());
            }
            Err(_) => return Ok(()),
        };
        let Some(request) = wire::decode_request(&request) else {
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::Malformed),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Ok(());
        };
        let now = self.moment.now();
        match request {
            wire::Request::List => self.list_op(peer, now, send).await,
            wire::Request::Read { name, offset, want } => {
                self.read_op(peer, now, name, offset, want, send).await
            }
            wire::Request::Write {
                name,
                length,
                digest,
                replace,
            } => {
                self.write_op(peer, now, name, length, digest, replace, send, recv)
                    .await
            }
            wire::Request::Delete { name } => self.delete_op(peer, now, name, send).await,
            wire::Request::Rename { from, to } => self.rename_op(peer, now, from, to, send).await,
            wire::Request::Fetch { name } => self.fetch_op(peer, now, name, send, recv).await,
            wire::Request::Watch => self.watch_op(peer, traffic, now, send, recv).await,
            wire::Request::FetchStart { .. } => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&wire::Answer::Malformed),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                Ok(())
            }
        }
    }

    async fn list_op(
        &self,
        peer: PeerId,
        now: Timestamp,
        send: SendStream,
    ) -> Result<(), FolderError> {
        let (pair, right) = match Self::admit(self.rights.may_take_files(&peer, &*self.floor, now))
        {
            Gate::Allowed(pair, right) => (pair, right),
            Gate::Answer(answer) => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&answer),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Ok(());
            }
            Gate::Failed { answer, error } => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&answer),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Err(*error);
            }
        };
        let folder = self
            .folder
            .as_deref()
            .expect("a folder is supplied when admission allows it");
        let mut entries = match folder_listing(folder) {
            Ok(entries) => entries,
            Err(answer) => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&answer),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Ok(());
            }
        };
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let Ok(listing) = wire::encode_listing(&entries) else {
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::TooLarge),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Ok(());
        };
        let count = u64::try_from(entries.len()).unwrap_or(u64::MAX);
        if let Err(error) = self.rights.audit().append(&Entry {
            at: now,
            act: Act::FolderListed {
                pair,
                capability: right.capability(),
                count,
                issuer: right.issuer().clone(),
                expires_at: right.expires_at(),
            },
        }) {
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::Unauthorised),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Err(FolderError::Audit(error));
        }
        let answer = wire::encode_listing_answer(&listing);
        stream::write_reply(&*self.runtime, send, &answer, FOLDER_ANSWER_BUDGET).await;
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one read is the right and the row, then the loop over the product's three \
                  answers, each with the bound that ends it"
    )]
    async fn read_op(
        &self,
        peer: PeerId,
        now: Timestamp,
        name: FolderPath,
        offset: u64,
        want: u32,
        send: SendStream,
    ) -> Result<(), FolderError> {
        let (pair, right) = match Self::admit(self.rights.may_take_files(&peer, &*self.floor, now))
        {
            Gate::Allowed(pair, right) => (pair, right),
            Gate::Answer(answer) => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&answer),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Ok(());
            }
            Gate::Failed { answer, error } => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&answer),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Err(*error);
            }
        };
        let want_usize = usize::try_from(want).unwrap_or(0);
        if want_usize == 0 {
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::Malformed),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Ok(());
        }
        if want_usize > MAX_FILE_READ_BYTES {
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::TooLarge),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Ok(());
        }
        let folder = self
            .folder
            .as_deref()
            .expect("a folder is supplied when admission allows it");
        let mut bytes = Vec::with_capacity(want_usize);
        let mut buffer = vec![0u8; TRANSFER_CHUNK];
        let mut eof = false;
        let mut missing = false;
        let mut last = self.runtime.now();
        while bytes.len() < want_usize {
            let room = (want_usize - bytes.len()).min(TRANSFER_CHUNK);
            let at = offset.saturating_add(u64::try_from(bytes.len()).unwrap_or(0));
            match stream::read_of(|| folder.read(&name, at, &mut buffer[..room])) {
                Read::Bytes(count) if count > 0 && count <= room => {
                    bytes.extend_from_slice(&buffer[..count]);
                    last = self.runtime.now();
                }
                Read::Ended => {
                    eof = true;
                    break;
                }
                Read::Missing => {
                    missing = true;
                    break;
                }
                Read::NotNow => {
                    if self.runtime.now().saturating_duration_since(last) >= FOLDER_STALL {
                        stream::reply(
                            &*self.runtime,
                            send,
                            wire::encode_answer(&wire::Answer::StoreFailed),
                            FOLDER_ANSWER_BUDGET,
                        )
                        .await;
                        return Ok(());
                    }
                    sleep(&*self.runtime, FOLDER_POLL).await;
                }
                Read::Bytes(_) | Read::Failed => {
                    stream::reply(
                        &*self.runtime,
                        send,
                        wire::encode_answer(&wire::Answer::StoreFailed),
                        FOLDER_ANSWER_BUDGET,
                    )
                    .await;
                    return Ok(());
                }
            }
        }
        if missing {
            let answer = if bytes.is_empty() {
                wire::Answer::Missing
            } else {
                wire::Answer::StoreFailed
            };
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&answer),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Ok(());
        }
        if let Err(error) = self.rights.audit().append(&Entry {
            at: now,
            act: Act::FileRead {
                pair,
                capability: right.capability(),
                name: name.as_bytes().to_vec(),
                offset,
                length: u64::from(want),
                issuer: right.issuer().clone(),
                expires_at: right.expires_at(),
            },
        }) {
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::Unauthorised),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Err(FolderError::Audit(error));
        }
        stream::reply(
            &*self.runtime,
            send,
            wire::encode_answer(&wire::Answer::Read { bytes, eof }),
            FOLDER_ANSWER_BUDGET,
        )
        .await;
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one write is the right and the row, the held answer, the bounded byte loop and \
                  the one terminal verdict, each with the bound that ends it"
    )]
    #[expect(
        clippy::too_many_arguments,
        reason = "the peer, the moment, the name, the file's three facts and the two stream halves \
                  are each the caller's own, and no two share a type"
    )]
    async fn write_op(
        &self,
        peer: PeerId,
        now: Timestamp,
        name: FolderPath,
        length: u64,
        digest: Digest,
        replace: bool,
        mut send: SendStream,
        mut recv: RecvStream,
    ) -> Result<(), FolderError> {
        let (pair, right) = match Self::admit(self.rights.may_put_file(&peer, &*self.floor, now)) {
            Gate::Allowed(pair, right) => (pair, right),
            Gate::Answer(answer) => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&answer),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Ok(());
            }
            Gate::Failed { answer, error } => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&answer),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Err(*error);
            }
        };
        if length > MAX_TRANSFER_BYTES {
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::TooLarge),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Ok(());
        }
        let folder = self
            .folder
            .as_deref()
            .expect("a folder is supplied when admission allows it");
        let Some(held) = stream::held_of(|| folder.held(&name, length, replace)) else {
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::StoreFailed),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Ok(());
        };
        if held.taken
            || held.toward.is_some_and(|toward| toward != digest)
            || (held.toward.is_none() && held.bytes > 0)
        {
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::Conflict),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Ok(());
        }
        if held.full {
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::Limit { retry_after: None }),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Ok(());
        }
        if held.bytes > length {
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::Malformed),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Ok(());
        }
        let act = if replace {
            Act::FileReplaced {
                pair,
                capability: right.capability(),
                name: name.as_bytes().to_vec(),
                length,
                digest: *digest.as_bytes(),
                issuer: right.issuer().clone(),
                expires_at: right.expires_at(),
            }
        } else {
            Act::FileWritten {
                pair,
                capability: right.capability(),
                name: name.as_bytes().to_vec(),
                length,
                digest: *digest.as_bytes(),
                issuer: right.issuer().clone(),
                expires_at: right.expires_at(),
            }
        };
        if let Err(error) = self.rights.audit().append(&Entry { at: now, act }) {
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::Unauthorised),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Err(FolderError::Audit(error));
        }
        let have = held.bytes;
        let resume = wire::encode_answer(&wire::Answer::Resume { have });
        if !stream::write_whole(&*self.runtime, &mut send, &resume, FOLDER_ANSWER_BUDGET).await {
            return Ok(());
        }
        let mut last = self.runtime.now();
        if length == 0 {
            loop {
                match stream::stored_of(|| folder.write(&name, &digest, replace, 0, &[])) {
                    Stored::Accepted => break,
                    Stored::NotNow => {
                        if self.runtime.now().saturating_duration_since(last) >= FOLDER_STALL {
                            let _ = stream::settled_of(|| {
                                folder.ended(&name, TransferOutcome::Unfinished)
                            });
                            stream::reply(
                                &*self.runtime,
                                send,
                                wire::encode_answer(&wire::Answer::StoreFailed),
                                FOLDER_ANSWER_BUDGET,
                            )
                            .await;
                            return Ok(());
                        }
                        sleep(&*self.runtime, FOLDER_POLL).await;
                    }
                    Stored::Refused => {
                        let _ =
                            stream::settled_of(|| folder.ended(&name, TransferOutcome::Unfinished));
                        stream::reply(
                            &*self.runtime,
                            send,
                            wire::encode_answer(&wire::Answer::StoreFailed),
                            FOLDER_ANSWER_BUDGET,
                        )
                        .await;
                        return Ok(());
                    }
                }
            }
        }
        let mut offset = have;
        let mut buffer = vec![0u8; TRANSFER_CHUNK];
        while offset < length {
            let room = usize::try_from(length - offset)
                .unwrap_or(TRANSFER_CHUNK)
                .min(TRANSFER_CHUNK);
            let read = timeout(&*self.runtime, FOLDER_STALL, recv.read(&mut buffer[..room])).await;
            let count = match read {
                Some(Ok(Some(count))) if count > 0 => count,
                Some(Ok(None | Some(_)) | Err(_)) | None => {
                    let _ = stream::settled_of(|| folder.ended(&name, TransferOutcome::Unfinished));
                    return Ok(());
                }
            };
            loop {
                match stream::stored_of(|| {
                    folder.write(&name, &digest, replace, offset, &buffer[..count])
                }) {
                    Stored::Accepted => {
                        last = self.runtime.now();
                        break;
                    }
                    Stored::NotNow => {
                        if self.runtime.now().saturating_duration_since(last) >= FOLDER_STALL {
                            let _ = stream::settled_of(|| {
                                folder.ended(&name, TransferOutcome::Unfinished)
                            });
                            stream::reply(
                                &*self.runtime,
                                send,
                                wire::encode_answer(&wire::Answer::StoreFailed),
                                FOLDER_ANSWER_BUDGET,
                            )
                            .await;
                            return Ok(());
                        }
                        sleep(&*self.runtime, FOLDER_POLL).await;
                    }
                    Stored::Refused => {
                        let _ =
                            stream::settled_of(|| folder.ended(&name, TransferOutcome::Unfinished));
                        stream::reply(
                            &*self.runtime,
                            send,
                            wire::encode_answer(&wire::Answer::StoreFailed),
                            FOLDER_ANSWER_BUDGET,
                        )
                        .await;
                        return Ok(());
                    }
                }
            }
            offset += u64::try_from(count).expect("a chunk is far below a u64");
        }
        let verdict = match stream::assembled_of(|| folder.assembled(&name, replace)) {
            Some(found) if found == digest => wire::Answer::Complete,
            Some(_) => wire::Answer::DigestMismatch,
            None => wire::Answer::StoreFailed,
        };
        let outcome = match &verdict {
            wire::Answer::Complete => TransferOutcome::Matched,
            wire::Answer::DigestMismatch => TransferOutcome::Mismatched,
            _ => TransferOutcome::Unfinished,
        };
        let settled = stream::settled_of(|| folder.ended(&name, outcome));
        let verdict = if matches!(&verdict, wire::Answer::Complete) && settled == Settled::Failed {
            wire::Answer::StoreFailed
        } else {
            verdict
        };
        if matches!(&verdict, wire::Answer::Complete) {
            self.announce(FolderChange {
                name: name.clone(),
                kind: ChangeKind::Changed,
            });
        }
        stream::reply(
            &*self.runtime,
            send,
            wire::encode_answer(&verdict),
            FOLDER_ANSWER_BUDGET,
        )
        .await;
        Ok(())
    }

    async fn delete_op(
        &self,
        peer: PeerId,
        now: Timestamp,
        name: FolderPath,
        send: SendStream,
    ) -> Result<(), FolderError> {
        let (pair, right) = match Self::admit(self.rights.may_put_file(&peer, &*self.floor, now)) {
            Gate::Allowed(pair, right) => (pair, right),
            Gate::Answer(answer) => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&answer),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Ok(());
            }
            Gate::Failed { answer, error } => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&answer),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Err(*error);
            }
        };
        let folder = self
            .folder
            .as_deref()
            .expect("a folder is supplied when admission allows it");
        match stream::caught(|| Some(folder.holds(&name)), None) {
            Some(true) => {}
            Some(false) => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&wire::Answer::Missing),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Ok(());
            }
            None => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&wire::Answer::StoreFailed),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Ok(());
            }
        }
        if let Err(error) = self.rights.audit().append(&Entry {
            at: now,
            act: Act::FileDeleted {
                pair,
                capability: right.capability(),
                name: name.as_bytes().to_vec(),
                issuer: right.issuer().clone(),
                expires_at: right.expires_at(),
            },
        }) {
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::Unauthorised),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Err(FolderError::Audit(error));
        }
        let answer = match stream::caught(|| folder.remove(&name), FolderDone::Refused) {
            FolderDone::Done => {
                self.announce(FolderChange {
                    name,
                    kind: ChangeKind::Removed,
                });
                wire::Answer::Complete
            }
            FolderDone::Missing => wire::Answer::Missing,
            FolderDone::Conflict => wire::Answer::Conflict,
            FolderDone::Refused => wire::Answer::StoreFailed,
        };
        stream::reply(
            &*self.runtime,
            send,
            wire::encode_answer(&answer),
            FOLDER_ANSWER_BUDGET,
        )
        .await;
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one rename is the right, the source and destination checks, the row and the one \
                  verdict, each with its own answer"
    )]
    async fn rename_op(
        &self,
        peer: PeerId,
        now: Timestamp,
        from: FolderPath,
        to: FolderPath,
        send: SendStream,
    ) -> Result<(), FolderError> {
        let (pair, right) = match Self::admit(self.rights.may_put_file(&peer, &*self.floor, now)) {
            Gate::Allowed(pair, right) => (pair, right),
            Gate::Answer(answer) => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&answer),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Ok(());
            }
            Gate::Failed { answer, error } => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&answer),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Err(*error);
            }
        };
        let folder = self
            .folder
            .as_deref()
            .expect("a folder is supplied when admission allows it");
        match stream::caught(|| Some(folder.holds(&from)), None) {
            Some(true) => {}
            Some(false) => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&wire::Answer::Missing),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Ok(());
            }
            None => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&wire::Answer::StoreFailed),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Ok(());
            }
        }
        if from != to {
            match stream::caught(|| Some(folder.holds(&to)), None) {
                Some(true) => {
                    stream::reply(
                        &*self.runtime,
                        send,
                        wire::encode_answer(&wire::Answer::Conflict),
                        FOLDER_ANSWER_BUDGET,
                    )
                    .await;
                    return Ok(());
                }
                Some(false) => {}
                None => {
                    stream::reply(
                        &*self.runtime,
                        send,
                        wire::encode_answer(&wire::Answer::StoreFailed),
                        FOLDER_ANSWER_BUDGET,
                    )
                    .await;
                    return Ok(());
                }
            }
        }
        if let Err(error) = self.rights.audit().append(&Entry {
            at: now,
            act: Act::FileRenamed {
                pair,
                capability: right.capability(),
                name: from.as_bytes().to_vec(),
                to: to.as_bytes().to_vec(),
                issuer: right.issuer().clone(),
                expires_at: right.expires_at(),
            },
        }) {
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::Unauthorised),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Err(FolderError::Audit(error));
        }
        let answer = match stream::caught(|| folder.rename(&from, &to), FolderDone::Refused) {
            FolderDone::Done => {
                self.announce(FolderChange {
                    name: from,
                    kind: ChangeKind::Renamed { to },
                });
                wire::Answer::Complete
            }
            FolderDone::Missing => wire::Answer::Missing,
            FolderDone::Conflict => wire::Answer::Conflict,
            FolderDone::Refused => wire::Answer::StoreFailed,
        };
        stream::reply(
            &*self.runtime,
            send,
            wire::encode_answer(&answer),
            FOLDER_ANSWER_BUDGET,
        )
        .await;
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one fetch is the right and the row, the listing lookup, the second frame and the \
                  bounded byte loop, each with the bound that ends it"
    )]
    async fn fetch_op(
        &self,
        peer: PeerId,
        now: Timestamp,
        name: FolderPath,
        mut send: SendStream,
        mut recv: RecvStream,
    ) -> Result<(), FolderError> {
        let (pair, right) = match Self::admit(self.rights.may_take_files(&peer, &*self.floor, now))
        {
            Gate::Allowed(pair, right) => (pair, right),
            Gate::Answer(answer) => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&answer),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Ok(());
            }
            Gate::Failed { answer, error } => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&answer),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Err(*error);
            }
        };
        let folder = self
            .folder
            .as_deref()
            .expect("a folder is supplied when admission allows it");
        let entries = match folder_listing(folder) {
            Ok(entries) => entries,
            Err(answer) => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&answer),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Ok(());
            }
        };
        let Some(entry) = entries.into_iter().find(|entry| entry.name == name) else {
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::Missing),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Ok(());
        };
        if entry.size > MAX_TRANSFER_BYTES {
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::TooLarge),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Ok(());
        }
        if let Err(error) = self.rights.audit().append(&Entry {
            at: now,
            act: Act::FileFetched {
                pair,
                capability: right.capability(),
                name: name.as_bytes().to_vec(),
                length: entry.size,
                digest: *entry.digest.as_bytes(),
                issuer: right.issuer().clone(),
                expires_at: right.expires_at(),
            },
        }) {
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::Unauthorised),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Err(FolderError::Audit(error));
        }
        let file = wire::encode_answer(&wire::Answer::File {
            length: entry.size,
            digest: entry.digest,
        });
        if !stream::write_whole(&*self.runtime, &mut send, &file, FOLDER_ANSWER_BUDGET).await {
            return Ok(());
        }
        let frame = match stream::read_frame(
            &*self.runtime,
            &mut recv,
            wire::REQUEST_MAGIC,
            wire::REQUEST_CAP,
            Vec::new(),
            self.runtime.now() + FOLDER_ANSWER_BUDGET,
        )
        .await
        .map_err(frame_error)
        {
            Ok(frame) => frame,
            Err(FolderError::Malformed) => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&wire::Answer::Malformed),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Ok(());
            }
            Err(_) => return Ok(()),
        };
        let Some(wire::Request::FetchStart { offset }) = wire::decode_request(&frame) else {
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::Malformed),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Ok(());
        };
        if offset > entry.size {
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::Malformed),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Ok(());
        }
        let mut pos = offset;
        let mut buffer = vec![0u8; TRANSFER_CHUNK];
        let mut last = self.runtime.now();
        while pos < entry.size {
            let room = usize::try_from(entry.size - pos)
                .unwrap_or(TRANSFER_CHUNK)
                .min(TRANSFER_CHUNK);
            match stream::read_of(|| folder.read(&name, pos, &mut buffer[..room])) {
                Read::Bytes(count) if count > 0 && count <= room => {
                    match write_stream(&*self.runtime, &mut send, &buffer[..count], &mut last).await
                    {
                        WriteEnd::Done => {}
                        WriteEnd::Stopped | WriteEnd::Failed(_) => return Ok(()),
                    }
                    pos += u64::try_from(count).expect("a chunk is far below a u64");
                    last = self.runtime.now();
                }
                Read::NotNow => {
                    if self.runtime.now().saturating_duration_since(last) >= FOLDER_STALL {
                        let _ = send.reset(VarInt::from_u32(FOLDER_FAILED_CODE));
                        return Ok(());
                    }
                    sleep(&*self.runtime, FOLDER_POLL).await;
                }
                Read::Bytes(_) | Read::Ended | Read::Missing | Read::Failed => {
                    let _ = send.reset(VarInt::from_u32(FOLDER_FAILED_CODE));
                    return Ok(());
                }
            }
        }
        let _ = send.finish();
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one watch is the right and the row, the queue bound, and the loop that re-reads \
                  the right, drains changes and ends with one reason"
    )]
    async fn watch_op(
        &self,
        peer: PeerId,
        traffic: Traffic,
        now: Timestamp,
        mut send: SendStream,
        mut recv: RecvStream,
    ) -> Result<(), FolderError> {
        let (pair, right) = match Self::admit(self.rights.may_take_files(&peer, &*self.floor, now))
        {
            Gate::Allowed(pair, right) => (pair, right),
            Gate::Answer(answer) => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&answer),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Ok(());
            }
            Gate::Failed { answer, error } => {
                stream::reply(
                    &*self.runtime,
                    send,
                    wire::encode_answer(&answer),
                    FOLDER_ANSWER_BUDGET,
                )
                .await;
                return Err(*error);
            }
        };
        let state = Arc::new(WatchState::new());
        let reserved = {
            let mut watches = self
                .watches
                .lock()
                .expect("the folder watches are not poisoned");
            watches.reserve(peer)
        };
        if !reserved {
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::Limit {
                    retry_after: Some(MIN_THROTTLE_WAIT),
                }),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Ok(());
        }
        if let Err(error) = self.rights.audit().append(&Entry {
            at: now,
            act: Act::FolderWatched {
                pair: pair.clone(),
                capability: right.capability(),
                issuer: right.issuer().clone(),
                expires_at: right.expires_at(),
            },
        }) {
            self.release_watch(peer);
            stream::reply(
                &*self.runtime,
                send,
                wire::encode_answer(&wire::Answer::Unauthorised),
                FOLDER_ANSWER_BUDGET,
            )
            .await;
            return Err(FolderError::Audit(error));
        }
        let allowed = wire::encode_answer(&wire::Answer::Allowed);
        if !stream::write_whole(&*self.runtime, &mut send, &allowed, FOLDER_ANSWER_BUDGET).await {
            self.release_watch(peer);
            return Ok(());
        }
        // One watch per peer: a new one replaces the watch already open for it, which ends on its
        // next round, so a product that stopped and immediately re-watched is not refused.
        {
            let mut watches = self
                .watches
                .lock()
                .expect("the folder watches are not poisoned");
            watches.commit(peer, Arc::clone(&state));
        }
        traffic.took();
        let _round = traffic.round();
        let mut checked = self.runtime.now();
        let mut ending: Option<wire::EndReason> = None;
        loop {
            if state.stopping.load(Ordering::SeqCst) {
                break;
            }
            let mut probe = [0u8; 1];
            match timeout(
                &*self.runtime,
                Duration::from_millis(1),
                recv.read(&mut probe),
            )
            .await
            {
                Some(Ok(Some(_))) | None => {}
                Some(Ok(None) | Err(_)) => break,
            }
            let now_rt = self.runtime.now();
            if now_rt.saturating_duration_since(checked) >= TRUST_POLL {
                checked = now_rt;
                let moment_now = self.moment.now();
                match self.rights.folder_standing(&peer, &pair, moment_now) {
                    Ok(Recheck::Holds) => {}
                    Ok(Recheck::Withdrawn { at }) => {
                        ending = Some(wire::EndReason::RightWithdrawn { at });
                        break;
                    }
                    Ok(Recheck::Ended { at }) => {
                        ending = Some(wire::EndReason::RightEnded { at });
                        break;
                    }
                    Ok(Recheck::Rebound) => {
                        ending = Some(wire::EndReason::Rebound);
                        break;
                    }
                    Ok(Recheck::Gone) => {
                        ending = Some(wire::EndReason::PairGone);
                        break;
                    }
                    Err(error) if error.deferrable() => {}
                    Err(_) => {
                        ending = Some(wire::EndReason::Unauthorised);
                        break;
                    }
                }
            }
            if state.overflowed.load(Ordering::SeqCst) {
                ending = Some(wire::EndReason::TooMany);
                break;
            }
            let changes: Vec<FolderChange> = {
                let mut queue = state.queue.lock().expect("a watch's queue is not poisoned");
                queue.drain(..).collect()
            };
            for change in changes {
                let event = wire::encode_event(&wire::Event::Change(change));
                if !stream::write_whole(&*self.runtime, &mut send, &event, FOLDER_ANSWER_BUDGET)
                    .await
                {
                    self.forget_watch(peer, &state);
                    return Ok(());
                }
            }
            sleep(&*self.runtime, WATCH_POLL).await;
        }
        if let Some(reason) = ending {
            let event = wire::encode_event(&wire::Event::End(reason));
            let _ =
                stream::write_whole(&*self.runtime, &mut send, &event, FOLDER_ANSWER_BUDGET).await;
        }
        let _ = send.finish();
        self.forget_watch(peer, &state);
        Ok(())
    }

    fn release_watch(&self, peer: PeerId) {
        let mut watches = self
            .watches
            .lock()
            .expect("the folder watches are not poisoned");
        watches.release(peer);
    }

    fn forget_watch(&self, peer: PeerId, state: &Arc<WatchState>) {
        let mut watches = self
            .watches
            .lock()
            .expect("the folder watches are not poisoned");
        watches.forget(peer, state);
    }
}

fn answer_of(reply: wire::Reply) -> Option<wire::Answer> {
    match reply {
        wire::Reply::Answer(answer) => Some(answer),
        wire::Reply::Listing(_) => None,
    }
}

fn frame_error(fault: stream::FrameFault) -> FolderError {
    match fault {
        stream::FrameFault::Malformed => FolderError::Malformed,
        stream::FrameFault::Lost => FolderError::Lost,
        stream::FrameFault::NotReached => FolderError::NotReached,
    }
}

enum WriteEnd {
    Done,
    Stopped,
    Failed(FolderError),
}

async fn read_write_verdict(
    runtime: &dyn Runtime,
    recv: &mut RecvStream,
    deadline: Instant,
) -> Result<(), FolderError> {
    let frame = match stream::read_frame(
        runtime,
        recv,
        wire::ANSWER_MAGIC,
        wire::ANSWER_CAP,
        Vec::new(),
        deadline,
    )
    .await
    .map_err(frame_error)
    {
        Ok(frame) => frame,
        Err(error) => {
            let _ = recv.stop(VarInt::from_u32(FOLDER_STOP_CODE));
            return Err(error);
        }
    };
    let Some(verdict) = wire::decode_reply(&frame).and_then(answer_of) else {
        let _ = recv.stop(VarInt::from_u32(FOLDER_STOP_CODE));
        return Err(FolderError::Malformed);
    };
    match verdict {
        wire::Answer::Complete => Ok(()),
        wire::Answer::DigestMismatch => Err(FolderError::DigestMismatch),
        wire::Answer::StoreFailed => Err(FolderError::StoreFailed),
        wire::Answer::Conflict => Err(FolderError::Conflict),
        wire::Answer::Limit { retry_after } => Err(FolderError::Limit { retry_after }),
        wire::Answer::Refused { step } => Err(FolderError::RefusedByPeer { step }),
        _ => Err(FolderError::Malformed),
    }
}

async fn write_stream(
    runtime: &dyn Runtime,
    send: &mut SendStream,
    bytes: &[u8],
    last: &mut Instant,
) -> WriteEnd {
    let mut written = 0;
    while written < bytes.len() {
        if runtime.now().saturating_duration_since(*last) >= FOLDER_STALL {
            return WriteEnd::Failed(FolderError::Lost);
        }
        match timeout(runtime, FOLDER_POLL, send.write(&bytes[written..])).await {
            Some(Ok(count)) if count > 0 => {
                written += count;
                *last = runtime.now();
            }
            Some(Err(WriteError::Stopped(_))) => return WriteEnd::Stopped,
            Some(Ok(_) | Err(_)) => return WriteEnd::Failed(FolderError::Lost),
            None => {}
        }
    }
    WriteEnd::Done
}

/// The folder's whole listing, with a panic answered as no listing.
fn folder_entries(folder: &dyn Folder) -> Option<Vec<FolderEntry>> {
    stream::caught(|| Some(folder.listing()), None)
}

/// The folder's listing when it fits the count bound, or the answer that says why not.
fn folder_listing(folder: &dyn Folder) -> Result<Vec<FolderEntry>, wire::Answer> {
    let entries = folder_entries(folder).ok_or(wire::Answer::StoreFailed)?;
    if entries.len() > MAX_FOLDER_ENTRIES {
        return Err(wire::Answer::TooManyEntries);
    }
    Ok(entries)
}
