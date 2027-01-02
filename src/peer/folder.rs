//! The named folders one machine exposes to a peer, and the files in them: one bidirectional
//! stream per operation, told from a message, an action or a byte stream by the frame's magic.
//! The receiver decides every operation on its own machine, in one order: authenticate, the
//! library's supply check (an operation with no supply is refused before the right is read),
//! right, the floor, then the product's folder supply, which may refuse the request. Each
//! operation asks for the right the product mapped to it. A refusal emits one refusal event; an
//! operation's success event is emitted only after the product's effect succeeded, and names the
//! folder it concerns (except `list_names_op`, which names none). The library knows nothing
//! about sync policy: it moves the bytes a product's folder answers for and sorts a listing by
//! name and bounds it. The product's folder is the security boundary — the library proves only
//! that a file name is a relative sequence of ordinary components and that a folder name is a
//! short printable ASCII label.
//! A listing, a read and a chunk buffer are charged to the peer's shared in-flight budget after
//! the right and the floor are settled, by the bytes they actually hold: a listing for the
//! entries the product returned and for its answer frame's exact size before it is encoded, an
//! outgoing answer frame for its declared size once its head is known and before its body is
//! read (a write or fetch charges its chunk buffer rather than its small reply frames), a read
//! for the buffer it allocates, a chunk for the buffer it sends or receives. An operation the
//! budget cannot admit is answered `SlowDown` with the shortest retry wait. The request frame
//! itself is bounded and read before the operation is known, so it is not charged; the right and
//! the floor precede the budget. An outgoing answer or chunk is charged before it is read or
//! allocated whole, so a local budget refusal after a request has left fails with a retrying
//! `Limit`.

mod wire;

pub(crate) use wire::REQUEST_MAGIC;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::{Endpoint, ReadError, RecvStream, Runtime, SendStream, VarInt, WriteError};

use crate::beacon::{sleep, timeout};
use crate::identity::{Fingerprint, PeerId};
use crate::peer::MIN_THROTTLE_WAIT;
use crate::peer::access::{Pair, Right, breaks_a_line};
use crate::peer::budget::{BUDGET_RETRY, Budget, Charge, Direction};
use crate::peer::connect::{Connections, REACH_BUDGET, ReachFault, Traffic};
use crate::peer::event;
use crate::peer::file::{
    Digest, FILE_CHUNK, FILE_POLL, FILE_STALL, FILE_WAIT, FileOutcome, Held, MAX_FILE_BYTES, Read,
    Settled, Stored,
};
use crate::peer::forget::{Epoch, Stale};
use crate::peer::listings::{Listings, refuses};
use crate::peer::moment::Moment;
use crate::peer::record::{RecordError, RecordStore, Timestamp};
use crate::peer::refusal::{Refusal, Step};
use crate::peer::rights::{
    Admission, Floor, Operation, Rights, RightsConfig, RightsError, Supplies,
};
use crate::peer::stream;
use crate::peer::window::Windows;
use crate::retry::Retry;

/// The most folders one machine may expose.
pub const MAX_FOLDERS: usize = 1024;

/// The most fetch destinations one machine may name.
pub const MAX_FETCH_DESTINATIONS: usize = 1024;

/// The most bytes a folder name or a fetch destination name may have.
pub const MAX_FOLDER_NAME_BYTES: usize = 64;

/// The most bytes a whole folder path may have.
pub const MAX_FOLDER_PATH_BYTES: usize = 1024;

/// The most bytes one component of a folder path may have.
pub const MAX_FOLDER_COMPONENT_BYTES: usize = 255;

/// The most components a folder path may have.
pub const MAX_FOLDER_DEPTH: usize = 32;

/// The most entries one listing may carry. The entry and byte ceilings are independent: a folder
/// whose paths are long can reach [`MAX_FOLDER_LISTING_BYTES`] first.
pub const MAX_FOLDER_ENTRIES: usize = 16_384;

/// The most bytes an encoded listing may take, independent of [`MAX_FOLDER_ENTRIES`].
pub const MAX_FOLDER_LISTING_BYTES: usize = 8 * 1024 * 1024;

/// The most memory a listing returned by a product can hold before it is encoded: one full path
/// and one entry per name.
const MAX_FOLDER_LISTING_HELD_BYTES: usize =
    MAX_FOLDER_ENTRIES * (MAX_FOLDER_PATH_BYTES + std::mem::size_of::<FolderEntry>());

/// The most memory a listing holds while it is encoded: the entries and the answer frame they are
/// encoded into together.
const MAX_FOLDER_LISTING_PEAK_BYTES: usize =
    MAX_FOLDER_LISTING_HELD_BYTES + wire::LISTING_ANSWER_CAP;

/// The most memory a cloned folder-name list and its encoded answer can hold together.
const FOLDERS_ANSWER_HELD_BYTES: usize = wire::FOLDERS_ANSWER_CAP
    + MAX_FOLDERS * (std::mem::size_of::<FolderName>() + MAX_FOLDER_NAME_BYTES);

/// The most bytes one read may ask for.
pub const MAX_FILE_READ_BYTES: usize = 256 * 1024;

/// How many folder operations one peer may start in one [`FOLDER_START_WINDOW`]. One walk of a
/// full listing (`MAX_FOLDER_ENTRIES`) with one read per entry fits inside it.
pub(crate) const MAX_FOLDER_STARTS: u32 = 32_768;

/// The window [`MAX_FOLDER_STARTS`] is counted over.
pub(crate) const FOLDER_START_WINDOW: Duration = Duration::from_secs(60);

/// A delay longer than the window it is measured in would hold a start back longer than the peer's
/// own limit, so a throttle is clamped to this.
pub(crate) const FOLDER_THROTTLE_CAP: Duration = FOLDER_START_WINDOW;

/// Bounds one small answer frame write and the wait for a fetch's `FetchStart` request.
pub(crate) const FOLDER_ANSWER_BUDGET: Duration = Duration::from_secs(30);

/// The slow-path allowance for writing one listing answer: about thirty-four KiB/s, the same
/// allowance the message and action wires give one frame, so a full eight-mebibyte listing fits.
const FOLDER_LISTING_BUDGET: Duration = Duration::from_secs(240);

/// The receiver's prefix read, decision and the wire's transit: three times the stream prefix's
/// ten-second read, so the receiver's own allowances never meet the requester's deadline.
const FOLDER_DISPATCH_BUDGET: Duration = Duration::from_secs(30);

/// The requester's allowance for one exchange after reaching, sized for a full listing on a slow
/// path: the receiver's dispatch and the listing answer's allowance.
const FOLDER_EXCHANGE_BUDGET: Duration =
    Duration::from_secs(FOLDER_DISPATCH_BUDGET.as_secs() + FOLDER_LISTING_BUDGET.as_secs());

/// The requester's allowance for one exchange after reaching that answers with a small frame:
/// the receiver's dispatch and a small answer's allowance.
const FOLDER_SMALL_EXCHANGE_BUDGET: Duration =
    Duration::from_secs(FOLDER_DISPATCH_BUDGET.as_secs() + FOLDER_ANSWER_BUDGET.as_secs());

/// How long reaching the pair and the request's answer may take, sized for a full listing on a
/// slow path; a write's or fetch's data phase that follows streams under its own stall bound.
pub const FOLDER_BUDGET: Duration =
    Duration::from_secs(REACH_BUDGET.as_secs() + FOLDER_EXCHANGE_BUDGET.as_secs());

const _: () = assert!(
    MIN_THROTTLE_WAIT.as_secs() <= FOLDER_START_WINDOW.as_secs(),
    "the shortest wait a folder start can name is longer than its window"
);
const _: () = assert!(MAX_FOLDER_COMPONENT_BYTES < MAX_FOLDER_PATH_BYTES);
const _: () = assert!(
    crate::peer::MAX_IN_FLIGHT_BYTES >= MAX_FOLDER_LISTING_PEAK_BYTES,
    "a full listing and the frame it is encoded into must fit in one peer's in-flight budget"
);
const _: () = assert!(crate::peer::MAX_IN_FLIGHT_BYTES >= wire::READ_ANSWER_CAP);
const _: () = assert!(crate::peer::MAX_IN_FLIGHT_BYTES >= wire::FOLDERS_ANSWER_CAP);
const _: () = assert!(crate::peer::MAX_IN_FLIGHT_BYTES >= FOLDERS_ANSWER_HELD_BYTES);
const _: () = assert!(
    MAX_FOLDER_STARTS as usize >= 2 * MAX_FOLDER_ENTRIES,
    "a full listing and one read per entry must fit in one start window"
);
const _: () = assert!(
    MAX_FOLDER_LISTING_BYTES as u64 * crate::peer::messages::MESSAGE_BUDGET.as_secs()
        <= crate::peer::messages::MAX_MESSAGE_BYTES as u64 * FOLDER_LISTING_BUDGET.as_secs(),
    "the listing budget is a slower allowance than one message frame"
);

/// The reset code this layer uses for a stream, a request or an answer.
pub(crate) const FOLDER_STOP_CODE: u32 = 1;

/// A far-side folder failure after a fetch's raw bytes began; distinct from a local stop.
const FOLDER_FAILED_CODE: u32 = 2;

/// A reset naming the source folder's product refusal on a fetch already sending bytes.
const FOLDER_REFUSED_CODE: u32 = 3;

/// A reset naming the receiver's in-flight budget refusing the bytes on a fetch already answered.
const FOLDER_BUDGET_CODE: u32 = 4;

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

    /// The bytes this path's buffer holds, for in-flight accounting.
    pub(crate) fn held_bytes(&self) -> usize {
        self.0.capacity()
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
    /// Whether trying the same operation again later, with nobody changing anything, may succeed:
    /// a path the host passed is fixed by changing the path, so a retry cannot help.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        Retry::Never
    }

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

/// A short printable ASCII label naming one folder a machine exposes or one fetch destination it
/// supplies: at most [`MAX_FOLDER_NAME_BYTES`] bytes, unique per machine.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FolderName(String);

impl FolderName {
    /// Refuse an empty or all-space name, one over [`MAX_FOLDER_NAME_BYTES`], and anything that is
    /// not printable ASCII.
    pub fn new(text: &str) -> Result<Self, FolderNameError> {
        if text.trim().is_empty() {
            return Err(FolderNameError::Empty);
        }
        if text.len() > MAX_FOLDER_NAME_BYTES {
            return Err(FolderNameError::TooLong { bytes: text.len() });
        }
        if let Some(character) = text
            .chars()
            .find(|character| !character.is_ascii_graphic() && *character != ' ')
        {
            return Err(FolderNameError::Character { character });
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

    /// The bytes this name's buffer holds, for in-flight accounting.
    pub(crate) fn held_bytes(&self) -> usize {
        self.0.capacity()
    }
}

impl fmt::Display for FolderName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderNameError {
    Empty,
    TooLong { bytes: usize },
    Character { character: char },
}

impl FolderNameError {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed:
    /// the host chose the name, so a retry cannot help.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        Retry::Never
    }

    /// The host chose the name; no person's act on a pair can mend it.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        false
    }
}

impl fmt::Display for FolderNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("a folder name cannot be empty"),
            Self::TooLong { bytes } => write!(
                f,
                "a folder name of {bytes} bytes is longer than {MAX_FOLDER_NAME_BYTES}"
            ),
            Self::Character { character } => {
                write!(f, "a folder name cannot hold {character:?}")
            }
        }
    }
}

impl std::error::Error for FolderNameError {}

/// A machine's folder or fetch-destination configuration the open call refuses.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FolderConfigError {
    DuplicateFolder { name: FolderName },
    TooManyFolders { limit: usize },
    DuplicateFetchDestination { name: FolderName },
    TooManyFetchDestinations { limit: usize },
}

impl FolderConfigError {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed:
    /// a configuration the host passed is fixed by changing it, so a retry cannot help.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        Retry::Never
    }

    /// A configuration the host passed; no person's act can mend it.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        false
    }
}

impl fmt::Display for FolderConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateFolder { name } => {
                write!(f, "two folders are named {name}")
            }
            Self::TooManyFolders { limit } => {
                write!(f, "more than {limit} folders were configured")
            }
            Self::DuplicateFetchDestination { name } => {
                write!(f, "two fetch destinations are named {name}")
            }
            Self::TooManyFetchDestinations { limit } => {
                write!(f, "more than {limit} fetch destinations were configured")
            }
        }
    }
}

impl std::error::Error for FolderConfigError {}

/// One file a folder holds, as its listing answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderEntry {
    pub name: FolderPath,
    pub size: u64,
    pub digest: Digest,
}

/// The folder request a product's refusal decision is asked about.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderRequest {
    Listing,
    Read,
    Write,
    Replace,
    Delete,
    Rename,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderDone {
    Done,
    Missing,
    Conflict,
    /// The product refused the operation; the far side sees a product refusal, not a store failure.
    Refused,
    /// The product's store could not perform the operation; the far side sees a store failure,
    /// not a product refusal.
    Failed,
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
/// it as a refusal or a store failure. Every callback runs inline on whatever thread is serving
/// the request, with no library lock held, may be called concurrently from several threads and
/// must synchronize its own state, and must not block the runtime driving the machine (blocking
/// on the host's own worker thread is fine).
pub trait Folder: Send + Sync {
    /// The product's decision on one request from `peer`, asked after the right and the floor and
    /// before the operation runs. `false` accepts; a panic is caught and refuses.
    fn refuses(&self, _peer: &Fingerprint, _folder: &FolderName, _request: FolderRequest) -> bool {
        false
    }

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

    /// One chunk at a time; [`Stored::NotNow`] asks the library to wait and [`Stored::Refused`] is
    /// a product refusal.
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

    /// Called once on every terminal path with the file's outcome; `Settled::Failed` after a
    /// `FileOutcome::Matched` is a failed move.
    fn ended(&self, name: &FolderPath, outcome: FileOutcome) -> Settled;

    fn remove(&self, name: &FolderPath) -> FolderDone;

    /// Must not overwrite another name: answer [`FolderDone::Conflict`] when `to` exists and
    /// differs from `from`; renaming a name to itself answers [`FolderDone::Done`].
    fn rename(&self, from: &FolderPath, to: &FolderPath) -> FolderDone;
}

/// The bytes a sender reads from its own side; every call is caught and a panic is [`Read::Failed`].
/// It runs inline on whatever thread is reading the file, with no library lock held, may be called
/// concurrently from several threads and must synchronize its own state, and must not block the
/// runtime driving the machine (blocking on the host's own worker thread is fine).
pub trait FolderSource: Send + Sync {
    fn read(&self, name: &FolderPath, offset: u64, into: &mut [u8]) -> Read;
}

/// Where fetched bytes land on the requester; every call is untrusted product code and a panic is a
/// store failure. Every callback runs inline on whatever thread is receiving the file, with no
/// library lock held, may be called concurrently from several threads and must synchronize its own
/// state, and must not block the runtime driving the machine (blocking on the host's own worker
/// thread is fine).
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

    fn ended(&self, peer: &Fingerprint, name: &FolderPath, outcome: FileOutcome) -> Settled;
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
    Rights(RightsError),
    RefusedByPeer {
        step: Step,
        retry: Retry,
    },
    /// The far machine's product, or this machine's own source or sink, refused; a person cannot
    /// mend it.
    RefusedByProduct,
    NotReached,
    NoFetchSink,
    UnknownFolder,
    UnknownDestination,
    NotFound,
    Conflict,
    EmptyRead,
    TooLarge {
        bytes: Option<u64>,
        limit: u64,
    },
    TooManyEntries {
        limit: usize,
    },
    DigestMismatch,
    StoreFailed,
    Stale,
    SinkTaken,
    /// This machine's fetch sink is full of unfinished files; a person clears it.
    SinkFull,
    Malformed,
    Lost,
    /// The peer's folder table is full, or its window is turning; `retry_after` names a wait when
    /// one exists.
    Limit {
        retry_after: Option<Duration>,
    },
    Unauthorised {
        retry: Retry,
    },
}

impl FolderError {
    #[must_use]
    pub(crate) fn deferrable(&self) -> bool {
        match self {
            Self::Record(error) => error.deferrable(),
            Self::Rights(error) => error.deferrable(),
            Self::Refused(refusal) => refusal.retry().possible(),
            _ => false,
        }
    }

    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::Refused(refusal) => refusal.retry(),
            Self::Record(error) => error.retry(),
            Self::Rights(error) => error.retry(),
            Self::RefusedByPeer { retry, .. } | Self::Unauthorised { retry } => *retry,
            Self::NotReached | Self::Lost => Retry::Now,
            Self::Limit { retry_after } => retry_after.map_or(Retry::Never, Retry::After),
            Self::RefusedByProduct
            | Self::NoFetchSink
            | Self::UnknownFolder
            | Self::UnknownDestination
            | Self::NotFound
            | Self::Conflict
            | Self::EmptyRead
            | Self::TooLarge { .. }
            | Self::TooManyEntries { .. }
            | Self::DigestMismatch
            | Self::StoreFailed
            | Self::Stale
            | Self::SinkTaken
            | Self::SinkFull
            | Self::Malformed => Retry::Never,
        }
    }

    /// Whether a person's act can change this.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Refused(refusal) => refusal.person_can_help(),
            Self::Record(error) => error.person_can_help(),
            Self::Rights(error) => error.person_can_help(),
            Self::RefusedByPeer { step, .. } => step.person_can_help(),
            Self::NotFound
            | Self::Conflict
            | Self::TooLarge { .. }
            | Self::TooManyEntries { .. }
            | Self::StoreFailed
            | Self::Stale
            | Self::SinkTaken
            | Self::SinkFull
            | Self::Unauthorised { .. } => true,
            Self::Limit { retry_after } => retry_after.is_none(),
            Self::NotReached
            | Self::NoFetchSink
            | Self::UnknownFolder
            | Self::UnknownDestination
            | Self::EmptyRead
            | Self::DigestMismatch
            | Self::Malformed
            | Self::Lost
            | Self::RefusedByProduct => false,
        }
    }
}

impl fmt::Display for FolderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => refusal.fmt(f),
            Self::Record(error) => error.fmt(f),
            Self::Rights(error) => error.fmt(f),
            Self::RefusedByPeer { step, .. } => {
                write!(f, "the peer refused the folder operation at step {step}")
            }
            Self::RefusedByProduct => f.write_str("a product refused the folder operation"),
            Self::NotReached => f.write_str("the peer could not be reached"),
            Self::NoFetchSink => f.write_str("this machine has no sink for fetched files"),
            Self::UnknownFolder => f.write_str("no folder is exposed by that name"),
            Self::UnknownDestination => {
                f.write_str("this machine supplies no fetch destination by that name")
            }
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
            Self::SinkFull => f.write_str(
                "this machine's fetch sink is full of unfinished files; a person clears it",
            ),
            Self::Malformed => f.write_str("the peer's answer was not one this build reads"),
            Self::Lost => f.write_str("the operation was lost before it finished"),
            Self::Limit { retry_after } => match retry_after {
                Some(after) => write!(f, "this operation is limited; retry after {after:?}"),
                None => f.write_str("the peer's folder table is full; a person there clears it"),
            },
            Self::Unauthorised { .. } => f.write_str("the operation was not authorised"),
        }
    }
}

impl std::error::Error for FolderError {}

impl From<RecordError> for FolderError {
    fn from(error: RecordError) -> Self {
        Self::Record(error)
    }
}

/// The refusal and failure answers every folder operation shares, with `Malformed` for the rest.
fn answer_error(answer: &wire::Answer) -> FolderError {
    match answer {
        wire::Answer::Refused { step, retry } => FolderError::RefusedByPeer {
            step: *step,
            retry: *retry,
        },
        wire::Answer::RefusedByProduct => FolderError::RefusedByProduct,
        wire::Answer::UnknownFolder => FolderError::UnknownFolder,
        wire::Answer::Limit { retry_after } => FolderError::Limit {
            retry_after: *retry_after,
        },
        wire::Answer::SlowDown { retry_after } => FolderError::Limit {
            retry_after: Some(*retry_after),
        },
        wire::Answer::Unauthorised { retry } => FolderError::Unauthorised { retry: *retry },
        wire::Answer::StoreFailed => FolderError::StoreFailed,
        _ => FolderError::Malformed,
    }
}

fn write_operation(replace: bool) -> Operation {
    if replace {
        Operation::ReplaceFile
    } else {
        Operation::WriteFile
    }
}

/// The refusal and failure answers a listing shares; a names-only listing names no folder, so
/// `UnknownFolder` is malformed there. `limit` is the listing's byte bound, or `None` for a
/// names-only answer with no byte limit.
fn listing_answer_error(answer: &wire::Answer, limit: Option<usize>) -> FolderError {
    match answer {
        wire::Answer::UnknownFolder => FolderError::Malformed,
        wire::Answer::TooLarge => FolderError::TooLarge {
            bytes: None,
            limit: limit.map_or(u64::MAX, |limit| u64::try_from(limit).unwrap_or(u64::MAX)),
        },
        other => answer_error(other),
    }
}

/// The folder layer of one machine: the folders it exposes, where fetched files land, the rights
/// that gate every operation and the window a peer answers in.
#[expect(
    clippy::struct_field_names,
    reason = "`folders` is the exposed folders map and `fetch_sinks` its named destinations"
)]
pub(crate) struct Folders {
    pub(crate) rights: Rights,
    floor: Arc<dyn Floor>,
    moment: Arc<dyn Moment>,
    folders: BTreeMap<FolderName, Arc<dyn Folder>>,
    fetch_sinks: BTreeMap<FolderName, Arc<dyn FolderSink>>,
    listings: Option<Arc<dyn Listings>>,
    runtime: Arc<dyn Runtime>,
    windows: Windows,
    /// The bytes this peer holds in flight across every service, shared with the other layers.
    budget: Arc<Budget>,
}

impl fmt::Debug for Folders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Folders")
            .field("folders", &self.folders.len())
            .field("fetch_sinks", &self.fetch_sinks.len())
            .finish_non_exhaustive()
    }
}

/// One inbound folder request's context: the caller, the decision moment and the epoch that
/// tells whether a forget overtook the operation.
struct Inbound {
    now: Timestamp,
    epoch: Epoch,
}

impl Folders {
    /// Build the layer over the records; each supplied folder is exposed under its
    /// name and each fetch sink is a named destination, and without any folder every folder
    /// operation is refused at the floor step.
    #[expect(
        clippy::too_many_arguments,
        reason = "one supply per product surface, named at the one call site that wires them"
    )]
    #[must_use]
    pub(crate) fn open(
        records: RecordStore,
        floor: Arc<dyn Floor>,
        moment: Arc<dyn Moment>,
        folders: Vec<(FolderName, Arc<dyn Folder>)>,
        fetch_sinks: Vec<(FolderName, Arc<dyn FolderSink>)>,
        listings: Option<Arc<dyn Listings>>,
        runtime: Arc<dyn Runtime>,
        budget: Arc<Budget>,
        config: RightsConfig,
    ) -> Self {
        let supplies = Supplies::folders(!folders.is_empty());
        Self {
            rights: Rights::new(records, supplies, config, Arc::clone(&moment)),
            floor,
            moment,
            folders: folders.into_iter().collect(),
            fetch_sinks: fetch_sinks.into_iter().collect(),
            listings,
            runtime,
            windows: Windows::new(),
            budget,
        }
    }

    /// Drop `peer`'s folder-operation window; answers whether one existed.
    pub(crate) fn forget(&self, peer: &PeerId) -> bool {
        self.windows.forget(peer)
    }

    /// Write one answer back, finishing the stream only when the write succeeds; answers whether
    /// the reply was sent whole.
    async fn answer_sent(&self, send: SendStream, answer: &wire::Answer) -> bool {
        stream::write_reply_sent(
            &*self.runtime,
            send,
            &wire::encode_answer(answer),
            FOLDER_ANSWER_BUDGET,
        )
        .await
    }

    /// Write one answer back.
    async fn answer(&self, send: SendStream, answer: &wire::Answer) -> Result<(), FolderError> {
        self.answer_sent(send, answer).await;
        Ok(())
    }

    /// Answer `answer` unless a forget overtook `epoch`; a stale operation silently resets the
    /// stream so the far machine sees only it ending.
    async fn reply(
        &self,
        epoch: &Epoch,
        mut send: SendStream,
        answer: &wire::Answer,
    ) -> Result<(), FolderError> {
        if epoch.stale() {
            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
            Ok(())
        } else {
            self.answer(send, answer).await
        }
    }

    /// As [`Self::reply`], answering whether the reply was sent whole.
    async fn answer_current(
        &self,
        epoch: &Epoch,
        mut send: SendStream,
        answer: &wire::Answer,
    ) -> bool {
        if epoch.stale() {
            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
            false
        } else {
            self.answer_sent(send, answer).await
        }
    }

    /// Charge one inbound operation's frame buffer to the peer's shared budget. `Ok(None)` when
    /// the budget answered the stream or a forget overtook the operation, so the caller returns
    /// without writing.
    async fn inbound_charge(
        &self,
        epoch: &Epoch,
        bytes: usize,
        send: SendStream,
    ) -> Result<Option<(Charge, SendStream)>, FolderError> {
        match self.budget.charge(Direction::Inbound, bytes, epoch) {
            Ok(Some(charge)) => Ok(Some((charge, send))),
            Ok(None) => {
                self.budget_limit(epoch, send).await?;
                Ok(None)
            }
            Err(Stale) => Ok(None),
        }
    }

    /// Answer a request the shared in-flight budget cannot admit, resetting silently when a forget
    /// overtook `epoch`.
    async fn budget_limit(&self, epoch: &Epoch, send: SendStream) -> Result<(), FolderError> {
        self.reply(
            epoch,
            send,
            &wire::Answer::SlowDown {
                retry_after: BUDGET_RETRY,
            },
        )
        .await
    }

    async fn reach(
        &self,
        connections: &Connections,
        endpoint: &Endpoint,
        exchange: Duration,
        epoch: &Epoch,
    ) -> Result<(Traffic, Instant), FolderError> {
        let now = self.runtime.now();
        connections
            .reach_vouched(endpoint, now, epoch)
            .await
            .map_err(|fault| match fault {
                ReachFault::Unusable(error) => error.into(),
                ReachFault::Refused(refusal) => FolderError::Refused(refusal),
                ReachFault::NotReached => FolderError::NotReached,
            })
            // Reaching is bounded by `REACH_BUDGET` inside the manager; the exchange that follows
            // gets its own allowance, sized for the answer it may carry.
            .map(|(traffic, _)| (traffic, self.runtime.now() + exchange))
    }

    async fn send_request(
        &self,
        traffic: &Traffic,
        request: &wire::Request,
        deadline: Instant,
    ) -> Result<(SendStream, RecvStream), FolderError> {
        let runtime = &*self.runtime;
        let left = deadline.saturating_duration_since(runtime.now());
        let Some(Ok((mut send, recv))) =
            timeout(runtime, left, traffic.connection().open_bi()).await
        else {
            return Err(FolderError::NotReached);
        };
        let bytes = wire::encode_request(request);
        let left = deadline.saturating_duration_since(runtime.now());
        if !stream::write_whole(runtime, &mut send, &bytes, left).await {
            return stream::abandoned(send, recv, FOLDER_STOP_CODE, FolderError::NotReached);
        }
        Ok((send, recv))
    }

    async fn ask(
        &self,
        traffic: &Traffic,
        request: &wire::Request,
        answer_cap: usize,
        deadline: Instant,
        epoch: &Epoch,
    ) -> Result<(wire::Reply, Charge), FolderError> {
        // The request leaves before its answer exists; the answer frame is charged by its declared
        // size before its body is read, so a local budget refusal means the peer may already have
        // acted.
        let mut charge = outbound_charge(self.budget.charge(Direction::Outbound, 0, epoch))?;
        let runtime = &*self.runtime;
        let (mut send, mut recv) = self.send_request(traffic, request, deadline).await?;
        let _ = send.finish();
        let head = match stream::read_frame_head(
            runtime,
            &mut recv,
            wire::ANSWER_MAGIC,
            answer_cap,
            Vec::new(),
            deadline,
        )
        .await
        {
            Ok(head) => head,
            Err(fault) => {
                let _ = recv.stop(VarInt::from_u32(FOLDER_STOP_CODE));
                return Err(frame_error(fault));
            }
        };
        if !charge.resize(head.total) {
            let _ = recv.stop(VarInt::from_u32(FOLDER_STOP_CODE));
            return Err(budget_wait());
        }
        let frame =
            match stream::read_frame_body(runtime, &mut recv, head.bytes, head.total, deadline)
                .await
            {
                Ok(frame) => frame,
                Err(fault) => {
                    let _ = recv.stop(VarInt::from_u32(FOLDER_STOP_CODE));
                    return Err(frame_error(fault));
                }
            };
        let reply = wire::decode_reply(&frame).ok_or(FolderError::Malformed)?;
        if matches!(
            request,
            wire::Request::List { .. } | wire::Request::ListFolders
        ) {
            // The frame and its decoded entries or names are held together until the frame drops.
            let decoded = match &reply {
                wire::Reply::Listing(entries) => listing_held(entries, entries.capacity()),
                wire::Reply::Folders(names) => names_held(names, names.capacity()),
                wire::Reply::Answer(_) => 0,
            };
            if !charge.resize(frame.len().saturating_add(decoded)) {
                return Err(budget_wait());
            }
        }
        Ok((reply, charge))
    }

    /// Ask `peer` for its named folder's listing.
    pub(crate) async fn list(
        &self,
        connections: &Arc<Connections>,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        folder: &FolderName,
    ) -> Result<Vec<FolderEntry>, FolderError> {
        let epoch = self.rights.epoch(peer);
        let (traffic, deadline) = self
            .reach(connections, endpoint, FOLDER_EXCHANGE_BUDGET, &epoch)
            .await?;
        let _round = traffic.round();
        let (answer, _charge) = self
            .ask(
                &traffic,
                &wire::Request::List {
                    folder: folder.clone(),
                },
                wire::LISTING_ANSWER_CAP,
                deadline,
                &epoch,
            )
            .await?;
        match answer {
            wire::Reply::Listing(entries) => {
                traffic.took();
                Ok(entries)
            }
            wire::Reply::Answer(wire::Answer::UnknownFolder) => Err(FolderError::UnknownFolder),
            wire::Reply::Answer(wire::Answer::TooManyEntries) => Err(FolderError::TooManyEntries {
                limit: MAX_FOLDER_ENTRIES,
            }),
            wire::Reply::Answer(answer) => Err(listing_answer_error(
                &answer,
                Some(MAX_FOLDER_LISTING_BYTES),
            )),
            wire::Reply::Folders(_) => Err(FolderError::Malformed),
        }
    }

    /// Ask `peer` which folder names it exposes.
    pub(crate) async fn list_names(
        &self,
        connections: &Arc<Connections>,
        endpoint: &Endpoint,
        peer: &Fingerprint,
    ) -> Result<Vec<FolderName>, FolderError> {
        let epoch = self.rights.epoch(peer);
        let (traffic, deadline) = self
            .reach(connections, endpoint, FOLDER_SMALL_EXCHANGE_BUDGET, &epoch)
            .await?;
        let _round = traffic.round();
        let (answer, _charge) = self
            .ask(
                &traffic,
                &wire::Request::ListFolders,
                wire::FOLDERS_ANSWER_CAP,
                deadline,
                &epoch,
            )
            .await?;
        match answer {
            wire::Reply::Folders(names) => {
                traffic.took();
                Ok(names)
            }
            wire::Reply::Answer(answer) => Err(listing_answer_error(&answer, None)),
            wire::Reply::Listing(_) => Err(FolderError::Malformed),
        }
    }

    /// Ask `peer` for at most `length` bytes of `name` from `offset`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the connection, the peer, the folder, the file's name and its two numbers are \
                  each the caller's own"
    )]
    pub(crate) async fn read(
        &self,
        connections: &Arc<Connections>,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        folder: &FolderName,
        name: &FolderPath,
        offset: u64,
        length: usize,
    ) -> Result<FileRead, FolderError> {
        let epoch = self.rights.epoch(peer);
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
        let (traffic, deadline) = self
            .reach(connections, endpoint, FOLDER_SMALL_EXCHANGE_BUDGET, &epoch)
            .await?;
        let _round = traffic.round();
        let (reply, _charge) = self
            .ask(
                &traffic,
                &wire::Request::Read {
                    folder: folder.clone(),
                    name: name.clone(),
                    offset,
                    want,
                },
                wire::READ_ANSWER_CAP,
                deadline,
                &epoch,
            )
            .await?;
        let answer = answer_of(reply).ok_or(FolderError::Malformed)?;
        match answer {
            wire::Answer::Read { bytes, eof } => {
                if bytes.len() > length {
                    return Err(FolderError::Malformed);
                }
                traffic.took();
                Ok(FileRead { bytes, eof })
            }
            wire::Answer::TooLarge => Err(FolderError::TooLarge {
                bytes: None,
                limit: u64::try_from(MAX_FILE_READ_BYTES).unwrap_or(u64::MAX),
            }),
            wire::Answer::Missing => Err(FolderError::NotFound),
            other => Err(answer_error(&other)),
        }
    }

    /// Push a whole file into `peer`'s folder; `replace` chooses write or replace.
    #[expect(
        clippy::too_many_arguments,
        reason = "the connection, the peer, the name, the source and the file's three facts are \
                  each the caller's own, and no two share a type"
    )]
    pub(crate) async fn write(
        &self,
        connections: &Arc<Connections>,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        folder: &FolderName,
        name: FolderPath,
        source: Arc<dyn FolderSource>,
        length: u64,
        digest: Digest,
        replace: bool,
    ) -> Result<(), FolderError> {
        let epoch = self.rights.epoch(peer);
        if length > MAX_FILE_BYTES {
            return Err(FolderError::TooLarge {
                bytes: Some(length),
                limit: MAX_FILE_BYTES,
            });
        }
        let (traffic, deadline) = self
            .reach(connections, endpoint, FOLDER_SMALL_EXCHANGE_BUDGET, &epoch)
            .await?;
        let _round = traffic.round();
        let runtime = &*self.runtime;
        let request = wire::Request::Write {
            folder: folder.clone(),
            name: name.clone(),
            length,
            digest,
            replace,
        };
        let mut charge = outbound_charge(self.budget.charge(Direction::Outbound, 0, &epoch))?;
        let (mut send, mut recv) = self.send_request(&traffic, &request, deadline).await?;
        let answer = match read_answer(runtime, &mut recv, deadline).await {
            Ok(answer) => answer,
            Err(error) => return stream::abandoned(send, recv, FOLDER_STOP_CODE, error),
        };
        let have = match answer {
            wire::Answer::Resume { have } => {
                traffic.took();
                have
            }
            other => {
                let error = match other {
                    wire::Answer::Conflict => FolderError::Conflict,
                    wire::Answer::Missing => FolderError::NotFound,
                    wire::Answer::TooLarge => FolderError::TooLarge {
                        bytes: None,
                        limit: MAX_FILE_BYTES,
                    },
                    other => answer_error(&other),
                };
                return stream::abandoned(send, recv, FOLDER_STOP_CODE, error);
            }
        };
        if have > length {
            return stream::abandoned(send, recv, FOLDER_STOP_CODE, FolderError::Malformed);
        }
        let buffer_len = chunk_buffer_bytes(length - have);
        if !charge.resize(buffer_len) {
            stream::abandon(send, recv, FOLDER_STOP_CODE);
            return Err(budget_wait());
        }
        match self
            .send_bytes(&mut send, &*source, &name, have, length, buffer_len, &epoch)
            .await
        {
            WriteEnd::Done => {}
            WriteEnd::Stopped => {
                return read_write_verdict(runtime, &mut recv, runtime.now() + FILE_WAIT).await;
            }
            WriteEnd::Failed(error) => {
                stream::abandon(send, recv, FOLDER_STOP_CODE);
                if matches!(error, FolderError::RefusedByProduct) && !epoch.stale() {
                    let operation = write_operation(replace);
                    self.rights
                        .note_local_refusal(peer, operation, Some(folder))
                        .map_err(FolderError::Rights)?;
                }
                return Err(error);
            }
        }
        let _ = send.finish();
        read_write_verdict(runtime, &mut recv, runtime.now() + FILE_WAIT).await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the send half, the source, the name, the range, the buffer and the epoch are \
                  each the caller's own"
    )]
    async fn send_bytes(
        &self,
        send: &mut SendStream,
        source: &dyn FolderSource,
        name: &FolderPath,
        from: u64,
        length: u64,
        buffer_len: usize,
        epoch: &Epoch,
    ) -> WriteEnd {
        let runtime = &*self.runtime;
        let mut offset = from;
        let mut buffer = vec![0u8; buffer_len];
        let mut last = runtime.now();
        while offset < length {
            if epoch.stale() {
                return WriteEnd::Failed(FolderError::Refused(Refusal::NotPaired));
            }
            let room = usize::try_from(length - offset)
                .unwrap_or(FILE_CHUNK)
                .min(FILE_CHUNK);
            let Some(read) =
                epoch.call(|| stream::read_of(|| source.read(name, offset, &mut buffer[..room])))
            else {
                return WriteEnd::Failed(FolderError::Refused(Refusal::NotPaired));
            };
            if epoch.stale() {
                return WriteEnd::Failed(FolderError::Refused(Refusal::NotPaired));
            }
            match read {
                Read::Bytes(count) if count > 0 && count <= room => {
                    match write_stream(runtime, send, &buffer[..count], &mut last).await {
                        WriteEnd::Done => {}
                        WriteEnd::Stopped => return WriteEnd::Stopped,
                        WriteEnd::Failed(error) => return WriteEnd::Failed(error),
                    }
                    offset += u64::try_from(count).expect("a chunk is far below a u64");
                    last = runtime.now();
                }
                Read::Refused => return WriteEnd::Failed(FolderError::RefusedByProduct),
                Read::NotNow => {
                    if runtime.now().saturating_duration_since(last) >= FILE_STALL {
                        return WriteEnd::Failed(FolderError::StoreFailed);
                    }
                    sleep(runtime, FILE_POLL).await;
                }
                Read::Bytes(_) | Read::Ended | Read::Missing | Read::Failed => {
                    return WriteEnd::Failed(FolderError::StoreFailed);
                }
            }
        }
        WriteEnd::Done
    }

    /// Send one request that ends in `Complete`, `Missing`, `Conflict` or a refusal.
    async fn completed(
        &self,
        connections: &Arc<Connections>,
        endpoint: &Endpoint,
        request: &wire::Request,
        epoch: &Epoch,
    ) -> Result<(), FolderError> {
        let (traffic, deadline) = self
            .reach(connections, endpoint, FOLDER_SMALL_EXCHANGE_BUDGET, epoch)
            .await?;
        let _round = traffic.round();
        let (reply, _charge) = self
            .ask(&traffic, request, wire::ANSWER_CAP, deadline, epoch)
            .await?;
        let answer = answer_of(reply).ok_or(FolderError::Malformed)?;
        match answer {
            wire::Answer::Complete => {
                traffic.took();
                Ok(())
            }
            wire::Answer::Missing => Err(FolderError::NotFound),
            wire::Answer::Conflict => Err(FolderError::Conflict),
            other => Err(answer_error(&other)),
        }
    }

    /// Ask `peer` to remove `name` from its named folder.
    pub(crate) async fn delete(
        &self,
        connections: &Arc<Connections>,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        folder: &FolderName,
        name: &FolderPath,
    ) -> Result<(), FolderError> {
        let epoch = self.rights.epoch(peer);
        let request = wire::Request::Delete {
            folder: folder.clone(),
            name: name.clone(),
        };
        self.completed(connections, endpoint, &request, &epoch)
            .await
    }

    /// Ask `peer` to rename `from` to `to` in its named folder; it never overwrites.
    pub(crate) async fn rename(
        &self,
        connections: &Arc<Connections>,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        folder: &FolderName,
        from: &FolderPath,
        to: &FolderPath,
    ) -> Result<(), FolderError> {
        let epoch = self.rights.epoch(peer);
        let request = wire::Request::Rename {
            folder: folder.clone(),
            from: from.clone(),
            to: to.clone(),
        };
        self.completed(connections, endpoint, &request, &epoch)
            .await
    }

    /// Fetch `name` from `peer`'s folder into this machine's fetch sink.
    #[expect(
        clippy::too_many_arguments,
        reason = "the connection, the peer, the folder, the name, the destination and the stale \
                  policy are each the caller's own"
    )]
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
        folder: &FolderName,
        name: &FolderPath,
        destination: &FolderName,
        on_stale: OnStale,
    ) -> Result<Fetched, FolderError> {
        let epoch = self.rights.epoch(peer);
        if self.fetch_sinks.is_empty() {
            return Err(FolderError::NoFetchSink);
        }
        let Some(sink) = self.fetch_sinks.get(destination).map(Arc::as_ref) else {
            return Err(FolderError::UnknownDestination);
        };
        let (traffic, deadline) = self
            .reach(connections, endpoint, FOLDER_SMALL_EXCHANGE_BUDGET, &epoch)
            .await?;
        let _round = traffic.round();
        let runtime = &*self.runtime;
        let request = wire::Request::Fetch {
            folder: folder.clone(),
            name: name.clone(),
        };
        let mut charge = outbound_charge(self.budget.charge(Direction::Outbound, 0, &epoch))?;
        let (mut send, mut recv) = self.send_request(&traffic, &request, deadline).await?;
        let answer = match read_answer(runtime, &mut recv, deadline).await {
            Ok(answer) => answer,
            Err(error) => return stream::abandoned(send, recv, FOLDER_STOP_CODE, error),
        };
        let (length, digest) = match answer {
            wire::Answer::File { length, digest } => {
                traffic.took();
                (length, digest)
            }
            other => {
                let error = match other {
                    wire::Answer::Missing => FolderError::NotFound,
                    wire::Answer::TooLarge => FolderError::TooLarge {
                        bytes: None,
                        limit: MAX_FILE_BYTES,
                    },
                    wire::Answer::TooManyEntries => FolderError::TooManyEntries {
                        limit: MAX_FOLDER_ENTRIES,
                    },
                    other => answer_error(&other),
                };
                return stream::abandoned(send, recv, FOLDER_STOP_CODE, error);
            }
        };
        if length > MAX_FILE_BYTES {
            return stream::abandoned(
                send,
                recv,
                FOLDER_STOP_CODE,
                FolderError::TooLarge {
                    bytes: Some(length),
                    limit: MAX_FILE_BYTES,
                },
            );
        }
        let Some(held) = epoch.call(|| stream::caught_option(|| sink.held(peer, name, length)))
        else {
            return stream::abandoned(
                send,
                recv,
                FOLDER_STOP_CODE,
                FolderError::Refused(Refusal::NotPaired),
            );
        };
        let Some(held) = held else {
            return stream::abandoned(send, recv, FOLDER_STOP_CODE, FolderError::StoreFailed);
        };
        if epoch.stale() {
            return stream::abandoned(
                send,
                recv,
                FOLDER_STOP_CODE,
                FolderError::Refused(Refusal::NotPaired),
            );
        }
        if held.taken {
            return stream::abandoned(send, recv, FOLDER_STOP_CODE, FolderError::SinkTaken);
        }
        if held.full {
            return stream::abandoned(send, recv, FOLDER_STOP_CODE, FolderError::SinkFull);
        }
        let stale = held.bytes > length || held.conflicts_with(&digest);
        let offset = if stale {
            match on_stale {
                OnStale::Refuse => {
                    return stream::abandoned(send, recv, FOLDER_STOP_CODE, FolderError::Stale);
                }
                OnStale::Restart => {
                    let _ = settle_sink(&epoch, sink, name, FileOutcome::Unfinished);
                    0
                }
            }
        } else {
            held.bytes.min(length)
        };
        let buffer_len = chunk_buffer_bytes(length - offset);
        if !charge.resize(buffer_len) {
            stream::abandon(send, recv, FOLDER_STOP_CODE);
            return Err(budget_wait());
        }
        let start = wire::encode_request(&wire::Request::FetchStart { offset });
        let left = deadline.saturating_duration_since(runtime.now());
        if !stream::write_whole(runtime, &mut send, &start, left).await {
            return stream::abandoned(send, recv, FOLDER_STOP_CODE, FolderError::NotReached);
        }
        let _ = send.finish();
        let mut pos = offset;
        let mut buffer = vec![0u8; buffer_len];
        let mut last = runtime.now();
        let mut wrote = false;
        let settle_unfinished = |wrote: bool| {
            if wrote {
                let _ = settle_sink(&epoch, sink, name, FileOutcome::Unfinished);
            }
        };
        // An empty file enters the loop once to store its zero-byte body.
        while (length == 0 && !wrote) || pos < length {
            if epoch.stale() {
                let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
                return Err(FolderError::Refused(Refusal::NotPaired));
            }
            let count = if length == 0 {
                0
            } else {
                let room = usize::try_from(length - pos)
                    .unwrap_or(FILE_CHUNK)
                    .min(FILE_CHUNK);
                let read = timeout(runtime, FILE_STALL, recv.read(&mut buffer[..room])).await;
                match read {
                    Some(Ok(Some(count))) if count > 0 => count,
                    other => {
                        settle_unfinished(wrote);
                        let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
                        return Err(match other {
                            Some(Err(ReadError::Reset(code)))
                                if code == VarInt::from_u32(FOLDER_FAILED_CODE) =>
                            {
                                FolderError::StoreFailed
                            }
                            Some(Err(ReadError::Reset(code)))
                                if code == VarInt::from_u32(FOLDER_REFUSED_CODE) =>
                            {
                                FolderError::RefusedByProduct
                            }
                            Some(Err(ReadError::Reset(code)))
                                if code == VarInt::from_u32(FOLDER_BUDGET_CODE) =>
                            {
                                FolderError::Limit {
                                    retry_after: Some(BUDGET_RETRY),
                                }
                            }
                            _ => FolderError::Lost,
                        });
                    }
                }
            };
            loop {
                let Some(stored) = epoch.call(|| {
                    stream::stored_of(|| sink.write(peer, name, &digest, pos, &buffer[..count]))
                }) else {
                    let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
                    return Err(FolderError::Refused(Refusal::NotPaired));
                };
                match stored {
                    Stored::Accepted => break,
                    Stored::Refused => {
                        settle_unfinished(wrote);
                        let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
                        if epoch.stale() {
                            return Err(FolderError::Refused(Refusal::NotPaired));
                        }
                        let refusal = self
                            .rights
                            .note_local_refusal(peer, Operation::FetchFile, Some(folder))
                            .map_err(FolderError::Rights);
                        refusal?;
                        return Err(FolderError::RefusedByProduct);
                    }
                    Stored::Failed => {
                        settle_unfinished(wrote);
                        let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
                        return Err(FolderError::StoreFailed);
                    }
                    Stored::NotNow => {
                        if runtime.now().saturating_duration_since(last) >= FILE_STALL {
                            settle_unfinished(wrote);
                            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
                            return Err(FolderError::StoreFailed);
                        }
                        sleep(runtime, FILE_POLL).await;
                    }
                }
            }
            wrote = true;
            pos += u64::try_from(count).expect("a chunk is far below a u64");
            last = runtime.now();
        }
        let Some(assembled) = epoch.call(|| stream::assembled_of(|| sink.assembled(peer, name)))
        else {
            return Err(FolderError::Refused(Refusal::NotPaired));
        };
        match assembled {
            Some(found) if found == digest => {
                if settle_sink(&epoch, sink, name, FileOutcome::Matched) == Some(Settled::Failed) {
                    return Err(FolderError::StoreFailed);
                }
                Ok(Fetched {
                    bytes: length,
                    digest,
                })
            }
            Some(_) => {
                let _ = settle_sink(&epoch, sink, name, FileOutcome::Mismatched);
                Err(FolderError::DigestMismatch)
            }
            None => {
                let _ = settle_sink(&epoch, sink, name, FileOutcome::Unfinished);
                Err(FolderError::StoreFailed)
            }
        }
    }

    /// Serve one folder request from the inbox: rate-limit, read the frame, decide and answer.
    pub(crate) async fn receive(
        self: &Arc<Self>,
        epoch: Epoch,
        send: SendStream,
        mut recv: RecvStream,
        prefix: Vec<u8>,
    ) -> Result<(), FolderError> {
        let now = self.moment.now();
        let Ok(admitted) = self
            .windows
            .admit(now, FOLDER_START_WINDOW, MAX_FOLDER_STARTS, &epoch)
        else {
            stream::abandon(send, recv, FOLDER_STOP_CODE);
            return Ok(());
        };
        if let Some(retry_after) = admitted {
            return self
                .reply(&epoch, send, &wire::Answer::SlowDown { retry_after })
                .await;
        }
        let deadline = self.runtime.now() + stream::REQUEST_BUDGET;
        let request = match read_request(&*self.runtime, &mut recv, prefix, deadline).await {
            Ok(request) => request,
            Err(FolderError::Malformed) => {
                if epoch.stale() {
                    stream::abandon(send, recv, FOLDER_STOP_CODE);
                } else {
                    return self.reply(&epoch, send, &wire::Answer::Malformed).await;
                }
                return Ok(());
            }
            Err(_) => return Ok(()),
        };
        if epoch.stale() {
            stream::abandon(send, recv, FOLDER_STOP_CODE);
            return Ok(());
        }
        let now = self.moment.now();
        let inbound = Inbound {
            now,
            epoch: epoch.clone(),
        };
        match request {
            wire::Request::List { folder } => self.list_op(&inbound, folder, send).await,
            wire::Request::ListFolders => self.list_names_op(&inbound, send).await,
            wire::Request::Read {
                folder,
                name,
                offset,
                want,
            } => {
                self.read_op(&inbound, folder, name, offset, want, send)
                    .await
            }
            wire::Request::Write {
                folder,
                name,
                length,
                digest,
                replace,
            } => {
                self.write_op(&inbound, folder, name, length, digest, replace, send, recv)
                    .await
            }
            wire::Request::Delete { folder, name } => {
                self.delete_op(&inbound, folder, name, send).await
            }
            wire::Request::Rename { folder, from, to } => {
                self.rename_op(&inbound, folder, from, to, send).await
            }
            wire::Request::Fetch { folder, name } => {
                self.fetch_op(&inbound, folder, name, send, recv).await
            }
            wire::Request::FetchStart { .. } => {
                self.reply(&epoch, send, &wire::Answer::Malformed).await
            }
        }
    }

    async fn list_op(
        &self,
        inbound: &Inbound,
        folder: FolderName,
        send: SendStream,
    ) -> Result<(), FolderError> {
        let Inbound { epoch, .. } = inbound;
        let Some((pair, right, backing, send)) = self
            .admit_named_folder(
                inbound,
                Operation::ListFolder,
                &folder,
                FolderRequest::Listing,
                send,
            )
            .await?
        else {
            return Ok(());
        };
        let Some((mut charge, mut send)) = self.inbound_charge(epoch, 0, send).await? else {
            return Ok(());
        };
        let Some(listing) = epoch.call(|| folder_listing(backing)) else {
            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
            return Ok(());
        };
        if epoch.stale() {
            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
            return Ok(());
        }
        let mut entries = match listing {
            Ok(entries) => entries,
            Err(answer) => {
                return self.reply(epoch, send, &answer).await;
            }
        };
        let held = listing_held(&entries, entries.capacity());
        if !charge.resize(held) {
            drop(entries);
            return self.budget_limit(epoch, send).await;
        }
        let Ok(size) = wire::listing_answer_size(&entries) else {
            return self.reply(epoch, send, &wire::Answer::TooLarge).await;
        };
        // Encoding holds the entries and the answer together.
        let peak = held.saturating_add(size);
        if !charge.resize(peak) {
            drop(entries);
            return self.budget_limit(epoch, send).await;
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let Ok(answer) = wire::encode_listing_answer(&entries, size) else {
            return self.reply(epoch, send, &wire::Answer::TooLarge).await;
        };
        let count = u64::try_from(entries.len()).unwrap_or(u64::MAX);
        drop(entries);
        charge.resize(answer.len());
        if epoch.stale() {
            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
            return Ok(());
        }
        let replied =
            stream::write_reply_sent(&*self.runtime, send, &answer, FOLDER_LISTING_BUDGET).await;
        if replied {
            event::folder_listed(&pair, &right, Some(&folder), count);
        }
        Ok(())
    }

    /// Answer one admission decision, returning the pair and right only when allowed.
    async fn admit_request(
        &self,
        inbound: &Inbound,
        admission: Result<Admission, RightsError>,
        mut send: SendStream,
    ) -> Result<Option<(Pair, Right, SendStream)>, FolderError> {
        if inbound.epoch.stale() {
            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
            return Ok(None);
        }
        let epoch = &inbound.epoch;
        let (step, retry) = match admission {
            Ok(Admission::Allowed { pair, right, .. }) => return Ok(Some((pair, right, send))),
            Ok(Admission::Stale) => {
                let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
                return Ok(None);
            }
            Ok(Admission::Unbound) => (Step::Authenticate, Retry::Later),
            Ok(Admission::Refused(refusal)) => (refusal.wire_step(), refusal.retry()),
            Err(error) => {
                let _ = self
                    .reply(
                        epoch,
                        send,
                        &wire::Answer::Unauthorised {
                            retry: error.retry(),
                        },
                    )
                    .await;
                return Err(FolderError::Rights(error));
            }
        };
        let _ = self
            .reply(epoch, send, &wire::Answer::Refused { step, retry })
            .await;
        Ok(None)
    }

    /// Admit and resolve one named folder, answering an unknown name or a product refusal.
    async fn admit_folder<'a>(
        &'a self,
        inbound: &Inbound,
        admission: Result<Admission, RightsError>,
        operation: Operation,
        folder: &FolderName,
        request: FolderRequest,
        send: SendStream,
    ) -> Result<Option<(Pair, Right, &'a dyn Folder, SendStream)>, FolderError> {
        let Some((pair, right, mut send)) = self.admit_request(inbound, admission, send).await?
        else {
            return Ok(None);
        };
        let epoch = &inbound.epoch;
        let Some(implementation) = self.folders.get(folder) else {
            self.refuse_unknown_folder(epoch, &pair, &right, operation, folder, send)
                .await?;
            return Ok(None);
        };
        let Some(refuses) = epoch
            .call(|| Self::folder_refuses(implementation.as_ref(), pair.peer(), folder, request))
        else {
            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
            return Ok(None);
        };
        if refuses {
            self.refuse_product(epoch, &pair, &right, operation, Some(folder), send)
                .await?;
            return Ok(None);
        }
        Ok(Some((pair, right, implementation.as_ref(), send)))
    }

    /// Admit one folder operation and resolve the named folder.
    async fn admit_named_folder<'a>(
        &'a self,
        inbound: &Inbound,
        operation: Operation,
        folder: &FolderName,
        request: FolderRequest,
        send: SendStream,
    ) -> Result<Option<(Pair, Right, &'a dyn Folder, SendStream)>, FolderError> {
        let admission = self.rights.may_folder(
            &inbound.epoch,
            operation,
            &*self.floor,
            inbound.now,
            Some(folder),
        );
        self.admit_folder(inbound, admission, operation, folder, request, send)
            .await
    }

    fn folder_refuses(
        folder: &dyn Folder,
        peer: &Fingerprint,
        folder_name: &FolderName,
        request: FolderRequest,
    ) -> bool {
        stream::caught(|| folder.refuses(peer, folder_name, request), true)
    }

    /// Emit a product refusal and answer it with the closed product-refused status.
    async fn refuse_product(
        &self,
        epoch: &Epoch,
        pair: &Pair,
        right: &Right,
        operation: Operation,
        folder: Option<&FolderName>,
        send: SendStream,
    ) -> Result<(), FolderError> {
        event::refused(
            pair,
            Some(right.name()),
            operation,
            &Refusal::Product,
            folder,
        );
        self.reply(epoch, send, &wire::Answer::RefusedByProduct)
            .await
    }

    /// Emit and answer a refusal for a folder this machine does not expose.
    async fn refuse_unknown_folder(
        &self,
        epoch: &Epoch,
        pair: &Pair,
        right: &Right,
        operation: Operation,
        folder: &FolderName,
        send: SendStream,
    ) -> Result<(), FolderError> {
        event::refused(
            pair,
            Some(right.name()),
            operation,
            &Refusal::UnknownFolder,
            Some(folder),
        );
        self.reply(epoch, send, &wire::Answer::UnknownFolder).await
    }

    /// Serve a request for this machine's folder names: names only, no folder.
    async fn list_names_op(&self, inbound: &Inbound, send: SendStream) -> Result<(), FolderError> {
        let now = inbound.now;
        let epoch = &inbound.epoch;
        let operation = Operation::ListFolderNames;
        let Some((pair, right, mut send)) = self
            .admit_request(
                inbound,
                self.rights
                    .may_folder(epoch, operation, &*self.floor, now, None),
                send,
            )
            .await?
        else {
            return Ok(());
        };
        let Some(refuses) = epoch.call(|| refuses(self.listings.as_ref(), epoch.peer())) else {
            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
            return Ok(());
        };
        if refuses {
            return self
                .refuse_product(epoch, &pair, &right, operation, None, send)
                .await;
        }
        let Some((mut charge, mut send)) = self.inbound_charge(epoch, 0, send).await? else {
            return Ok(());
        };
        let names: Vec<FolderName> = self.folders.keys().cloned().collect();
        let answer_size = wire::folders_answer_size(&names);
        let held = names_held(&names, names.capacity()).saturating_add(answer_size);
        if !charge.resize(held) {
            drop(names);
            return self.budget_limit(epoch, send).await;
        }
        let answer = wire::encode_folders_answer(&names, answer_size);
        let count = u64::try_from(names.len()).unwrap_or(u64::MAX);
        drop(names);
        charge.resize(answer.len());
        if epoch.stale() {
            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
            return Ok(());
        }
        if stream::write_reply_sent(&*self.runtime, send, &answer, FOLDER_ANSWER_BUDGET).await {
            event::folder_listed(&pair, &right, None, count);
        }
        Ok(())
    }

    async fn read_op(
        &self,
        inbound: &Inbound,
        folder_name: FolderName,
        name: FolderPath,
        offset: u64,
        want: u32,
        send: SendStream,
    ) -> Result<(), FolderError> {
        let epoch = &inbound.epoch;
        let Some((pair, right, folder, send)) = self
            .admit_named_folder(
                inbound,
                Operation::ReadFile,
                &folder_name,
                FolderRequest::Read,
                send,
            )
            .await?
        else {
            return Ok(());
        };
        let want_usize = usize::try_from(want).unwrap_or(0);
        if want_usize == 0 {
            return self.reply(epoch, send, &wire::Answer::Malformed).await;
        }
        if want_usize > MAX_FILE_READ_BYTES {
            return self.reply(epoch, send, &wire::Answer::TooLarge).await;
        }
        let Some((_charge, mut send)) = self.inbound_charge(epoch, want_usize, send).await? else {
            return Ok(());
        };
        let mut bytes = vec![0u8; want_usize];
        let mut filled = 0usize;
        let mut eof = false;
        let mut missing = false;
        let mut last = self.runtime.now();
        while filled < want_usize {
            if epoch.stale() {
                let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
                return Ok(());
            }
            let room = (want_usize - filled).min(FILE_CHUNK);
            let at = offset.saturating_add(u64::try_from(filled).unwrap_or(0));
            let Some(read) = epoch.call(|| {
                stream::read_of(|| folder.read(&name, at, &mut bytes[filled..filled + room]))
            }) else {
                let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
                return Ok(());
            };
            match read {
                Read::Bytes(count) if count > 0 && count <= room => {
                    filled += count;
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
                    if self.runtime.now().saturating_duration_since(last) >= FILE_STALL {
                        return self.reply(epoch, send, &wire::Answer::StoreFailed).await;
                    }
                    sleep(&*self.runtime, FILE_POLL).await;
                }
                Read::Refused => {
                    return self
                        .refuse_product(
                            epoch,
                            &pair,
                            &right,
                            Operation::ReadFile,
                            Some(&folder_name),
                            send,
                        )
                        .await;
                }
                Read::Bytes(_) | Read::Failed => {
                    return self.reply(epoch, send, &wire::Answer::StoreFailed).await;
                }
            }
        }
        bytes.truncate(filled);
        if missing {
            let answer = if bytes.is_empty() {
                wire::Answer::Missing
            } else {
                wire::Answer::StoreFailed
            };
            return self.reply(epoch, send, &answer).await;
        }
        let replied = self
            .answer_current(epoch, send, &wire::Answer::Read { bytes, eof })
            .await;
        if replied {
            event::file_read(&pair, &right, &folder_name, &name, offset, u64::from(want));
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one write is the right and the event, the held answer, the bounded byte loop and \
                  the one terminal verdict, each with the bound that ends it"
    )]
    #[expect(
        clippy::too_many_arguments,
        reason = "the name, the file's three facts and the two stream halves are each the caller's \
                  own, and no two share a type"
    )]
    async fn write_op(
        &self,
        inbound: &Inbound,
        folder_name: FolderName,
        name: FolderPath,
        length: u64,
        digest: Digest,
        replace: bool,
        send: SendStream,
        mut recv: RecvStream,
    ) -> Result<(), FolderError> {
        let epoch = &inbound.epoch;
        let request = if replace {
            FolderRequest::Replace
        } else {
            FolderRequest::Write
        };
        let operation = write_operation(replace);
        let Some((pair, right, folder, mut send)) = self
            .admit_named_folder(inbound, operation, &folder_name, request, send)
            .await?
        else {
            return Ok(());
        };
        if length > MAX_FILE_BYTES {
            return self.reply(epoch, send, &wire::Answer::TooLarge).await;
        }
        let Some(held) =
            epoch.call(|| stream::caught_option(|| folder.held(&name, length, replace)))
        else {
            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
            return Ok(());
        };
        let Some(held) = held else {
            return self.reply(epoch, send, &wire::Answer::StoreFailed).await;
        };
        if held.taken || held.conflicts_with(&digest) {
            return self.reply(epoch, send, &wire::Answer::Conflict).await;
        }
        if held.full {
            return self
                .reply(epoch, send, &wire::Answer::Limit { retry_after: None })
                .await;
        }
        if held.bytes > length {
            return self.reply(epoch, send, &wire::Answer::Malformed).await;
        }
        let have = held.bytes;
        let buffer_len = chunk_buffer_bytes(length - have);
        let Some((_charge, mut send)) = self.inbound_charge(epoch, buffer_len, send).await? else {
            return Ok(());
        };
        if epoch.stale() {
            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
            return Ok(());
        }
        let resume = wire::encode_answer(&wire::Answer::Resume { have });
        if !stream::write_whole(&*self.runtime, &mut send, &resume, FOLDER_ANSWER_BUDGET).await {
            return Ok(());
        }
        let mut last = self.runtime.now();
        let mut offset = have;
        let mut buffer = vec![0u8; buffer_len];
        let mut written = false;
        // An empty file enters the loop once to store its zero-byte body.
        while (length == 0 && !written) || offset < length {
            if epoch.stale() {
                let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
                return Ok(());
            }
            let count = if length == 0 {
                0
            } else {
                let room = usize::try_from(length - offset)
                    .unwrap_or(FILE_CHUNK)
                    .min(FILE_CHUNK);
                let read =
                    timeout(&*self.runtime, FILE_STALL, recv.read(&mut buffer[..room])).await;
                match read {
                    Some(Ok(Some(count))) if count > 0 => count,
                    Some(Ok(None | Some(_)) | Err(_)) | None => {
                        let _ = settle_folder(epoch, folder, &name, FileOutcome::Unfinished);
                        return Ok(());
                    }
                }
            };
            loop {
                let Some(stored) = epoch.call(|| {
                    stream::stored_of(|| {
                        folder.write(&name, &digest, replace, offset, &buffer[..count])
                    })
                }) else {
                    let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
                    return Ok(());
                };
                match stored {
                    Stored::Accepted => break,
                    Stored::NotNow => {
                        if self.runtime.now().saturating_duration_since(last) >= FILE_STALL {
                            let _ = settle_folder(epoch, folder, &name, FileOutcome::Unfinished);
                            return self.reply(epoch, send, &wire::Answer::StoreFailed).await;
                        }
                        sleep(&*self.runtime, FILE_POLL).await;
                    }
                    Stored::Refused => {
                        let _ = settle_folder(epoch, folder, &name, FileOutcome::Unfinished);
                        return self
                            .refuse_product(
                                epoch,
                                &pair,
                                &right,
                                operation,
                                Some(&folder_name),
                                send,
                            )
                            .await;
                    }
                    Stored::Failed => {
                        let _ = settle_folder(epoch, folder, &name, FileOutcome::Unfinished);
                        return self.reply(epoch, send, &wire::Answer::StoreFailed).await;
                    }
                }
            }
            offset += u64::try_from(count).expect("a chunk is far below a u64");
            last = self.runtime.now();
            written = true;
        }
        let Some(assembled) =
            epoch.call(|| stream::assembled_of(|| folder.assembled(&name, replace)))
        else {
            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
            return Ok(());
        };
        let verdict = match assembled {
            Some(found) if found == digest => wire::Answer::Complete,
            Some(_) => wire::Answer::DigestMismatch,
            None => wire::Answer::StoreFailed,
        };
        let outcome = match &verdict {
            wire::Answer::Complete => FileOutcome::Matched,
            wire::Answer::DigestMismatch => FileOutcome::Mismatched,
            _ => FileOutcome::Unfinished,
        };
        let settled = settle_folder(epoch, folder, &name, outcome);
        let verdict =
            if matches!(&verdict, wire::Answer::Complete) && settled == Some(Settled::Failed) {
                wire::Answer::StoreFailed
            } else {
                verdict
            };
        let replied = self.answer_current(epoch, send, &verdict).await;
        if replied && matches!(&verdict, wire::Answer::Complete) {
            if replace {
                event::file_replaced(&pair, &right, &folder_name, &name, length, digest);
            } else {
                event::file_written(&pair, &right, &folder_name, &name, length, digest);
            }
        }
        Ok(())
    }

    async fn delete_op(
        &self,
        inbound: &Inbound,
        folder_name: FolderName,
        name: FolderPath,
        send: SendStream,
    ) -> Result<(), FolderError> {
        let epoch = &inbound.epoch;
        let Some((pair, right, folder, send)) = self
            .admit_named_folder(
                inbound,
                Operation::DeleteFile,
                &folder_name,
                FolderRequest::Delete,
                send,
            )
            .await?
        else {
            return Ok(());
        };
        let Some((_charge, mut send)) = self.inbound_charge(epoch, 0, send).await? else {
            return Ok(());
        };
        let Some(answer) = epoch.call(|| holds_answer(folder, &name, Presence::Held)) else {
            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
            return Ok(());
        };
        if let Some(answer) = answer {
            return self.reply(epoch, send, &answer).await;
        }
        let Some(done) = epoch.call(|| stream::caught_option(|| folder.remove(&name))) else {
            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
            return Ok(());
        };
        let Some(done) = done else {
            return self.reply(epoch, send, &wire::Answer::StoreFailed).await;
        };
        let answer = match done {
            FolderDone::Refused => {
                return self
                    .refuse_product(
                        epoch,
                        &pair,
                        &right,
                        Operation::DeleteFile,
                        Some(&folder_name),
                        send,
                    )
                    .await;
            }
            FolderDone::Done => wire::Answer::Complete,
            FolderDone::Missing => wire::Answer::Missing,
            FolderDone::Conflict => wire::Answer::Conflict,
            FolderDone::Failed => wire::Answer::StoreFailed,
        };
        let replied = self.answer_current(epoch, send, &answer).await;
        if replied && matches!(&answer, wire::Answer::Complete) {
            event::file_deleted(&pair, &right, &folder_name, &name);
        }
        Ok(())
    }

    async fn rename_op(
        &self,
        inbound: &Inbound,
        folder_name: FolderName,
        from: FolderPath,
        to: FolderPath,
        send: SendStream,
    ) -> Result<(), FolderError> {
        let epoch = &inbound.epoch;
        let Some((pair, right, folder, send)) = self
            .admit_named_folder(
                inbound,
                Operation::RenameFile,
                &folder_name,
                FolderRequest::Rename,
                send,
            )
            .await?
        else {
            return Ok(());
        };
        let Some((_charge, mut send)) = self.inbound_charge(epoch, 0, send).await? else {
            return Ok(());
        };
        let Some(answer) = epoch.call(|| holds_answer(folder, &from, Presence::Held)) else {
            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
            return Ok(());
        };
        if let Some(answer) = answer {
            return self.reply(epoch, send, &answer).await;
        }
        if from != to {
            let Some(answer) = epoch.call(|| holds_answer(folder, &to, Presence::Absent)) else {
                let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
                return Ok(());
            };
            if let Some(answer) = answer {
                return self.reply(epoch, send, &answer).await;
            }
        }
        let Some(done) = epoch.call(|| stream::caught_option(|| folder.rename(&from, &to))) else {
            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
            return Ok(());
        };
        let Some(done) = done else {
            return self.reply(epoch, send, &wire::Answer::StoreFailed).await;
        };
        let answer = match done {
            FolderDone::Refused => {
                return self
                    .refuse_product(
                        epoch,
                        &pair,
                        &right,
                        Operation::RenameFile,
                        Some(&folder_name),
                        send,
                    )
                    .await;
            }
            FolderDone::Done => wire::Answer::Complete,
            FolderDone::Missing => wire::Answer::Missing,
            FolderDone::Conflict => wire::Answer::Conflict,
            FolderDone::Failed => wire::Answer::StoreFailed,
        };
        let replied = self.answer_current(epoch, send, &answer).await;
        if replied && matches!(&answer, wire::Answer::Complete) {
            event::file_renamed(&pair, &right, &folder_name, &from, &to);
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one fetch is the right and the event, the listing lookup, the second frame and the \
                  bounded byte loop, each with the bound that ends it"
    )]
    async fn fetch_op(
        &self,
        inbound: &Inbound,
        folder_name: FolderName,
        name: FolderPath,
        send: SendStream,
        mut recv: RecvStream,
    ) -> Result<(), FolderError> {
        let epoch = &inbound.epoch;
        let Some((pair, right, folder, send)) = self
            .admit_named_folder(
                inbound,
                Operation::FetchFile,
                &folder_name,
                FolderRequest::Read,
                send,
            )
            .await?
        else {
            return Ok(());
        };
        let Some((mut listing_charge, mut send)) = self.inbound_charge(epoch, 0, send).await?
        else {
            return Ok(());
        };
        let Some(listing) = epoch.call(|| folder_listing(folder)) else {
            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
            return Ok(());
        };
        if epoch.stale() {
            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
            return Ok(());
        }
        let entries = match listing {
            Ok(entries) => entries,
            Err(answer) => {
                return self.reply(epoch, send, &answer).await;
            }
        };
        if !listing_charge.resize(listing_held(&entries, entries.capacity())) {
            drop(entries);
            return self.budget_limit(epoch, send).await;
        }
        let Some(entry) = entries.into_iter().find(|entry| entry.name == name) else {
            return self.reply(epoch, send, &wire::Answer::Missing).await;
        };
        listing_charge.resize(entry_held(&entry));
        if entry.size > MAX_FILE_BYTES {
            return self.reply(epoch, send, &wire::Answer::TooLarge).await;
        }
        let file = wire::encode_answer(&wire::Answer::File {
            length: entry.size,
            digest: entry.digest,
        });
        if epoch.stale() {
            let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
            return Ok(());
        }
        if !stream::write_whole(&*self.runtime, &mut send, &file, FOLDER_ANSWER_BUDGET).await {
            return Ok(());
        }
        let request = match read_request(
            &*self.runtime,
            &mut recv,
            Vec::new(),
            self.runtime.now() + FOLDER_ANSWER_BUDGET,
        )
        .await
        {
            Ok(request) => request,
            Err(FolderError::Malformed) => {
                return self.reply(epoch, send, &wire::Answer::Malformed).await;
            }
            Err(_) => return Ok(()),
        };
        let wire::Request::FetchStart { offset } = request else {
            return self.reply(epoch, send, &wire::Answer::Malformed).await;
        };
        if offset > entry.size {
            return self.reply(epoch, send, &wire::Answer::Malformed).await;
        }
        let buffer_len = chunk_buffer_bytes(entry.size - offset);
        let _chunk_charge = match self.budget.charge(Direction::Inbound, buffer_len, epoch) {
            Ok(Some(charge)) => charge,
            Ok(None) => {
                let _ = send.reset(VarInt::from_u32(FOLDER_BUDGET_CODE));
                return Ok(());
            }
            Err(Stale) => return Ok(()),
        };
        let mut pos = offset;
        let mut buffer = vec![0u8; buffer_len];
        let mut last = self.runtime.now();
        while pos < entry.size {
            if epoch.stale() {
                let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
                return Ok(());
            }
            let room = usize::try_from(entry.size - pos)
                .unwrap_or(FILE_CHUNK)
                .min(FILE_CHUNK);
            let Some(read) =
                epoch.call(|| stream::read_of(|| folder.read(&name, pos, &mut buffer[..room])))
            else {
                let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
                return Ok(());
            };
            if epoch.stale() {
                let _ = send.reset(VarInt::from_u32(FOLDER_STOP_CODE));
                return Ok(());
            }
            match read {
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
                    if self.runtime.now().saturating_duration_since(last) >= FILE_STALL {
                        let _ = send.reset(VarInt::from_u32(FOLDER_FAILED_CODE));
                        return Ok(());
                    }
                    sleep(&*self.runtime, FILE_POLL).await;
                }
                Read::Refused => {
                    event::refused(
                        &pair,
                        Some(right.name()),
                        Operation::FetchFile,
                        &Refusal::Product,
                        Some(&folder_name),
                    );
                    let _ = send.reset(VarInt::from_u32(FOLDER_REFUSED_CODE));
                    return Ok(());
                }
                Read::Bytes(_) | Read::Ended | Read::Missing | Read::Failed => {
                    let _ = send.reset(VarInt::from_u32(FOLDER_FAILED_CODE));
                    return Ok(());
                }
            }
        }
        if send.finish().is_ok() {
            event::file_fetched(&pair, &right, &folder_name, &name, entry.size, entry.digest);
        }
        Ok(())
    }
}

fn answer_of(reply: wire::Reply) -> Option<wire::Answer> {
    match reply {
        wire::Reply::Answer(answer) => Some(answer),
        wire::Reply::Listing(_) | wire::Reply::Folders(_) => None,
    }
}

fn frame_error(fault: stream::FrameFault) -> FolderError {
    match fault {
        stream::FrameFault::Malformed => FolderError::Malformed,
        stream::FrameFault::Lost => FolderError::Lost,
        stream::FrameFault::NotReached => FolderError::NotReached,
    }
}

fn budget_wait() -> FolderError {
    FolderError::Limit {
        retry_after: Some(BUDGET_RETRY),
    }
}

/// Map an outbound budget admission: a full budget waits, a stale epoch is the forgotten pair.
fn outbound_charge(result: Result<Option<Charge>, Stale>) -> Result<Charge, FolderError> {
    match result {
        Ok(Some(charge)) => Ok(charge),
        Ok(None) => Err(budget_wait()),
        Err(Stale) => Err(FolderError::Refused(Refusal::NotPaired)),
    }
}

async fn read_answer_frame(
    runtime: &dyn Runtime,
    recv: &mut RecvStream,
    cap: usize,
    deadline: Instant,
) -> Result<Vec<u8>, FolderError> {
    stream::read_frame(runtime, recv, wire::ANSWER_MAGIC, cap, Vec::new(), deadline)
        .await
        .map_err(frame_error)
}

async fn read_answer(
    runtime: &dyn Runtime,
    recv: &mut RecvStream,
    deadline: Instant,
) -> Result<wire::Answer, FolderError> {
    let frame = read_answer_frame(runtime, recv, wire::ANSWER_CAP, deadline).await?;
    wire::decode_reply(&frame)
        .and_then(answer_of)
        .ok_or(FolderError::Malformed)
}

async fn read_request(
    runtime: &dyn Runtime,
    recv: &mut RecvStream,
    prefix: Vec<u8>,
    deadline: Instant,
) -> Result<wire::Request, FolderError> {
    let frame = stream::read_frame(
        runtime,
        recv,
        wire::REQUEST_MAGIC,
        wire::REQUEST_CAP,
        prefix,
        deadline,
    )
    .await
    .map_err(frame_error)?;
    wire::decode_request(&frame).ok_or(FolderError::Malformed)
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
    let verdict = match read_answer(runtime, recv, deadline).await {
        Ok(verdict) => verdict,
        Err(error) => {
            let _ = recv.stop(VarInt::from_u32(FOLDER_STOP_CODE));
            return Err(error);
        }
    };
    match verdict {
        wire::Answer::Complete => Ok(()),
        wire::Answer::DigestMismatch => Err(FolderError::DigestMismatch),
        wire::Answer::StoreFailed => Err(FolderError::StoreFailed),
        wire::Answer::Conflict => Err(FolderError::Conflict),
        wire::Answer::Limit { retry_after } => Err(FolderError::Limit { retry_after }),
        wire::Answer::Refused { step, retry } => Err(FolderError::RefusedByPeer { step, retry }),
        wire::Answer::RefusedByProduct => Err(FolderError::RefusedByProduct),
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
        if runtime.now().saturating_duration_since(*last) >= FILE_STALL {
            return WriteEnd::Failed(FolderError::Lost);
        }
        match timeout(runtime, FILE_POLL, send.write(&bytes[written..])).await {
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

/// Settle a fetch sink's outcome under `stream::settled_of`'s panic-catching contract; `None`
/// when a forget overtook the operation, so the callback does not start after it returns.
fn settle_sink(
    epoch: &Epoch,
    sink: &dyn FolderSink,
    name: &FolderPath,
    outcome: FileOutcome,
) -> Option<Settled> {
    epoch.call(|| stream::settled_of(|| sink.ended(epoch.peer(), name, outcome)))
}

/// Settle a folder's outcome under `stream::settled_of`'s panic-catching contract; `None` when a
/// forget overtook the operation.
fn settle_folder(
    epoch: &Epoch,
    folder: &dyn Folder,
    name: &FolderPath,
    outcome: FileOutcome,
) -> Option<Settled> {
    epoch.call(|| stream::settled_of(|| folder.ended(name, outcome)))
}

/// What a delete or rename requires of a name's presence before it acts.
enum Presence {
    Held,
    Absent,
}

/// Answer a delete or rename whose `holds` check fails: a missing required file is `Missing`,
/// an existing destination is `Conflict`, and a panic is `StoreFailed`.
fn holds_answer(
    folder: &dyn Folder,
    name: &FolderPath,
    presence: Presence,
) -> Option<wire::Answer> {
    let Some(held) = stream::caught_option(|| folder.holds(name)) else {
        return Some(wire::Answer::StoreFailed);
    };
    match (held, presence) {
        (true, Presence::Held) | (false, Presence::Absent) => None,
        (false, Presence::Held) => Some(wire::Answer::Missing),
        (true, Presence::Absent) => Some(wire::Answer::Conflict),
    }
}

/// The folder's listing when it fits the count bound, or the answer that says why not; a panic
/// while listing is answered as `StoreFailed`.
fn folder_listing(folder: &dyn Folder) -> Result<Vec<FolderEntry>, wire::Answer> {
    let entries = stream::caught_option(|| folder.listing()).ok_or(wire::Answer::StoreFailed)?;
    if entries.len() > MAX_FOLDER_ENTRIES {
        return Err(wire::Answer::TooManyEntries);
    }
    Ok(entries)
}

/// The memory one returned entry holds.
fn entry_held(entry: &FolderEntry) -> usize {
    std::mem::size_of::<FolderEntry>() + entry.name.held_bytes()
}

/// The memory a returned listing holds: its entry buffer at `capacity` and every name buffer.
fn listing_held(entries: &[FolderEntry], capacity: usize) -> usize {
    capacity * std::mem::size_of::<FolderEntry>()
        + entries
            .iter()
            .map(|entry| entry.name.held_bytes())
            .sum::<usize>()
}

/// The memory a cloned folder-name list holds: its buffer at `capacity` and every name buffer.
fn names_held(names: &[FolderName], capacity: usize) -> usize {
    capacity * std::mem::size_of::<FolderName>()
        + names.iter().map(FolderName::held_bytes).sum::<usize>()
}

/// The bytes a chunk buffer for `remaining` bytes holds: one chunk at most.
fn chunk_buffer_bytes(remaining: u64) -> usize {
    usize::try_from(remaining)
        .unwrap_or(FILE_CHUNK)
        .min(FILE_CHUNK)
}
