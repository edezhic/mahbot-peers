//! The record of what happened: one `audit.log` under the storage root, in two parts.
//!
//! `mahbot-peer-audit`, one 64-byte header: magic (17), version (1), generation (8), entries of
//! each part that gave way (8 + 8), the person's budget (4), the peer-driven budget (4), 14
//! reserved zeros. Frames follow: `[len u32][body]`, each body
//! `[tag][len u16][body]` — `0x01` the moment, `0x02` the act as `[code u8]` and fields. Tags
//! `0x0d` and `0x0e` are retired. A create or compaction stages its temporary beside the log or in
//! the configured temporary directory, and flushes both directories after the rename.

use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use crate::identity::access::Insecurity;
use crate::identity::{FINGERPRINT_LEN, Fingerprint};
use crate::peer::access::{Capability, Issuer, Label, Pair, PersonName};
use crate::peer::folder::FolderName;
use crate::peer::record::Timestamp;
use crate::peer::rights::{Refusal, Step};
use crate::peer::store;
use crate::peer::tlv;
use crate::private::{self, Staging};
use crate::retry::{Retry, io_retry};

const FILE_NAME: &str = "audit.log";

/// The log is replaced by a compaction, so a descriptor of it is not a lock; this one is never
/// replaced.
const LOCK_NAME: &str = "audit.lock";

// The rig writes an empty log by hand; a default build creates one by opening it.
#[must_use]
#[cfg_attr(not(feature = "internals"), allow(dead_code))]
pub(crate) fn empty(budgets: Budgets) -> Vec<u8> {
    Header::fresh(budgets).encode()
}

const MAGIC: &[u8] = b"mahbot-peer-audit";

/// The header's fields are read at the offsets this build chose, so another version is not a
/// prefix to guess at.
const VERSION: u8 = 3;

/// The bytes the header takes, and where the frames start.
pub(crate) const HEADER_LEN: usize = 64;

const HEADER_BYTES: u64 = HEADER_LEN as u64;

pub(crate) const MAX_ENTRY_BYTES: u32 = 16 * 1024;

/// One `Dropped` record in a `DROPPED` field: its count and its identifier.
const DROPPED_RECORD_BYTES: usize = 8 + 16;

/// What a `MessagesDropped` entry adds around its dropped records: the moment field, the act
/// field header, the act code, the peer field, the dropped field header, and the drop reason
/// field.
const MESSAGES_DROPPED_OVERHEAD: usize = (tlv::HEADER_BYTES + 8)
    + tlv::HEADER_BYTES
    + 1
    + (tlv::HEADER_BYTES + FINGERPRINT_LEN)
    + tlv::HEADER_BYTES
    + (tlv::HEADER_BYTES + 1);

/// The most dropped records one `MessagesDropped` entry carries and still fits
/// `MAX_ENTRY_BYTES`.
const MAX_DROPPED_PER_ENTRY: usize =
    (MAX_ENTRY_BYTES as usize - MESSAGES_DROPPED_OVERHEAD) / DROPPED_RECORD_BYTES;

// A row at the bound fits, and one record more does not.
const _: () = {
    assert!(
        MESSAGES_DROPPED_OVERHEAD + MAX_DROPPED_PER_ENTRY * DROPPED_RECORD_BYTES
            <= MAX_ENTRY_BYTES as usize
    );
    assert!(
        MESSAGES_DROPPED_OVERHEAD + (MAX_DROPPED_PER_ENTRY + 1) * DROPPED_RECORD_BYTES
            > MAX_ENTRY_BYTES as usize
    );
};

/// A log is read up to this and one torn entry past it; the next append brings it back under.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Only another of the person's own acts may push one out, so a peer cannot take this room.
pub const PERSON_BUDGET: u64 = 1024 * 1024;

/// Everything the person's part does not: a record of the most recent activity.
pub const PEER_BUDGET: u64 = MAX_FILE_BYTES - HEADER_BYTES - PERSON_BUDGET;

// Each part always holds one whole entry, so an entry of that part always has room.
const _: () = {
    assert!(
        PERSON_BUDGET >= MAX_ENTRY_BYTES as u64 + 4,
        "the person's part must hold one whole entry"
    );
    assert!(
        PEER_BUDGET >= MAX_ENTRY_BYTES as u64 + 4,
        "the peer-driven part must hold one whole entry"
    );
    assert!(
        HEADER_BYTES + PERSON_BUDGET + PEER_BUDGET == MAX_FILE_BYTES,
        "the header and both budgets are the file's cap"
    );
};

/// A longer floor reason is cut on a character boundary; the refusal carries it whole.
const MAX_DETAIL_BYTES: usize = 1024;

/// The cap plus room for the one entry a torn write can leave past it.
const READ_LIMIT: u64 = MAX_FILE_BYTES + MAX_ENTRY_BYTES as u64 + 4;

/// The act codes are a closed set; code 8 is retired and no act may take it again.
mod code {
    pub const GRANTED: u8 = 1;
    pub const REFUSED: u8 = 2;
    pub const ENDED: u8 = 3;
    pub const WITHDRAWN: u8 = 4;
    pub const TRUST_WITHDRAWN: u8 = 5;
    pub const TRUST_RESTORED: u8 = 6;
    pub const ATTEMPT_LOCK_CLEARED: u8 = 7;
    pub const MESSAGE_REFUSED: u8 = 9;
    pub const MESSAGES_DROPPED: u8 = 10;
    pub const ACTION_EXECUTED: u8 = 11;
    pub const TRANSFER_ALLOWED: u8 = 12;
    pub const SCREEN_ALLOWED: u8 = 13;
    pub const SCREEN_STOPPED: u8 = 14;
    pub const TOOL_EXECUTED: u8 = 15;
    pub const LISTING_REFUSED: u8 = 16;
    pub const VERSION_REFUSED: u8 = 17;
    pub const STREAM_OPENED: u8 = 18;
    pub const FOLDER_LISTED: u8 = 19;
    pub const FILE_READ: u8 = 20;
    pub const FILE_FETCHED: u8 = 21;
    pub const FILE_WRITTEN: u8 = 22;
    pub const FILE_REPLACED: u8 = 23;
    pub const FILE_DELETED: u8 = 24;
    pub const FILE_RENAMED: u8 = 25;
    pub const FOLDER_WATCHED: u8 = 26;
}

/// A closed set of reason bytes. No live decision writes `RECORD_UNUSABLE`; the encoder arm keeps
/// the mapping total.
mod refusal_code {
    pub const NOT_AUTHENTICATED: u8 = 1;
    pub const NOT_PAIRED: u8 = 2;
    pub const CLOSED: u8 = 3;
    pub const TRUST_WITHDRAWN: u8 = 4;
    pub const RECORD_UNUSABLE: u8 = 5;
    pub const NO_RIGHT: u8 = 6;
    pub const RIGHT_WITHDRAWN: u8 = 7;
    pub const RIGHT_ENDED: u8 = 8;
    pub const FLOOR: u8 = 9;
    pub const NOT_SUPPLIED: u8 = 10;
    pub const FLOOR_BROKEN: u8 = 11;
    pub const UNKNOWN_FOLDER: u8 = 12;
    pub const PRODUCT: u8 = 13;
}

mod field_tag {
    pub const PEER: u8 = 0x01;
    pub const ASSISTANT: u8 = 0x02;
    pub const CAPABILITY: u8 = 0x03;
    pub const ISSUER: u8 = 0x04;
    pub const EXPIRY: u8 = 0x05;
    pub const PERSON: u8 = 0x06;
    pub const AT: u8 = 0x07;
    pub const STEP: u8 = 0x08;
    pub const REASON: u8 = 0x09;
    pub const DETAIL: u8 = 0x0a;
    pub const KIND: u8 = 0x0b;
    pub const REMOVED: u8 = 0x0c;
    pub const MESSAGE_ID: u8 = 0x0f;
    pub const COUNT: u8 = 0x10;
    pub const DROPPED: u8 = 0x11;
    pub const DROP: u8 = 0x12;
    pub const ACTION_ID: u8 = 0x13;
    pub const TRANSFER_NAME: u8 = 0x14;
    pub const TRANSFER_LENGTH: u8 = 0x15;
    pub const TRANSFER_DIGEST: u8 = 0x16;
    pub const SCREEN_BYTES: u8 = 0x17;
    pub const SCREEN_EVERY: u8 = 0x18;
    pub const TOOL_NAME: u8 = 0x19;
    pub const SPOKEN: u8 = 0x1a;
    pub const THEIRS: u8 = 0x1b;
    pub const FILE_NAME: u8 = 0x1c;
    pub const FILE_TO: u8 = 0x1d;
    pub const OFFSET: u8 = 0x1e;
    pub const FOLDER: u8 = 0x1f;
}

mod entry_tag {
    pub const AT: u8 = 0x01;
    pub const ACT: u8 = 0x02;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub at: Timestamp,
    pub act: Act,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Act {
    /// A grant a person issued is their act; one the default issued, and the already-held
    /// marker, are the machine acting and are kept with what the peers caused.
    Granted {
        pair: Pair,
        capability: Capability,
        issuer: Issuer,
        expires_at: Option<Timestamp>,
        kind: GrantKind,
    },
    Refused {
        pair: Pair,
        capability: Capability,
        refusal: Refusal,
        /// The exposed folder a refusal concerns, when the operation named one.
        folder: Option<FolderName>,
    },
    /// Its own row rather than a `Refused` one, so a person can tell a peer that tried to
    /// enumerate this machine's tools from one that tried to run something.
    ListingRefused {
        pair: Pair,
        capability: Capability,
        refusal: Refusal,
    },
    Ended {
        pair: Pair,
        capability: Capability,
    },
    Withdrawn {
        pair: Pair,
        capability: Capability,
        by: PersonName,
    },
    TrustWithdrawn {
        peer: Fingerprint,
        by: PersonName,
        rights: usize,
    },
    TrustRestored {
        peer: Fingerprint,
        by: PersonName,
    },
    AttemptLockCleared {
        peer: Fingerprint,
        by: PersonName,
    },
    MessageRefused {
        peer: Fingerprint,
        id: [u8; 16],
        count: u64,
        reason: RefusedReason,
    },
    MessagesDropped {
        peer: Fingerprint,
        dropped: Vec<Dropped>,
        reason: DropReason,
    },
    /// It never carries the body: what the command was is the product's own record, keyed by
    /// the identifier.
    ActionExecuted {
        pair: Pair,
        capability: Capability,
        id: [u8; 16],
        issuer: Issuer,
        expires_at: Option<Timestamp>,
    },
    /// The tool's name exactly as this machine declared it, and the row is written before the
    /// run.
    ToolExecuted {
        pair: Pair,
        capability: Capability,
        name: Vec<u8>,
        id: [u8; 16],
        issuer: Issuer,
        expires_at: Option<Timestamp>,
    },
    /// Written before the transfer starts, and never refused for want of room in the log.
    TransferAllowed {
        pair: Pair,
        capability: Capability,
        name: Vec<u8>,
        length: u64,
        digest: [u8; 32],
        issuer: Issuer,
        expires_at: Option<Timestamp>,
    },
    /// Written before the first capture: a machine with the right and no screen leaves no
    /// allowed entry.
    ScreenAllowed {
        pair: Pair,
        capability: Capability,
        bytes: u32,
        every: Duration,
        issuer: Issuer,
        expires_at: Option<Timestamp>,
    },
    /// The one entry written after the act it describes: a person's ability to stop being
    /// watched outranks the log.
    ScreenStopped {
        pair: Pair,
        by: PersonName,
    },
    /// One row per dial however many addresses answered with another build; an arrival writes
    /// its own.
    VersionRefused {
        peer: Fingerprint,
        spoken: u8,
        theirs: u8,
    },
    /// Written before the stream is handed to this machine's product.
    StreamOpened {
        pair: Pair,
        capability: Capability,
        issuer: Issuer,
        expires_at: Option<Timestamp>,
    },
    FolderListed {
        pair: Pair,
        capability: Capability,
        /// `None` for a listing of folder names, which concerns the machine.
        folder: Option<FolderName>,
        count: u64,
        issuer: Issuer,
        expires_at: Option<Timestamp>,
    },
    FileRead {
        pair: Pair,
        capability: Capability,
        folder: FolderName,
        name: Vec<u8>,
        offset: u64,
        length: u64,
        issuer: Issuer,
        expires_at: Option<Timestamp>,
    },
    FileFetched {
        pair: Pair,
        capability: Capability,
        folder: FolderName,
        name: Vec<u8>,
        length: u64,
        digest: [u8; 32],
        issuer: Issuer,
        expires_at: Option<Timestamp>,
    },
    FileWritten {
        pair: Pair,
        capability: Capability,
        folder: FolderName,
        name: Vec<u8>,
        length: u64,
        digest: [u8; 32],
        issuer: Issuer,
        expires_at: Option<Timestamp>,
    },
    FileReplaced {
        pair: Pair,
        capability: Capability,
        folder: FolderName,
        name: Vec<u8>,
        length: u64,
        digest: [u8; 32],
        issuer: Issuer,
        expires_at: Option<Timestamp>,
    },
    FileDeleted {
        pair: Pair,
        capability: Capability,
        folder: FolderName,
        name: Vec<u8>,
        issuer: Issuer,
        expires_at: Option<Timestamp>,
    },
    FileRenamed {
        pair: Pair,
        capability: Capability,
        folder: FolderName,
        name: Vec<u8>,
        to: Vec<u8>,
        issuer: Issuer,
        expires_at: Option<Timestamp>,
    },
    FolderWatched {
        pair: Pair,
        capability: Capability,
        folder: FolderName,
        issuer: Issuer,
        expires_at: Option<Timestamp>,
    },
}

/// Why a message left the sender's queue: the receiver's answer or its own reading of the body.
/// A closed set: the log writes one byte, and a byte it does not know is not guessed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefusedReason {
    Rights,
    /// The receiver could not read the message's frame; the bytes are not one this build reads.
    Unreadable,
    /// The receiving machine's product refused the message.
    Product,
}

impl fmt::Display for RefusedReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Rights => "the receiver refused the message",
            Self::Unreadable => "the receiver could not read the message",
            Self::Product => "the receiver's product refused the message",
        })
    }
}

impl RefusedReason {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        match self {
            Self::Rights | Self::Unreadable | Self::Product => Retry::Never,
        }
    }
}

/// A closed set for the sender's own drops: expiry or withdrawn trust, never the receiver's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DropReason {
    Expired,
    TrustWithdrawn,
}

impl DropReason {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        match self {
            Self::Expired | Self::TrustWithdrawn => Retry::Never,
        }
    }

    /// A withdrawn trust is a person's; the retention passing is a moment's.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        matches!(self, Self::TrustWithdrawn)
    }
}

/// A plain record rather than the message layer's own type, so this module need not know the
/// queue's shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dropped {
    pub count: u64,
    pub id: [u8; 16],
}

/// Derived from the act an entry records and never stored, so a frame carries no part of its
/// own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Part {
    Person,
    PeerDriven,
}

impl Act {
    /// The rows that record one drop of `dropped`: each carries as many records as fit
    /// `MAX_ENTRY_BYTES`, in the order given, so a queue of any length is recorded whole.
    #[must_use]
    pub(crate) fn messages_dropped(
        peer: Fingerprint,
        dropped: &[Dropped],
        reason: DropReason,
    ) -> Vec<Self> {
        dropped
            .chunks(MAX_DROPPED_PER_ENTRY)
            .map(|chunk| Self::MessagesDropped {
                peer,
                dropped: chunk.to_vec(),
                reason,
            })
            .collect()
    }

    /// A grant the default issued and the already-held marker are peer-driven: they are written
    /// as often as peers appear.
    #[must_use]
    pub(crate) const fn part(&self) -> Part {
        match self {
            Self::Granted {
                issuer: Issuer::Person(_),
                kind: GrantKind::Created | GrantKind::Widened | GrantKind::Restored,
                ..
            }
            | Self::Withdrawn { .. }
            | Self::TrustWithdrawn { .. }
            | Self::TrustRestored { .. }
            | Self::AttemptLockCleared { .. }
            | Self::ScreenStopped { .. } => Part::Person,
            _ => Part::PeerDriven,
        }
    }

    /// Every act this build writes names a peer.
    #[must_use]
    pub(crate) fn peer(&self) -> Fingerprint {
        match self {
            Self::Granted { pair, .. }
            | Self::Refused { pair, .. }
            | Self::ListingRefused { pair, .. }
            | Self::Ended { pair, .. }
            | Self::Withdrawn { pair, .. }
            | Self::ActionExecuted { pair, .. }
            | Self::ToolExecuted { pair, .. }
            | Self::TransferAllowed { pair, .. }
            | Self::ScreenAllowed { pair, .. }
            | Self::ScreenStopped { pair, .. }
            | Self::StreamOpened { pair, .. }
            | Self::FolderListed { pair, .. }
            | Self::FileRead { pair, .. }
            | Self::FileFetched { pair, .. }
            | Self::FileWritten { pair, .. }
            | Self::FileReplaced { pair, .. }
            | Self::FileDeleted { pair, .. }
            | Self::FileRenamed { pair, .. }
            | Self::FolderWatched { pair, .. } => *pair.peer(),
            Self::TrustWithdrawn { peer, .. }
            | Self::TrustRestored { peer, .. }
            | Self::AttemptLockCleared { peer, .. }
            | Self::MessageRefused { peer, .. }
            | Self::MessagesDropped { peer, .. }
            | Self::VersionRefused { peer, .. } => *peer,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GrantKind {
    Created,
    Widened,
    Restored,
    AlreadyHeld,
}

/// Written only into a file this handle creates; a log that is already there states its own
/// budgets and those win.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Budgets {
    pub person: u64,
    pub peer: u64,
}

impl Default for Budgets {
    fn default() -> Self {
        Self {
            person: PERSON_BUDGET,
            peer: PEER_BUDGET,
        }
    }
}

impl Budgets {
    /// Four bytes each, so a budget past that is written as the largest the header can name.
    fn as_u32(self) -> (u32, u32) {
        (
            u32::try_from(self.person).unwrap_or(u32::MAX),
            u32::try_from(self.peer).unwrap_or(u32::MAX),
        )
    }
}

/// Written only when the file is created or replaced, so no frame and no eviction can reach
/// it.
#[derive(Clone, Copy, Debug)]
struct Header {
    generation: u64,
    person_removed: u64,
    peer_removed: u64,
    person_budget: u32,
    peer_budget: u32,
}

impl Header {
    fn fresh(budgets: Budgets) -> Self {
        let (person_budget, peer_budget) = budgets.as_u32();
        Self {
            generation: 0,
            person_removed: 0,
            peer_removed: 0,
            person_budget,
            peer_budget,
        }
    }

    fn encode(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER_LEN);
        bytes.extend_from_slice(MAGIC);
        bytes.push(VERSION);
        bytes.extend_from_slice(&self.generation.to_be_bytes());
        bytes.extend_from_slice(&self.person_removed.to_be_bytes());
        bytes.extend_from_slice(&self.peer_removed.to_be_bytes());
        bytes.extend_from_slice(&self.person_budget.to_be_bytes());
        bytes.extend_from_slice(&self.peer_budget.to_be_bytes());
        bytes.resize(HEADER_LEN, 0);
        bytes
    }

    /// The fields after the magic are read at the offsets this build chose, so a version this
    /// build did not write is refused.
    fn decode(bytes: &[u8], path: &Path) -> Result<Self, AuditError> {
        let malformed = |detail: &str| malformed_fault(path, detail);
        if bytes.len() < HEADER_LEN {
            return Err(malformed("the file is shorter than the log's header"));
        }
        let rest = bytes
            .strip_prefix(MAGIC)
            .ok_or_else(|| malformed("the file does not open with the log magic"))?;
        let version = rest[0];
        if version != VERSION {
            return Err(version_fault(path, version));
        }
        let generation = u64::from_be_bytes(at::<8>(bytes, 18));
        let person_removed = u64::from_be_bytes(at::<8>(bytes, 26));
        let peer_removed = u64::from_be_bytes(at::<8>(bytes, 34));
        let person_budget = u32::from_be_bytes(at::<4>(bytes, 42));
        let peer_budget = u32::from_be_bytes(at::<4>(bytes, 46));
        let least = u64::from(MAX_ENTRY_BYTES) + 4;
        if u64::from(person_budget) < least || u64::from(peer_budget) < least {
            return Err(malformed("a part's budget is smaller than one entry"));
        }
        let header = Self {
            generation,
            person_removed,
            peer_removed,
            person_budget,
            peer_budget,
        };
        if header.cap() > MAX_FILE_BYTES {
            return Err(malformed(
                "the header and both budgets are past the log's cap",
            ));
        }
        Ok(header)
    }

    const fn budget(&self, part: Part) -> u64 {
        match part {
            Part::Person => self.person_budget as u64,
            Part::PeerDriven => self.peer_budget as u64,
        }
    }

    const fn cap(&self) -> u64 {
        HEADER_BYTES + self.budget(Part::Person) + self.budget(Part::PeerDriven)
    }
}

/// The one wording of the fact, whether the header that carries the byte is whole or short.
fn version_detail(found: u8) -> String {
    format!(
        "the version byte is {found}; this build writes {VERSION}; the build that wrote it opens it"
    )
}

/// Only called on a slice `Header::decode` has already found to be a whole header long.
fn at<const N: usize>(bytes: &[u8], offset: usize) -> [u8; N] {
    let mut field = [0u8; N];
    field.copy_from_slice(&bytes[offset..offset + N]);
    field
}

#[derive(Clone, Copy, Debug)]
struct Cache {
    generation: u64,
    length: u64,
    boundary: [u8; 8],
    modified: Option<SystemTime>,
    person: u64,
    peer: u64,
}

impl Cache {
    const fn start(header: &Header) -> Self {
        Self {
            generation: header.generation,
            length: HEADER_BYTES,
            boundary: [0; 8],
            modified: None,
            person: 0,
            peer: 0,
        }
    }

    const fn bytes(&self, part: Part) -> u64 {
        match part {
            Part::Person => self.person,
            Part::PeerDriven => self.peer,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Removed {
    pub person: u64,
    pub peer: u64,
}

/// Cheap to clone: every clone names the same file, and nothing is held open between calls.
#[derive(Clone, Debug)]
pub struct AuditLog {
    path: PathBuf,
    lock: PathBuf,
    budgets: Budgets,
    /// A shortcut and not an authority: a walk that comes out anything but clean is thrown away
    /// and the log is walked from its header instead.
    cache: Arc<Mutex<Option<Cache>>>,
    /// A create or compaction whose root flush failed; the next append flushes the root before it
    /// writes the row it acknowledges.
    unflushed: Arc<AtomicBool>,
    /// Leftover temporaries the open could not remove; the machine reports them as startup trouble.
    sweep_failures: Arc<Mutex<Vec<private::SweepFailure>>>,
    /// Where this log stages its temporaries.
    staging: Staging,
}

impl PartialEq for AuditLog {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
    }
}

impl Eq for AuditLog {}

impl AuditLog {
    #[must_use]
    pub(crate) fn path_in(root: &Path) -> PathBuf {
        root.join(FILE_NAME)
    }

    pub(crate) fn state_in(root: &Path) -> Result<bool, io::Error> {
        let path = Self::path_in(root);
        store::file_state(&path, HEADER_LEN, &|bytes| {
            Header::decode(bytes, &path).is_ok()
        })
    }

    #[must_use]
    pub(crate) fn lock_in(root: &Path) -> PathBuf {
        root.join(LOCK_NAME)
    }

    /// The root must exist and is never created, and a log that is already there is not
    /// replaced.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn open(root: &Path) -> Result<Self, AuditError> {
        Self::open_with(root, Budgets::default())
    }

    /// A log that is already there states its own budgets, and those are what this handle uses.
    /// A damaged or insecure log is isolated: the handle opens over it, leaves the file untouched,
    /// and reports the damage through [`Self::damage`] until the person removes it.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn open_with(root: &Path, budgets: Budgets) -> Result<Self, AuditError> {
        Self::open_staged(root, budgets, &Staging::sibling())
    }

    /// The same open, sweeping and publishing through `staging`.
    pub(crate) fn open_staged(
        root: &Path,
        budgets: Budgets,
        staging: &Staging,
    ) -> Result<Self, AuditError> {
        if !root.is_dir() {
            return Err(AuditError::RootMissing {
                path: root.to_owned(),
            });
        }
        let log = Self {
            path: Self::path_in(root),
            lock: Self::lock_in(root),
            budgets,
            cache: Arc::new(Mutex::new(None)),
            unflushed: Arc::new(AtomicBool::new(false)),
            sweep_failures: Arc::new(Mutex::new(Vec::new())),
            staging: staging.clone(),
        };
        // With the exclusive lock held, no other writer can be creating a temporary right now.
        // Without a usable lock, leftovers are reported rather than removed under a live writer.
        let failures = match log.hold_exclusive() {
            Ok(_held) => {
                let opened = log.ensure().and_then(|mut file| {
                    let header = log.header_of(&mut file)?;
                    log.scan(&mut file, &header).map(|_| ())
                });
                match opened {
                    Ok(()) => {}
                    Err(error) if error.is_file_fault() => {}
                    Err(error) => return Err(error),
                }
                log.staging.sweep_temps(root, ".audit.")
            }
            Err(error) if error.is_file_fault() => {
                let retry = error.retry();
                let mut failures = Vec::new();
                for dir in log.staging.sweep_dirs(root) {
                    match log.staging.candidates_in(dir, root, ".audit.") {
                        Ok(candidates) => failures.extend(candidates.into_iter().map(|path| {
                            private::SweepFailure::other(
                                format!(
                                    "the leftover temporary file {} was not swept because the audit \
                                     lock is unusable",
                                    path.display()
                                ),
                                retry,
                                error.person_can_help(),
                            )
                        })),
                        Err(source) => failures.push(private::SweepFailure::scan(dir, &source)),
                    }
                }
                failures
            }
            Err(error) => return Err(error),
        };
        *log.sweep_failures
            .lock()
            .expect("the sweep failures are not poisoned") = failures;
        Ok(log)
    }

    /// Every fault of this log's own files that a person must act on, naming the file and the
    /// repair. The file is re-read on each call, so deleting or repairing it clears the report.
    pub(crate) fn damage(&self) -> Vec<AuditError> {
        let mut reports = Vec::new();
        if let Err(error) = self.check_file() {
            reports.push(error);
        }
        if let Err(error) = self.check_lock() {
            reports.push(error);
        }
        reports
    }

    fn check_lock(&self) -> Result<(), AuditError> {
        private::repair_private(&self.lock)
            .map(|_| ())
            .map_err(|error| opened_error(&self.lock, error))
    }

    fn read_log(&self) -> Result<Option<Vec<u8>>, AuditError> {
        self.read_opened(private::open_private(&self.path))
    }

    fn read_log_writable(&self) -> Result<Option<Vec<u8>>, AuditError> {
        self.read_opened(private::repair_private(&self.path))
    }

    fn read_opened(
        &self,
        opening: Result<Option<File>, private::PrivateFileError>,
    ) -> Result<Option<Vec<u8>>, AuditError> {
        let Some(file) = opening.map_err(|error| opened_error(&self.path, error))? else {
            return Ok(None);
        };
        capped(file, READ_LIMIT, &self.path).map(Some)
    }

    /// A torn header or tail is the silent repair this log already performs, not damage: only a
    /// file that cannot be framed, is over the read cap, or is not private is reported. The whole
    /// file is walked rather than trusted to the append cache, so corruption inside an otherwise
    /// unchanged length is still found.
    fn check_file(&self) -> Result<(), AuditError> {
        let Some(bytes) = self.read_log_writable()? else {
            return Ok(());
        };
        walk_all(&bytes, self.budgets, &self.path, |_, _, _| {})
    }

    pub(crate) fn take_sweep_failures(&self) -> Vec<private::SweepFailure> {
        std::mem::take(
            &mut *self
                .sweep_failures
                .lock()
                .expect("the sweep failures are not poisoned"),
        )
    }

    /// The entry is flushed before the call returns, so it is durable before the caller goes on to
    /// the act it describes; the root is flushed when the log is created or compacted, and an
    /// append after a failed root flush repeats it. Room is always made: the entry's own part gives
    /// way first, and a log over its cap is brought back under it.
    pub(crate) fn append(&self, entry: &Entry) -> Result<(), AuditError> {
        let body = encode_entry(entry).map_err(|detail| unencodable_fault(&self.path, detail))?;
        if body.len() > MAX_ENTRY_BYTES as usize {
            return Err(entry_too_large_fault(
                &self.path,
                body.len() as u64,
                u64::from(MAX_ENTRY_BYTES),
            ));
        }
        let length = u32::try_from(body.len()).expect("checked against MAX_ENTRY_BYTES");
        let mut framed = Vec::with_capacity(body.len() + 4);
        framed.extend_from_slice(&length.to_be_bytes());
        framed.extend_from_slice(&body);
        let frame = framed.len() as u64;
        let part = entry.act.part();
        let peer = Some(entry.act.peer());
        let _held = self.hold_exclusive()?;
        let mut file = self.ensure()?;
        self.flush_root()?;
        let header = self.header_of(&mut file)?;
        let mut cache = self.scan(&mut file, &header)?;
        let mut short = Shortfall::of(&header, &cache, part, peer, frame);
        if short.is_some() {
            // A compaction is the one write that takes entries away, so it is never decided from a
            // cached walk: the whole log is walked from its header, and only that walk may compact.
            self.forget();
            cache = self.scan(&mut file, &header)?;
            short = Shortfall::of(&header, &cache, part, peer, frame);
        }
        if let Some(short) = short {
            self.compact(file, &header, &short)?;
            // The compaction published a new file and forgot the cache: the file that is there is
            // opened and walked from its header. The entry always fits afterwards: a part's budget
            // holds one whole entry, and a compaction frees a quarter of the part it shortens, or
            // just what the entry needs when a charged peer's own history is too short for that.
            file = self.ensure()?;
            let header = self.header_of(&mut file)?;
            cache = self.scan(&mut file, &header)?;
        }
        file.seek(SeekFrom::Start(cache.length))
            .map_err(|source| io_fault(&self.path, source))?;
        if let Err(source) = file.write_all(&framed) {
            // A partial write would leave a torn entry with nothing after it, which the next
            // append or open cuts back; cutting it here keeps the log readable for the appends
            // that follow if the space is freed.
            let _ = file.set_len(cache.length);
            return Err(io_fault(&self.path, source));
        }
        file.sync_all()
            .map_err(|source| io_fault(&self.path, source))?;
        let after = Cache {
            length: cache.length + frame,
            boundary: self.boundary(&mut file, cache.length + frame)?,
            modified: self.modified(&file)?,
            ..cache
        };
        self.remember(match part {
            Part::Person => Cache {
                person: cache.person + frame,
                ..after
            },
            Part::PeerDriven => Cache {
                peer: cache.peer + frame,
                ..after
            },
        });
        Ok(())
    }

    /// A log that is not there is an empty one.
    pub fn entries(&self) -> Result<Vec<Entry>, AuditError> {
        let _held = self.hold_shared();
        let Some(bytes) = self.read_log()? else {
            return Ok(Vec::new());
        };
        let mut entries = Vec::new();
        walk_all(&bytes, self.budgets, &self.path, |entry, _, _| {
            entries.push(entry.clone());
        })?;
        Ok(entries)
    }

    /// The counters are in the header, which no frame and no eviction can reach, so they survive
    /// the flood that caused them.
    pub fn removed(&self) -> Result<Removed, AuditError> {
        let _held = self.hold_shared();
        let Some(file) =
            private::open_private(&self.path).map_err(|error| opened_error(&self.path, error))?
        else {
            return Ok(Removed::default());
        };
        let header = read_header(&file, &self.path, self.budgets)?;
        Ok(Removed {
            person: header.person_removed,
            peer: header.peer_removed,
        })
    }

    /// A write refuses a lock file another account can reach.
    fn hold_exclusive(&self) -> Result<File, AuditError> {
        let lock = self.lock_file()?;
        lock.lock().map_err(|source| io_fault(&self.lock, source))?;
        Ok(lock)
    }

    /// A read that cannot take the shared lock reads unlocked: reading always works, and what the
    /// shared lock adds is only that no append is half written under it.
    fn hold_shared(&self) -> Option<File> {
        let lock = private::open_private(&self.lock).ok().flatten()?;
        lock.lock_shared().ok()?;
        Some(lock)
    }

    fn lock_file(&self) -> Result<File, AuditError> {
        private::open_or_create_private(&self.lock).map_err(|error| opened_error(&self.lock, error))
    }

    /// The create is the private temporary file and a publish that never replaces.
    fn ensure(&self) -> Result<File, AuditError> {
        if let Some(file) =
            private::repair_private(&self.path).map_err(|error| opened_error(&self.path, error))?
        {
            return Ok(file);
        }
        let header = Header::fresh(self.budgets).encode();
        if let Err(error) = self.staging.create_private(&self.path, ".audit.", &header) {
            self.unflushed.store(true, Ordering::Release);
            return Err(created_error(&self.path, error));
        }
        self.unflushed.store(false, Ordering::Release);
        self.opened(private::repair_private(&self.path))
    }

    /// A create or compaction whose directory flush failed left an entry the next append must
    /// make durable — both directories, when the temporary came from a separate one — before it
    /// acknowledges its own row.
    fn flush_root(&self) -> Result<(), AuditError> {
        if self.unflushed.load(Ordering::Acquire) {
            self.staging
                .sync_after_publish(&self.path)
                .map_err(|source| io_fault(&self.path, source))?;
            self.unflushed.store(false, Ordering::Release);
        }
        Ok(())
    }

    /// A file shorter than the header whose bytes are the header's own start is a create that was
    /// interrupted inside it, and is given a whole header rather than refused.
    fn header_of(&self, file: &mut File) -> Result<Header, AuditError> {
        let length = self.length(file)?;
        if length < HEADER_BYTES {
            self.whole_header(file, length)?;
        }
        read_header(file, &self.path, self.budgets)
    }

    fn whole_header(&self, file: &mut File, length: u64) -> Result<(), AuditError> {
        let header = Header::fresh(self.budgets).encode();
        let mut there = vec![0u8; usize::try_from(length).unwrap_or(0)];
        file.seek(SeekFrom::Start(0))
            .map_err(|source| io_fault(&self.path, source))?;
        file.read_exact(&mut there)
            .map_err(|source| unreadable_fault(&self.path, source))?;
        if !header.starts_with(&there) {
            return Err(short_header_fault(&self.path, &there));
        }
        file.set_len(0)
            .map_err(|source| io_fault(&self.path, source))?;
        file.seek(SeekFrom::Start(0))
            .map_err(|source| io_fault(&self.path, source))?;
        file.write_all(&header)
            .map_err(|source| io_fault(&self.path, source))?;
        file.sync_all()
            .map_err(|source| io_fault(&self.path, source))?;
        file.seek(SeekFrom::Start(0))
            .map_err(|source| io_fault(&self.path, source))?;
        Ok(())
    }

    /// A hint that the prefix the cache counted is still the file's, not a proof: eight bytes can
    /// coincide.
    fn boundary(&self, file: &mut File, at: u64) -> Result<[u8; 8], AuditError> {
        store::boundary(file, at).map_err(|source| unreadable_fault(&self.path, source))
    }

    /// The cap is part of it, so a hint that under-counted a part cannot outlive the room the
    /// parts have.
    fn cached(
        &self,
        file: &mut File,
        header: &Header,
        length: u64,
    ) -> Result<Option<Cache>, AuditError> {
        let Some(cache) = *self.cache.lock().expect("the log's cache is not poisoned") else {
            return Ok(None);
        };
        let describes = cache.generation == header.generation
            && cache.length <= length
            && length <= header.cap()
            && cache.modified == self.modified(file)?
            && self.boundary(file, cache.length)? == cache.boundary;
        Ok(describes.then_some(cache))
    }

    /// A cached open still refuses a log longer than `READ_LIMIT`; only a walk that began at the
    /// header cuts a torn tail back or decides a compaction.
    fn scan(&self, file: &mut File, header: &Header) -> Result<Cache, AuditError> {
        let length = self.length(file)?;
        // A log longer than one torn entry past its cap is not a torn write: it is refused
        // rather than walked, so a hostile file cannot make this allocate.
        if length > READ_LIMIT {
            return Err(log_too_large_fault(&self.path, length, READ_LIMIT));
        }
        if let Some(start) = self.cached(file, header, length)? {
            if let Ok((cache, None)) = self.walk(file, length, start) {
                return Ok(self.remembered(cache));
            }
            self.forget();
        }
        let (mut cache, torn) = self.walk(file, length, Cache::start(header))?;
        if let Some(whole) = torn {
            file.set_len(whole)
                .map_err(|source| io_fault(&self.path, source))?;
            file.sync_all()
                .map_err(|source| io_fault(&self.path, source))?;
            cache.modified = self.modified(file)?;
        }
        Ok(self.remembered(cache))
    }

    fn walk(
        &self,
        file: &mut File,
        length: u64,
        start: Cache,
    ) -> Result<(Cache, Option<u64>), AuditError> {
        let tail = length.saturating_sub(start.length);
        let mut bytes = Vec::with_capacity(usize::try_from(tail).unwrap_or(0));
        file.seek(SeekFrom::Start(start.length))
            .map_err(|source| io_fault(&self.path, source))?;
        (&mut *file)
            .take(tail)
            .read_to_end(&mut bytes)
            .map_err(|source| unreadable_fault(&self.path, source))?;
        let mut person = start.person;
        let mut peer = start.peer;
        let torn = walk_frames(
            &bytes,
            start.length,
            &self.path,
            |entry, _, size| match entry.act.part() {
                Part::Person => person += size,
                Part::PeerDriven => peer += size,
            },
        )?;
        let whole = torn.unwrap_or(length);
        let cache = Cache {
            generation: start.generation,
            length: whole,
            boundary: self.boundary(file, whole)?,
            modified: self.modified(file)?,
            person,
            peer,
        };
        Ok((cache, torn))
    }

    fn remembered(&self, cache: Cache) -> Cache {
        self.remember(cache);
        cache
    }

    /// An entry is never rewritten: the survivors keep their order and their bytes, the header
    /// goes on to the next generation, counts what gave way and keeps the file's own budgets.
    /// No descriptor of the log is open while the rename lands.
    fn compact(
        &self,
        mut file: File,
        header: &Header,
        short: &Shortfall,
    ) -> Result<(), AuditError> {
        let length = self.length(&file)?;
        if length > READ_LIMIT {
            return Err(log_too_large_fault(&self.path, length, READ_LIMIT));
        }
        let mut bytes = Vec::with_capacity(usize::try_from(length).unwrap_or(0));
        file.seek(SeekFrom::Start(0))
            .map_err(|source| io_fault(&self.path, source))?;
        (&mut file)
            .take(length)
            .read_to_end(&mut bytes)
            .map_err(|source| unreadable_fault(&self.path, source))?;
        let mut frames = Vec::new();
        walk_frames(
            &bytes[HEADER_LEN..],
            HEADER_BYTES,
            &self.path,
            |entry, offset, size| {
                frames.push(Frame {
                    offset,
                    size,
                    part: entry.act.part(),
                    peer: entry.act.peer(),
                });
            },
        )?;
        let eviction = victims(&frames, short);
        let next = Header {
            generation: header.generation.wrapping_add(1),
            person_removed: header.person_removed.saturating_add(eviction.person),
            peer_removed: header.peer_removed.saturating_add(eviction.peer),
            ..*header
        };
        let mut kept = next.encode();
        for (index, frame) in frames.iter().enumerate() {
            if !eviction.gone[index] {
                let start = usize::try_from(frame.offset).unwrap_or(0);
                let end = start + usize::try_from(frame.size).unwrap_or(0);
                kept.extend_from_slice(&bytes[start..end]);
            }
        }
        // A reader that could not take the lock may be inside the old file; the rename leaves
        // it reading the file it opened, whole.
        drop(file);
        if let Err(error) = self.staging.replace_private(&self.path, ".audit.", &kept) {
            self.unflushed.store(true, Ordering::Release);
            return Err(created_error(&self.path, error));
        }
        self.unflushed.store(false, Ordering::Release);
        self.forget();
        Ok(())
    }

    fn length(&self, file: &File) -> Result<u64, AuditError> {
        file.metadata()
            .map(|metadata| metadata.len())
            .map_err(|source| io_fault(&self.path, source))
    }

    fn modified(&self, file: &File) -> Result<Option<SystemTime>, AuditError> {
        file.metadata()
            .map(|metadata| metadata.modified().ok())
            .map_err(|source| io_fault(&self.path, source))
    }

    fn remember(&self, cache: Cache) {
        *self.cache.lock().expect("the log's cache is not poisoned") = Some(cache);
    }

    fn forget(&self) {
        *self.cache.lock().expect("the log's cache is not poisoned") = None;
    }

    fn opened(
        &self,
        opening: Result<Option<File>, private::PrivateFileError>,
    ) -> Result<File, AuditError> {
        match opening {
            Ok(Some(file)) => Ok(file),
            Ok(None) => Err(AuditError::Unreadable {
                path: self.path.clone(),
                source: io::Error::new(io::ErrorKind::NotFound, "the log is gone"),
            }),
            Err(error) => Err(opened_error(&self.path, error)),
        }
    }
}

struct Frame {
    offset: u64,
    size: u64,
    part: Part,
    peer: Fingerprint,
}

struct Shortfall {
    part: Part,
    peer: Option<Fingerprint>,
    used: u64,
    budget: u64,
    frame: u64,
}

impl Shortfall {
    /// The entry's own part when it has no room for it; otherwise the part over its budget, when
    /// the log is over the cap its header states.
    fn of(
        header: &Header,
        cache: &Cache,
        part: Part,
        peer: Option<Fingerprint>,
        frame: u64,
    ) -> Option<Self> {
        let (part, peer) = if cache.bytes(part) + frame > header.budget(part) {
            (part, peer)
        } else if cache.length > header.cap() {
            let over = if cache.bytes(Part::Person) > header.budget(Part::Person) {
                Part::Person
            } else {
                Part::PeerDriven
            };
            (over, None)
        } else {
            return None;
        };
        Some(Self {
            part,
            peer,
            used: cache.bytes(part),
            budget: header.budget(part),
            frame,
        })
    }
}

struct Eviction {
    gone: Vec<bool>,
    person: u64,
    peer: u64,
}

/// The peer-driven part charges the peer whose behaviour caused the overflow first, out of its
/// own history, and stops once a quarter of the budget is free; whatever is still needed
/// comes from the oldest of the part. No person's entry is ever a candidate of this part.
fn victims(frames: &[Frame], short: &Shortfall) -> Eviction {
    let target = short.budget - short.budget / 4;
    let cause = if short.part == Part::PeerDriven {
        short.peer
    } else {
        None
    };
    let mut gone = vec![false; frames.len()];
    let mut left = short.used;
    let mut person = 0;
    let mut peer = 0;
    if let Some(cause) = cause {
        for (index, frame) in frames.iter().enumerate() {
            if left + short.frame <= target {
                break;
            }
            if frame.part != Part::PeerDriven || frame.peer != cause {
                continue;
            }
            left = left.saturating_sub(frame.size);
            gone[index] = true;
            peer += 1;
        }
    }
    // With a peer to charge and nothing of its own left, only what the entry needs comes out
    // of the part.
    let aim = if cause.is_some() {
        short.budget
    } else {
        target
    };
    for (index, frame) in frames.iter().enumerate() {
        if left + short.frame <= aim {
            break;
        }
        if frame.part != short.part || gone[index] {
            continue;
        }
        left = left.saturating_sub(frame.size);
        gone[index] = true;
        match frame.part {
            Part::Person => person += 1,
            Part::PeerDriven => peer += 1,
        }
    }
    Eviction { gone, person, peer }
}

fn io_fault(path: &Path, source: io::Error) -> AuditError {
    AuditError::Io {
        path: path.to_owned(),
        source,
    }
}

fn unreadable_fault(path: &Path, source: io::Error) -> AuditError {
    AuditError::Unreadable {
        path: path.to_owned(),
        source,
    }
}

fn malformed_fault(path: &Path, detail: impl Into<String>) -> AuditError {
    AuditError::Malformed {
        path: path.to_owned(),
        detail: detail.into(),
    }
}

fn version_fault(path: &Path, found: u8) -> AuditError {
    AuditError::Version {
        path: path.to_owned(),
        found,
    }
}

fn unencodable_fault(path: &Path, detail: impl Into<String>) -> AuditError {
    AuditError::Unencodable {
        path: path.to_owned(),
        detail: detail.into(),
    }
}

/// A short file that is not a prefix of a fresh header: another build's version is named as that
/// fact, and anything else is corruption rather than a truncated create.
fn short_header_fault(path: &Path, bytes: &[u8]) -> AuditError {
    if let Some(&version) = bytes.strip_prefix(MAGIC).and_then(<[u8]>::first)
        && version != VERSION
    {
        return version_fault(path, version);
    }
    malformed_fault(
        path,
        "the file is shorter than the log's header and is not its start",
    )
}

fn entry_too_large_fault(path: &Path, bytes: u64, cap: u64) -> AuditError {
    AuditError::TooLarge {
        path: path.to_owned(),
        bytes,
        cap,
    }
}

fn log_too_large_fault(path: &Path, bytes: u64, cap: u64) -> AuditError {
    AuditError::LogTooLarge {
        path: path.to_owned(),
        bytes,
        cap,
    }
}

/// One byte more than the cap is read, so a file past the cap is refused with the size it
/// holds.
fn capped(file: File, cap: u64, path: &Path) -> Result<Vec<u8>, AuditError> {
    let (bytes, length) =
        private::read_capped(file, cap + 1).map_err(|source| unreadable_fault(path, source))?;
    if length.is_some_and(|length| length > cap) || bytes.len() as u64 > cap {
        return Err(log_too_large_fault(
            path,
            length.unwrap_or(bytes.len() as u64),
            cap,
        ));
    }
    Ok(bytes)
}

fn opened_error(path: &Path, error: private::PrivateFileError) -> AuditError {
    match error {
        private::PrivateFileError::Insecure(reason) => AuditError::Insecure {
            path: path.to_owned(),
            reason,
        },
        private::PrivateFileError::Io(source) => unreadable_fault(path, source),
    }
}

/// A create that failed could not write, which is not the same as a log that cannot be read.
fn created_error(path: &Path, error: private::PrivateFileError) -> AuditError {
    match error {
        private::PrivateFileError::Insecure(reason) => AuditError::Insecure {
            path: path.to_owned(),
            reason,
        },
        private::PrivateFileError::Io(source) => io_fault(path, source),
    }
}

fn read_header(file: &File, path: &Path, budgets: Budgets) -> Result<Header, AuditError> {
    let mut bytes = Vec::with_capacity(HEADER_LEN);
    file.take(HEADER_BYTES)
        .read_to_end(&mut bytes)
        .map_err(|source| unreadable_fault(path, source))?;
    header_from(&bytes, budgets, path)
}

/// A short file that is the start of a fresh header is an interrupted create, read as an empty
/// log until the next open writes the whole header.
fn header_from(bytes: &[u8], budgets: Budgets, path: &Path) -> Result<Header, AuditError> {
    if bytes.len() < HEADER_LEN {
        let fresh = Header::fresh(budgets);
        if fresh.encode().starts_with(bytes) {
            return Ok(fresh);
        }
        return Err(short_header_fault(path, bytes));
    }
    Header::decode(bytes, path)
}

fn walk_all(
    bytes: &[u8],
    budgets: Budgets,
    path: &Path,
    on_frame: impl FnMut(&Entry, u64, u64),
) -> Result<(), AuditError> {
    header_from(bytes, budgets, path)?;
    if bytes.len() <= HEADER_LEN {
        return Ok(());
    }
    walk_frames(&bytes[HEADER_LEN..], HEADER_BYTES, path, on_frame)?;
    Ok(())
}

/// Only the last frame may be incomplete; a malformed frame with complete frames after it is
/// corruption, and is refused.
fn walk_frames(
    body: &[u8],
    base: u64,
    path: &Path,
    mut on_frame: impl FnMut(&Entry, u64, u64),
) -> Result<Option<u64>, AuditError> {
    let mut rest = body;
    let mut offset = 0;
    while !rest.is_empty() {
        let Some((&length, after)) = rest.split_first_chunk::<4>() else {
            return Ok(Some(base + offset as u64));
        };
        let length = u32::from_be_bytes(length);
        if length == 0 || length > MAX_ENTRY_BYTES {
            // A complete length word this build never writes is corruption: a partial write
            // leaves fewer than four bytes, or a body short of the length they name.
            return Err(malformed_fault(
                path,
                format!(
                    "the entry at byte {} names a length of {length}",
                    base + offset as u64
                ),
            ));
        }
        let length = length as usize;
        let Some((frame, after)) = after.split_at_checked(length) else {
            return Ok(Some(base + offset as u64));
        };
        let entry = decode_entry(frame).map_err(|detail| malformed_fault(path, detail))?;
        on_frame(&entry, base + offset as u64, 4 + length as u64);
        rest = after;
        offset += 4 + length;
    }
    Ok(None)
}

fn put_field(bytes: &mut Vec<u8>, tag: u8, body: &[u8]) -> Result<(), String> {
    tlv::put(bytes, tag, body).map_err(|_| "a field is longer than 65535 bytes".to_owned())
}

#[derive(Default)]
struct Fields {
    peer: Option<Fingerprint>,
    assistant: Option<Label>,
    capability: Option<Capability>,
    issuer: Option<Issuer>,
    expiry: Option<Timestamp>,
    person: Option<PersonName>,
    at: Option<Timestamp>,
    step: Option<Step>,
    reason: Option<u8>,
    detail: Option<String>,
    kind: Option<GrantKind>,
    removed: Option<usize>,
    message_id: Option<[u8; 16]>,
    action_id: Option<[u8; 16]>,
    count: Option<u64>,
    dropped: Option<Vec<Dropped>>,
    drop: Option<DropReason>,
    transfer_name: Option<Vec<u8>>,
    transfer_length: Option<u64>,
    transfer_digest: Option<[u8; 32]>,
    screen_bytes: Option<u32>,
    screen_every: Option<u32>,
    tool_name: Option<Vec<u8>>,
    spoken: Option<u8>,
    theirs: Option<u8>,
    file_name: Option<Vec<u8>>,
    file_to: Option<Vec<u8>>,
    offset: Option<u64>,
    folder: Option<FolderName>,
}

impl Fields {
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per field tag: the act field table is read in one place"
    )]
    fn decode(body: &[u8]) -> Result<Self, String> {
        let mut fields = Self::default();
        let mut seen = tlv::Seen::default();
        for field in tlv::Fields::new(body) {
            let (tag, body) = field.map_err(field_error)?;
            // Every act field is written at most once, so a repeat is not a later value that
            // wins.
            if !seen.first(tag) {
                return Err(field_detail(tag, "appears twice"));
            }
            match tag {
                field_tag::PEER => fields.peer = Some(read_peer(tag, body)?),
                field_tag::ASSISTANT => fields.assistant = Some(read_label(tag, body)?),
                field_tag::CAPABILITY => {
                    let byte = one_byte(tag, body)?;
                    fields.capability = Some(Capability::from_byte(byte).ok_or_else(|| {
                        field_detail(
                            tag,
                            &format!("is {byte}, which is not one this build knows"),
                        )
                    })?);
                }
                field_tag::ISSUER => {
                    let (&kind, rest) = body
                        .split_first()
                        .ok_or_else(|| field_detail(tag, "is empty"))?;
                    fields.issuer = Some(match kind {
                        1 => Issuer::Default,
                        2 => Issuer::Person(PersonName::from_label(read_label(tag, rest)?)),
                        other => {
                            return Err(field_detail(tag, &format!("has kind {other}")));
                        }
                    });
                }
                field_tag::EXPIRY => fields.expiry = Some(read_moment(tag, body)?),
                field_tag::PERSON => {
                    fields.person = Some(PersonName::from_label(read_label(tag, body)?));
                }
                field_tag::AT => fields.at = Some(read_moment(tag, body)?),
                field_tag::STEP => {
                    let byte = one_byte(tag, body)?;
                    fields.step = Some(
                        Step::from_byte(byte)
                            .ok_or_else(|| field_detail(tag, &format!("is {byte}")))?,
                    );
                }
                field_tag::REASON => {
                    fields.reason = Some(one_byte(tag, body)?);
                }
                field_tag::DETAIL => {
                    fields.detail = Some(
                        std::str::from_utf8(body)
                            .map_err(|_| field_detail(tag, "is not UTF-8"))?
                            .to_owned(),
                    );
                }
                field_tag::KIND => {
                    fields.kind = Some(match one_byte(tag, body)? {
                        1 => GrantKind::Created,
                        2 => GrantKind::Widened,
                        3 => GrantKind::Restored,
                        4 => GrantKind::AlreadyHeld,
                        other => return Err(field_detail(tag, &format!("is {other}"))),
                    });
                }
                field_tag::REMOVED => {
                    fields.removed = Some(read_u32(tag, body)? as usize);
                }
                field_tag::MESSAGE_ID => {
                    fields.message_id = Some(tlv::id_of(tag, body).map_err(field_error)?);
                }
                field_tag::ACTION_ID => {
                    fields.action_id = Some(tlv::id_of(tag, body).map_err(field_error)?);
                }
                field_tag::COUNT => {
                    fields.count = Some(tlv::u64_of(tag, body).map_err(field_error)?);
                }
                field_tag::DROPPED => {
                    fields.dropped = Some(read_dropped(tag, body)?);
                }
                field_tag::DROP => {
                    fields.drop = Some(read_drop_reason(tag, body)?);
                }
                field_tag::TRANSFER_NAME => fields.transfer_name = Some(body.to_vec()),
                field_tag::TRANSFER_LENGTH => {
                    fields.transfer_length = Some(tlv::u64_of(tag, body).map_err(field_error)?);
                }
                field_tag::TRANSFER_DIGEST => {
                    fields.transfer_digest = Some(
                        body.try_into()
                            .map_err(|_| field_detail(tag, "is not a 32-byte digest"))?,
                    );
                }
                field_tag::SCREEN_BYTES => fields.screen_bytes = Some(read_u32(tag, body)?),
                field_tag::SCREEN_EVERY => fields.screen_every = Some(read_u32(tag, body)?),
                field_tag::TOOL_NAME => fields.tool_name = Some(body.to_vec()),
                field_tag::SPOKEN => fields.spoken = Some(one_byte(tag, body)?),
                field_tag::THEIRS => fields.theirs = Some(one_byte(tag, body)?),
                field_tag::FILE_NAME => fields.file_name = Some(body.to_vec()),
                field_tag::FILE_TO => fields.file_to = Some(body.to_vec()),
                field_tag::FOLDER => {
                    let text =
                        std::str::from_utf8(body).map_err(|_| field_detail(tag, "is not UTF-8"))?;
                    fields.folder = Some(
                        FolderName::new(text)
                            .map_err(|error| field_detail(tag, &error.to_string()))?,
                    );
                }
                field_tag::OFFSET => {
                    fields.offset = Some(tlv::u64_of(tag, body).map_err(field_error)?);
                }
                _ => return Err(field_detail(tag, "is not a field this build reads")),
            }
        }
        Ok(fields)
    }

    fn pair(&self) -> Result<Pair, String> {
        let peer = act_named(self.peer, "machine")?;
        let assistant = act_named(self.assistant.clone(), "assistant")?;
        Ok(Pair::from_parts(peer, assistant))
    }

    fn capability(&self) -> Result<Capability, String> {
        act_named(self.capability, "capability")
    }

    fn person(&self) -> Result<PersonName, String> {
        act_named(self.person.clone(), "person")
    }

    fn at(&self) -> Result<Timestamp, String> {
        act_named(self.at, "moment")
    }
}

fn field_detail(tag: u8, detail: &str) -> String {
    format!("act field {tag:#04x} {detail}")
}

fn field_error(error: tlv::FieldError) -> String {
    field_detail(error.tag, error.detail)
}

fn one_byte(tag: u8, body: &[u8]) -> Result<u8, String> {
    tlv::one_byte(body).ok_or_else(|| field_detail(tag, "is not one byte"))
}

fn read_peer(tag: u8, body: &[u8]) -> Result<Fingerprint, String> {
    let bytes: [u8; crate::identity::FINGERPRINT_LEN] = body
        .try_into()
        .map_err(|_| field_detail(tag, "is not a 32-byte name"))?;
    Ok(Fingerprint::from_digest(bytes))
}

fn read_label(tag: u8, body: &[u8]) -> Result<Label, String> {
    Label::decode_whole(body).map_err(|detail| field_detail(tag, &detail))
}

fn read_moment(tag: u8, body: &[u8]) -> Result<Timestamp, String> {
    Ok(Timestamp::from_unix_seconds(
        tlv::u64_of(tag, body).map_err(field_error)?,
    ))
}

fn read_u32(tag: u8, body: &[u8]) -> Result<u32, String> {
    tlv::u32_of(tag, body).map_err(field_error)
}

/// A `DROPPED` field: 24-byte records of a count and an identifier.
fn read_dropped(tag: u8, body: &[u8]) -> Result<Vec<Dropped>, String> {
    let (chunks, rest) = body.as_chunks::<24>();
    if !rest.is_empty() {
        return Err(field_detail(tag, "is not 24-byte records"));
    }
    let mut dropped = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let (count, id) = chunk.split_at(8);
        dropped.push(Dropped {
            count: u64::from_be_bytes(count.try_into().expect("a 24-byte chunk")),
            id: id.try_into().expect("a 24-byte chunk"),
        });
    }
    Ok(dropped)
}

fn read_drop_reason(tag: u8, body: &[u8]) -> Result<DropReason, String> {
    match one_byte(tag, body)? {
        1 => Ok(DropReason::Expired),
        2 => Ok(DropReason::TrustWithdrawn),
        other => Err(field_detail(tag, &format!("is {other}"))),
    }
}

fn encode_entry(entry: &Entry) -> Result<Vec<u8>, String> {
    let mut body = Vec::with_capacity(48);
    put_field(
        &mut body,
        entry_tag::AT,
        &entry.at.unix_seconds().to_be_bytes(),
    )?;
    put_field(&mut body, entry_tag::ACT, &encode_act(&entry.act)?)?;
    Ok(body)
}

#[expect(
    clippy::too_many_lines,
    reason = "one arm per act: the act table is read in one place"
)]
fn encode_act(act: &Act) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::with_capacity(40);
    match act {
        Act::Granted {
            pair,
            capability,
            issuer,
            expires_at,
            kind,
        } => {
            bytes.push(code::GRANTED);
            put_granted(&mut bytes, pair, *capability, issuer, *expires_at, *kind)?;
        }
        Act::Refused {
            pair,
            capability,
            refusal,
            folder,
        } => {
            bytes.push(code::REFUSED);
            put_refusal(&mut bytes, pair, *capability, refusal)?;
            if let Some(folder) = folder {
                put_folder_name(&mut bytes, folder)?;
            }
        }
        Act::ListingRefused {
            pair,
            capability,
            refusal,
        } => {
            bytes.push(code::LISTING_REFUSED);
            put_refusal(&mut bytes, pair, *capability, refusal)?;
        }
        Act::Ended { pair, capability } => {
            bytes.push(code::ENDED);
            put_capability(&mut bytes, pair, *capability)?;
        }
        Act::Withdrawn {
            pair,
            capability,
            by,
        } => {
            bytes.push(code::WITHDRAWN);
            put_capability(&mut bytes, pair, *capability)?;
            put_person(&mut bytes, by)?;
        }
        Act::TrustWithdrawn { peer, by, rights } => {
            bytes.push(code::TRUST_WITHDRAWN);
            put_field(&mut bytes, field_tag::PEER, peer.as_bytes())?;
            put_person(&mut bytes, by)?;
            let removed = u32::try_from(*rights).unwrap_or(u32::MAX);
            put_field(&mut bytes, field_tag::REMOVED, &removed.to_be_bytes())?;
        }
        Act::TrustRestored { peer, by } => {
            bytes.push(code::TRUST_RESTORED);
            put_field(&mut bytes, field_tag::PEER, peer.as_bytes())?;
            put_person(&mut bytes, by)?;
        }
        Act::AttemptLockCleared { peer, by } => {
            bytes.push(code::ATTEMPT_LOCK_CLEARED);
            put_field(&mut bytes, field_tag::PEER, peer.as_bytes())?;
            put_person(&mut bytes, by)?;
        }
        Act::MessageRefused {
            peer,
            id,
            count,
            reason,
        } => {
            bytes.push(code::MESSAGE_REFUSED);
            put_message_refused(&mut bytes, peer, id, *count, *reason)?;
        }
        Act::MessagesDropped {
            peer,
            dropped,
            reason,
        } => {
            bytes.push(code::MESSAGES_DROPPED);
            put_messages_dropped(&mut bytes, peer, dropped, *reason)?;
        }
        Act::ActionExecuted {
            pair,
            capability,
            id,
            issuer,
            expires_at,
        } => {
            bytes.push(code::ACTION_EXECUTED);
            put_action_executed(&mut bytes, pair, *capability, None, id, issuer, *expires_at)?;
        }
        Act::ToolExecuted {
            pair,
            capability,
            name,
            id,
            issuer,
            expires_at,
        } => {
            bytes.push(code::TOOL_EXECUTED);
            put_action_executed(
                &mut bytes,
                pair,
                *capability,
                Some(name),
                id,
                issuer,
                *expires_at,
            )?;
        }
        Act::TransferAllowed {
            pair,
            capability,
            name,
            length,
            digest,
            issuer,
            expires_at,
        } => {
            bytes.push(code::TRANSFER_ALLOWED);
            put_transfer_allowed(
                &mut bytes,
                pair,
                *capability,
                (name, *length, digest),
                issuer,
                *expires_at,
            )?;
        }
        Act::ScreenAllowed {
            pair,
            capability,
            bytes: frame_bytes,
            every,
            issuer,
            expires_at,
        } => {
            bytes.push(code::SCREEN_ALLOWED);
            put_screen_allowed(
                &mut bytes,
                pair,
                *capability,
                (*frame_bytes, *every),
                issuer,
                *expires_at,
            )?;
        }
        Act::ScreenStopped { pair, by } => {
            bytes.push(code::SCREEN_STOPPED);
            put_pair(&mut bytes, pair)?;
            put_person(&mut bytes, by)?;
        }
        Act::VersionRefused {
            peer,
            spoken,
            theirs,
        } => {
            bytes.push(code::VERSION_REFUSED);
            put_field(&mut bytes, field_tag::PEER, peer.as_bytes())?;
            put_field(&mut bytes, field_tag::SPOKEN, &[*spoken])?;
            put_field(&mut bytes, field_tag::THEIRS, &[*theirs])?;
        }
        Act::StreamOpened {
            pair,
            capability,
            issuer,
            expires_at,
        } => {
            bytes.push(code::STREAM_OPENED);
            put_allowed(&mut bytes, pair, *capability, issuer, *expires_at)?;
        }
        Act::FolderListed {
            pair,
            capability,
            folder,
            count,
            issuer,
            expires_at,
        } => {
            bytes.push(code::FOLDER_LISTED);
            put_allowed(&mut bytes, pair, *capability, issuer, *expires_at)?;
            if let Some(folder) = folder {
                put_folder_name(&mut bytes, folder)?;
            }
            put_field(&mut bytes, field_tag::COUNT, &count.to_be_bytes())?;
        }
        Act::FileRead {
            pair,
            capability,
            folder,
            name,
            offset,
            length,
            issuer,
            expires_at,
        } => {
            bytes.push(code::FILE_READ);
            put_allowed(&mut bytes, pair, *capability, issuer, *expires_at)?;
            put_folder_name(&mut bytes, folder)?;
            put_field(&mut bytes, field_tag::FILE_NAME, name)?;
            put_field(&mut bytes, field_tag::OFFSET, &offset.to_be_bytes())?;
            put_field(
                &mut bytes,
                field_tag::TRANSFER_LENGTH,
                &length.to_be_bytes(),
            )?;
        }
        Act::FileFetched {
            pair,
            capability,
            folder,
            name,
            length,
            digest,
            issuer,
            expires_at,
        } => {
            bytes.push(code::FILE_FETCHED);
            put_allowed(&mut bytes, pair, *capability, issuer, *expires_at)?;
            put_folder_name(&mut bytes, folder)?;
            put_folder_file(&mut bytes, name, *length, digest)?;
        }
        Act::FileWritten {
            pair,
            capability,
            folder,
            name,
            length,
            digest,
            issuer,
            expires_at,
        } => {
            bytes.push(code::FILE_WRITTEN);
            put_allowed(&mut bytes, pair, *capability, issuer, *expires_at)?;
            put_folder_name(&mut bytes, folder)?;
            put_folder_file(&mut bytes, name, *length, digest)?;
        }
        Act::FileReplaced {
            pair,
            capability,
            folder,
            name,
            length,
            digest,
            issuer,
            expires_at,
        } => {
            bytes.push(code::FILE_REPLACED);
            put_allowed(&mut bytes, pair, *capability, issuer, *expires_at)?;
            put_folder_name(&mut bytes, folder)?;
            put_folder_file(&mut bytes, name, *length, digest)?;
        }
        Act::FileDeleted {
            pair,
            capability,
            folder,
            name,
            issuer,
            expires_at,
        } => {
            bytes.push(code::FILE_DELETED);
            put_allowed(&mut bytes, pair, *capability, issuer, *expires_at)?;
            put_folder_name(&mut bytes, folder)?;
            put_field(&mut bytes, field_tag::FILE_NAME, name)?;
        }
        Act::FileRenamed {
            pair,
            capability,
            folder,
            name,
            to,
            issuer,
            expires_at,
        } => {
            bytes.push(code::FILE_RENAMED);
            put_allowed(&mut bytes, pair, *capability, issuer, *expires_at)?;
            put_folder_name(&mut bytes, folder)?;
            put_field(&mut bytes, field_tag::FILE_NAME, name)?;
            put_field(&mut bytes, field_tag::FILE_TO, to)?;
        }
        Act::FolderWatched {
            pair,
            capability,
            folder,
            issuer,
            expires_at,
        } => {
            bytes.push(code::FOLDER_WATCHED);
            put_allowed(&mut bytes, pair, *capability, issuer, *expires_at)?;
            put_folder_name(&mut bytes, folder)?;
        }
    }
    Ok(bytes)
}

fn put_folder_name(act: &mut Vec<u8>, folder: &FolderName) -> Result<(), String> {
    put_field(act, field_tag::FOLDER, folder.as_bytes())
}

fn put_allowed(
    act: &mut Vec<u8>,
    pair: &Pair,
    capability: Capability,
    issuer: &Issuer,
    expires_at: Option<Timestamp>,
) -> Result<(), String> {
    put_capability(act, pair, capability)?;
    put_issuer(act, issuer)?;
    put_expiry(act, expires_at)
}

fn put_expiry(act: &mut Vec<u8>, expires_at: Option<Timestamp>) -> Result<(), String> {
    if let Some(expires_at) = expires_at {
        put_field(
            act,
            field_tag::EXPIRY,
            &expires_at.unix_seconds().to_be_bytes(),
        )?;
    }
    Ok(())
}

fn put_folder_file(
    act: &mut Vec<u8>,
    name: &[u8],
    length: u64,
    digest: &[u8; 32],
) -> Result<(), String> {
    put_field(act, field_tag::FILE_NAME, name)?;
    put_field(act, field_tag::TRANSFER_LENGTH, &length.to_be_bytes())?;
    put_field(act, field_tag::TRANSFER_DIGEST, digest)
}

fn put_screen_allowed(
    act: &mut Vec<u8>,
    pair: &Pair,
    capability: Capability,
    applied: (u32, Duration),
    issuer: &Issuer,
    expires_at: Option<Timestamp>,
) -> Result<(), String> {
    let (bytes, every) = applied;
    put_capability(act, pair, capability)?;
    put_field(act, field_tag::SCREEN_BYTES, &bytes.to_be_bytes())?;
    let every = u32::try_from(every.as_millis()).map_err(|_| "a view's pace is bounded")?;
    put_field(act, field_tag::SCREEN_EVERY, &every.to_be_bytes())?;
    put_issuer(act, issuer)?;
    put_expiry(act, expires_at)
}

fn put_granted(
    act: &mut Vec<u8>,
    pair: &Pair,
    capability: Capability,
    issuer: &Issuer,
    expires_at: Option<Timestamp>,
    kind: GrantKind,
) -> Result<(), String> {
    // Granted shares the allowed prefix (capability, issuer, expiry) before its kind.
    put_allowed(act, pair, capability, issuer, expires_at)?;
    put_field(act, field_tag::KIND, &[grant_kind_byte(kind)])
}

fn put_action_executed(
    act: &mut Vec<u8>,
    pair: &Pair,
    capability: Capability,
    tool: Option<&[u8]>,
    id: &[u8; 16],
    issuer: &Issuer,
    expires_at: Option<Timestamp>,
) -> Result<(), String> {
    put_capability(act, pair, capability)?;
    put_field(act, field_tag::ACTION_ID, id)?;
    if let Some(name) = tool {
        put_field(act, field_tag::TOOL_NAME, name)?;
    }
    put_issuer(act, issuer)?;
    put_expiry(act, expires_at)
}

fn put_transfer_allowed(
    act: &mut Vec<u8>,
    pair: &Pair,
    capability: Capability,
    transfer: (&[u8], u64, &[u8; 32]),
    issuer: &Issuer,
    expires_at: Option<Timestamp>,
) -> Result<(), String> {
    let (name, length, digest) = transfer;
    put_capability(act, pair, capability)?;
    put_field(act, field_tag::TRANSFER_NAME, name)?;
    put_field(act, field_tag::TRANSFER_LENGTH, &length.to_be_bytes())?;
    put_field(act, field_tag::TRANSFER_DIGEST, digest)?;
    put_issuer(act, issuer)?;
    put_expiry(act, expires_at)
}

fn put_message_refused(
    act: &mut Vec<u8>,
    peer: &Fingerprint,
    id: &[u8; 16],
    count: u64,
    reason: RefusedReason,
) -> Result<(), String> {
    put_field(act, field_tag::PEER, peer.as_bytes())?;
    put_field(act, field_tag::MESSAGE_ID, id)?;
    put_field(act, field_tag::COUNT, &count.to_be_bytes())?;
    put_field(act, field_tag::REASON, &[refused_reason_byte(reason)])
}

fn put_messages_dropped(
    act: &mut Vec<u8>,
    peer: &Fingerprint,
    dropped: &[Dropped],
    reason: DropReason,
) -> Result<(), String> {
    put_field(act, field_tag::PEER, peer.as_bytes())?;
    put_dropped(act, dropped)?;
    put_field(act, field_tag::DROP, &[drop_reason_byte(reason)])
}

fn put_dropped(act: &mut Vec<u8>, dropped: &[Dropped]) -> Result<(), String> {
    let mut body = Vec::with_capacity(dropped.len() * 24);
    for one in dropped {
        body.extend_from_slice(&one.count.to_be_bytes());
        body.extend_from_slice(&one.id);
    }
    put_field(act, field_tag::DROPPED, &body)
}

fn put_refusal(
    act: &mut Vec<u8>,
    pair: &Pair,
    capability: Capability,
    refusal: &Refusal,
) -> Result<(), String> {
    put_capability(act, pair, capability)?;
    put_field(act, field_tag::STEP, &[refusal.wire_step().as_byte()])?;
    let reason = match refusal {
        Refusal::NotAuthenticated => refusal_code::NOT_AUTHENTICATED,
        Refusal::NotPaired => refusal_code::NOT_PAIRED,
        Refusal::Closed => refusal_code::CLOSED,
        Refusal::TrustWithdrawn => refusal_code::TRUST_WITHDRAWN,
        // No live decision records this: the arm keeps the mapping total, beside the code
        // that reads it back.
        Refusal::RecordUnusable { .. } => refusal_code::RECORD_UNUSABLE,
        Refusal::NoRight { .. } => refusal_code::NO_RIGHT,
        Refusal::RightWithdrawn { .. } => refusal_code::RIGHT_WITHDRAWN,
        Refusal::RightEnded { .. } => refusal_code::RIGHT_ENDED,
        Refusal::Floor { .. } => refusal_code::FLOOR,
        Refusal::NotSupplied { .. } => refusal_code::NOT_SUPPLIED,
        Refusal::FloorBroken => refusal_code::FLOOR_BROKEN,
        Refusal::UnknownFolder => refusal_code::UNKNOWN_FOLDER,
        Refusal::Product => refusal_code::PRODUCT,
        _ => return Err("a connection reason is not a rights refusal".to_owned()),
    };
    put_field(act, field_tag::REASON, &[reason])?;
    match refusal {
        Refusal::RightWithdrawn { at } | Refusal::RightEnded { at } => {
            put_field(act, field_tag::AT, &at.unix_seconds().to_be_bytes())?;
        }
        Refusal::Floor { reason } => {
            put_field(act, field_tag::DETAIL, detail_bytes(reason))?;
        }
        _ => {}
    }
    Ok(())
}

fn detail_bytes(reason: &str) -> &[u8] {
    if reason.len() <= MAX_DETAIL_BYTES {
        return reason.as_bytes();
    }
    let mut end = MAX_DETAIL_BYTES;
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    &reason.as_bytes()[..end]
}

fn put_pair(bytes: &mut Vec<u8>, pair: &Pair) -> Result<(), String> {
    put_field(bytes, field_tag::PEER, pair.peer().as_bytes())?;
    let mut label = Vec::new();
    pair.assistant().encode_into(&mut label);
    put_field(bytes, field_tag::ASSISTANT, &label)
}

fn put_capability(bytes: &mut Vec<u8>, pair: &Pair, capability: Capability) -> Result<(), String> {
    put_pair(bytes, pair)?;
    put_field(bytes, field_tag::CAPABILITY, &[capability.as_byte()])
}

fn put_person(bytes: &mut Vec<u8>, person: &PersonName) -> Result<(), String> {
    let mut label = Vec::new();
    person.label().encode_into(&mut label);
    put_field(bytes, field_tag::PERSON, &label)
}

fn put_issuer(bytes: &mut Vec<u8>, issuer: &Issuer) -> Result<(), String> {
    let mut body = Vec::new();
    match issuer {
        Issuer::Default => body.push(1),
        Issuer::Person(person) => {
            body.push(2);
            person.label().encode_into(&mut body);
        }
    }
    put_field(bytes, field_tag::ISSUER, &body)
}

const fn grant_kind_byte(kind: GrantKind) -> u8 {
    match kind {
        GrantKind::Created => 1,
        GrantKind::Widened => 2,
        GrantKind::Restored => 3,
        GrantKind::AlreadyHeld => 4,
    }
}

const fn drop_reason_byte(reason: DropReason) -> u8 {
    match reason {
        DropReason::Expired => 1,
        DropReason::TrustWithdrawn => 2,
    }
}

const fn refused_reason_byte(reason: RefusedReason) -> u8 {
    match reason {
        RefusedReason::Rights => 1,
        RefusedReason::Unreadable => 2,
        RefusedReason::Product => 3,
    }
}

fn decode_entry(body: &[u8]) -> Result<Entry, String> {
    let mut seen = tlv::Seen::default();
    let mut at = None;
    let mut act = None;
    for field in tlv::Fields::new(body) {
        let (tag, body) =
            field.map_err(|error| format!("entry field {:#04x} {}", error.tag, error.detail))?;
        if !seen.first(tag) {
            return Err(format!("entry field {tag:#04x} appears twice"));
        }
        match tag {
            entry_tag::AT => at = Some(read_moment(tag, body)?),
            entry_tag::ACT => act = Some(decode_act(body)?),
            _ => {
                return Err(format!(
                    "entry field {tag:#04x} is not a field this build reads"
                ));
            }
        }
    }
    Ok(Entry {
        at: at.ok_or("the entry names no moment")?,
        act: act.ok_or("the entry names no act")?,
    })
}

fn act_named<T>(value: Option<T>, what: &str) -> Result<T, String> {
    value.ok_or_else(|| format!("the act names no {what}"))
}

fn decode_act(body: &[u8]) -> Result<Act, String> {
    let (&code, fields) = act_named(body.split_first(), "code")?;
    // A code this build knows but whose fields it cannot read is refused, never guessed and
    // never dropped.
    decode_known_act(code, fields)
}

#[expect(
    clippy::too_many_lines,
    reason = "one arm per act: the act table is read in one place"
)]
fn decode_known_act(code: u8, fields: &[u8]) -> Result<Act, String> {
    let fields = Fields::decode(fields)?;
    match code {
        code::GRANTED => Ok(Act::Granted {
            pair: fields.pair()?,
            capability: fields.capability()?,
            issuer: act_named(fields.issuer.clone(), "issuer")?,
            expires_at: fields.expiry,
            kind: act_named(fields.kind, "kind")?,
        }),
        code::REFUSED => Ok(Act::Refused {
            pair: fields.pair()?,
            capability: fields.capability()?,
            refusal: refusal_of(&fields)?,
            folder: fields.folder.clone(),
        }),
        code::LISTING_REFUSED => Ok(Act::ListingRefused {
            pair: fields.pair()?,
            capability: fields.capability()?,
            refusal: refusal_of(&fields)?,
        }),
        code::ENDED => Ok(Act::Ended {
            pair: fields.pair()?,
            capability: fields.capability()?,
        }),
        code::WITHDRAWN => Ok(Act::Withdrawn {
            pair: fields.pair()?,
            capability: fields.capability()?,
            by: fields.person()?,
        }),
        code::TRUST_WITHDRAWN => Ok(Act::TrustWithdrawn {
            peer: act_named(fields.peer, "machine")?,
            by: fields.person()?,
            rights: act_named(fields.removed, "count")?,
        }),
        code::TRUST_RESTORED => Ok(Act::TrustRestored {
            peer: act_named(fields.peer, "machine")?,
            by: fields.person()?,
        }),
        code::ATTEMPT_LOCK_CLEARED => Ok(Act::AttemptLockCleared {
            peer: act_named(fields.peer, "machine")?,
            by: fields.person()?,
        }),
        code::MESSAGE_REFUSED => Ok(Act::MessageRefused {
            peer: act_named(fields.peer, "machine")?,
            id: act_named(fields.message_id, "message")?,
            count: act_named(fields.count, "count")?,
            reason: match act_named(fields.reason, "reason")? {
                1 => RefusedReason::Rights,
                2 => RefusedReason::Unreadable,
                3 => RefusedReason::Product,
                other => return Err(format!("a refused message has reason {other}")),
            },
        }),
        code::MESSAGES_DROPPED => Ok(Act::MessagesDropped {
            peer: act_named(fields.peer, "machine")?,
            dropped: act_named(fields.dropped.clone(), "messages")?,
            reason: act_named(fields.drop, "reason")?,
        }),
        code::ACTION_EXECUTED => Ok(Act::ActionExecuted {
            pair: fields.pair()?,
            capability: fields.capability()?,
            id: act_named(fields.action_id, "action")?,
            issuer: act_named(fields.issuer.clone(), "issuer")?,
            expires_at: fields.expiry,
        }),
        code::TOOL_EXECUTED => Ok(Act::ToolExecuted {
            pair: fields.pair()?,
            capability: fields.capability()?,
            name: act_named(fields.tool_name.clone(), "tool")?,
            id: act_named(fields.action_id, "action")?,
            issuer: act_named(fields.issuer.clone(), "issuer")?,
            expires_at: fields.expiry,
        }),
        code::TRANSFER_ALLOWED => Ok(Act::TransferAllowed {
            pair: fields.pair()?,
            capability: fields.capability()?,
            name: act_named(fields.transfer_name.clone(), "name")?,
            length: act_named(fields.transfer_length, "length")?,
            digest: act_named(fields.transfer_digest, "digest")?,
            issuer: act_named(fields.issuer.clone(), "issuer")?,
            expires_at: fields.expiry,
        }),
        code::SCREEN_ALLOWED => Ok(Act::ScreenAllowed {
            pair: fields.pair()?,
            capability: fields.capability()?,
            bytes: act_named(fields.screen_bytes, "size")?,
            every: Duration::from_millis(u64::from(act_named(fields.screen_every, "pace")?)),
            issuer: act_named(fields.issuer.clone(), "issuer")?,
            expires_at: fields.expiry,
        }),
        code::SCREEN_STOPPED => Ok(Act::ScreenStopped {
            pair: fields.pair()?,
            by: fields.person()?,
        }),
        code::VERSION_REFUSED => Ok(Act::VersionRefused {
            peer: act_named(fields.peer, "machine")?,
            spoken: act_named(fields.spoken, "spoken version")?,
            theirs: act_named(fields.theirs, "peer version")?,
        }),
        code::STREAM_OPENED => Ok(Act::StreamOpened {
            pair: fields.pair()?,
            capability: fields.capability()?,
            issuer: act_named(fields.issuer.clone(), "issuer")?,
            expires_at: fields.expiry,
        }),
        code::FOLDER_LISTED => Ok(Act::FolderListed {
            pair: fields.pair()?,
            capability: fields.capability()?,
            folder: fields.folder.clone(),
            count: act_named(fields.count, "count")?,
            issuer: act_named(fields.issuer.clone(), "issuer")?,
            expires_at: fields.expiry,
        }),
        code::FILE_READ => Ok(Act::FileRead {
            pair: fields.pair()?,
            capability: fields.capability()?,
            folder: act_named(fields.folder.clone(), "folder")?,
            name: act_named(fields.file_name.clone(), "file name")?,
            offset: act_named(fields.offset, "offset")?,
            length: act_named(fields.transfer_length, "length")?,
            issuer: act_named(fields.issuer.clone(), "issuer")?,
            expires_at: fields.expiry,
        }),
        code::FILE_FETCHED => Ok(Act::FileFetched {
            pair: fields.pair()?,
            capability: fields.capability()?,
            folder: act_named(fields.folder.clone(), "folder")?,
            name: act_named(fields.file_name.clone(), "file name")?,
            length: act_named(fields.transfer_length, "length")?,
            digest: act_named(fields.transfer_digest, "digest")?,
            issuer: act_named(fields.issuer.clone(), "issuer")?,
            expires_at: fields.expiry,
        }),
        code::FILE_WRITTEN => Ok(Act::FileWritten {
            pair: fields.pair()?,
            capability: fields.capability()?,
            folder: act_named(fields.folder.clone(), "folder")?,
            name: act_named(fields.file_name.clone(), "file name")?,
            length: act_named(fields.transfer_length, "length")?,
            digest: act_named(fields.transfer_digest, "digest")?,
            issuer: act_named(fields.issuer.clone(), "issuer")?,
            expires_at: fields.expiry,
        }),
        code::FILE_REPLACED => Ok(Act::FileReplaced {
            pair: fields.pair()?,
            capability: fields.capability()?,
            folder: act_named(fields.folder.clone(), "folder")?,
            name: act_named(fields.file_name.clone(), "file name")?,
            length: act_named(fields.transfer_length, "length")?,
            digest: act_named(fields.transfer_digest, "digest")?,
            issuer: act_named(fields.issuer.clone(), "issuer")?,
            expires_at: fields.expiry,
        }),
        code::FILE_DELETED => Ok(Act::FileDeleted {
            pair: fields.pair()?,
            capability: fields.capability()?,
            folder: act_named(fields.folder.clone(), "folder")?,
            name: act_named(fields.file_name.clone(), "file name")?,
            issuer: act_named(fields.issuer.clone(), "issuer")?,
            expires_at: fields.expiry,
        }),
        code::FILE_RENAMED => Ok(Act::FileRenamed {
            pair: fields.pair()?,
            capability: fields.capability()?,
            folder: act_named(fields.folder.clone(), "folder")?,
            name: act_named(fields.file_name.clone(), "file name")?,
            to: act_named(fields.file_to.clone(), "file target")?,
            issuer: act_named(fields.issuer.clone(), "issuer")?,
            expires_at: fields.expiry,
        }),
        code::FOLDER_WATCHED => Ok(Act::FolderWatched {
            pair: fields.pair()?,
            capability: fields.capability()?,
            folder: act_named(fields.folder.clone(), "folder")?,
            issuer: act_named(fields.issuer.clone(), "issuer")?,
            expires_at: fields.expiry,
        }),
        _ => Err(format!(
            "the act code is {code}, which this build does not write"
        )),
    }
}

fn refusal_of(fields: &Fields) -> Result<Refusal, String> {
    let step = fields.step.ok_or("the refusal names no step")?;
    let reason = fields.reason.ok_or("the refusal names no reason")?;
    match (step, reason) {
        (Step::Authenticate, refusal_code::NOT_AUTHENTICATED) => Ok(Refusal::NotAuthenticated),
        (Step::Authenticate, refusal_code::NOT_PAIRED) => Ok(Refusal::NotPaired),
        (Step::Authenticate, refusal_code::CLOSED) => Ok(Refusal::Closed),
        (Step::Authenticate, refusal_code::TRUST_WITHDRAWN) => Ok(Refusal::TrustWithdrawn),
        // The log records the act, not the record's words: the detail is not stored, so a
        // refusal read back names the fact with an empty detail.
        (Step::Authenticate, refusal_code::RECORD_UNUSABLE) => Ok(Refusal::RecordUnusable {
            detail: String::new(),
        }),
        (Step::Right, refusal_code::NO_RIGHT) => Ok(Refusal::NoRight {
            capability: fields.capability()?,
        }),
        (Step::Right, refusal_code::RIGHT_WITHDRAWN) => {
            Ok(Refusal::RightWithdrawn { at: fields.at()? })
        }
        (Step::Right, refusal_code::RIGHT_ENDED) => Ok(Refusal::RightEnded { at: fields.at()? }),
        (Step::Floor, refusal_code::FLOOR) => Ok(Refusal::Floor {
            reason: fields.detail.clone().unwrap_or_default(),
        }),
        (Step::Floor, refusal_code::NOT_SUPPLIED) => Ok(Refusal::NotSupplied {
            capability: fields.capability()?,
        }),
        (Step::Floor, refusal_code::FLOOR_BROKEN) => Ok(Refusal::FloorBroken),
        (Step::Folder, refusal_code::UNKNOWN_FOLDER) => Ok(Refusal::UnknownFolder),
        (Step::Product, refusal_code::PRODUCT) => Ok(Refusal::Product),
        (step, reason) => Err(format!(
            "the refusal's step {step:?} and reason {reason} do not go together"
        )),
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum AuditError {
    RootMissing {
        path: PathBuf,
    },
    Unreadable {
        path: PathBuf,
        source: io::Error,
    },
    Insecure {
        path: PathBuf,
        reason: Insecurity,
    },
    Malformed {
        path: PathBuf,
        detail: String,
    },
    /// The log was written by another build: refused by version, naming both, and never rewritten.
    Version {
        path: PathBuf,
        found: u8,
    },
    /// The entry itself cannot be encoded: a fault of the row, not of the log's file.
    Unencodable {
        path: PathBuf,
        detail: String,
    },
    Io {
        path: PathBuf,
        source: io::Error,
    },
    /// An encoded entry over `MAX_ENTRY_BYTES`, with `cap` naming that bound. This build's own
    /// writes fit: every part's budget holds one whole entry, and a `MessagesDropped` row is
    /// chunked to the records that fit. It remains for an entry whose fixed parts or a crafted
    /// input exceed the budget.
    TooLarge {
        path: PathBuf,
        bytes: u64,
        cap: u64,
    },
    /// The log file is longer than the read cap (`MAX_FILE_BYTES + MAX_ENTRY_BYTES + 4`).
    LogTooLarge {
        path: PathBuf,
        bytes: u64,
        cap: u64,
    },
}

impl AuditError {
    /// Whether this is a fault of the audit's own files rather than a fault of the moment or a
    /// write: such a fault is isolated to the audit and reported for that file alone. A wrong
    /// version is isolated the same way; an entry over its own bound is not a file fault.
    #[must_use]
    pub(crate) const fn is_file_fault(&self) -> bool {
        match self {
            Self::Malformed { .. }
            | Self::Version { .. }
            | Self::Unreadable { .. }
            | Self::Insecure { .. }
            | Self::LogTooLarge { .. } => true,
            Self::RootMissing { .. }
            | Self::Unencodable { .. }
            | Self::Io { .. }
            | Self::TooLarge { .. } => false,
        }
    }

    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::RootMissing { .. }
            | Self::Malformed { .. }
            | Self::Version { .. }
            | Self::Unencodable { .. }
            | Self::TooLarge { .. }
            | Self::LogTooLarge { .. } => Retry::Never,
            Self::Unreadable { source, .. } | Self::Io { source, .. } => io_retry(source),
            Self::Insecure { reason, .. } => reason.retry(),
        }
    }

    /// The name and the rule are `RecordError::deferrable`'s: what this machine could not reach
    /// this instant is retried, and a state somebody must change is not. An access list the
    /// platform refused to read is the one `Insecure` that is a fault of the moment.
    #[must_use]
    pub(crate) fn deferrable(&self) -> bool {
        match self {
            Self::Unreadable { .. } | Self::Io { .. } => true,
            Self::Insecure { reason, .. } => !reason.person_can_help(),
            Self::RootMissing { .. }
            | Self::Malformed { .. }
            | Self::Version { .. }
            | Self::Unencodable { .. }
            | Self::TooLarge { .. }
            | Self::LogTooLarge { .. } => false,
        }
    }
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootMissing { path } => write!(
                f,
                "{} does not exist: the storage root is never created here",
                path.display()
            ),
            Self::Unreadable { path, source } if source.kind() == io::ErrorKind::IsADirectory => {
                write!(
                    f,
                    "{} is not a regular file; the repair is deleting this file",
                    path.display()
                )
            }
            Self::Unreadable { path, source } => {
                write!(
                    f,
                    "{} cannot be read or written: {source}; the repair, if it persists, is making \
                     the file readable and writable by this account or deleting this file",
                    path.display()
                )
            }
            Self::Insecure { path, reason } => reason.write_file_finding(f, path),
            Self::Malformed { path, detail } => write!(
                f,
                "{} cannot be framed as an audit log: {detail}; the repair is deleting this file",
                path.display()
            ),
            Self::Version { path, found } => write!(
                f,
                "{} cannot be framed as an audit log: {}",
                path.display(),
                version_detail(*found)
            ),
            Self::Unencodable { path, detail } => write!(
                f,
                "{}: this entry cannot be recorded: {detail}",
                path.display()
            ),
            Self::Io { path, source } => {
                write!(f, "{} cannot be written: {source}", path.display())
            }
            Self::TooLarge { path, bytes, cap } => write!(
                f,
                "{}: this entry would be {bytes} bytes, more than the {cap} it may have; it was \
                 not recorded",
                path.display()
            ),
            Self::LogTooLarge { path, bytes, cap } => write!(
                f,
                "{} needs {bytes} bytes, more than the {cap} it may have; the repair is deleting \
                 this file",
                path.display()
            ),
        }
    }
}

impl std::error::Error for AuditError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unreadable { source, .. } | Self::Io { source, .. } => Some(source),
            Self::RootMissing { .. }
            | Self::Insecure { .. }
            | Self::Malformed { .. }
            | Self::Version { .. }
            | Self::Unencodable { .. }
            | Self::TooLarge { .. }
            | Self::LogTooLarge { .. } => None,
        }
    }
}

impl AuditError {
    /// Whether a person's act can change this: a root the host mistyped is the host's to correct,
    /// and an access list the platform would not read is the moment's.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Insecure { reason, .. } => reason.person_can_help(),
            Self::RootMissing { .. } | Self::Unencodable { .. } => false,
            Self::Unreadable { .. }
            | Self::Malformed { .. }
            | Self::Version { .. }
            | Self::TooLarge { .. }
            | Self::LogTooLarge { .. } => true,
            Self::Io { .. } => matches!(self.retry(), Retry::Never),
        }
    }
}

impl RefusedReason {
    /// The reason is the receiver's own decision; no person's act is promised to change it.
    #[must_use]
    pub const fn person_can_help(self) -> bool {
        false
    }
}
