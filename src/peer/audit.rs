//! The record of what happened: one append-only log under the storage root.
//!
//! # What it holds
//!
//! Every act [`Act`] names, with the moment it happened and, where the act has one, the right it
//! was decided under. The moment is the caller's, like every other moment this crate records. A
//! message's body, an action's body, a file's bytes and a screen's frames are never here: an
//! entry names the envelope, the operation, the transfer's name or the view's size and pace, so
//! the log says what happened without keeping what was said, what was asked, what was moved or
//! what was shown.
//!
//! # Why append-only
//!
//! An entry is never rewritten, and each one is written before the act it describes takes
//! effect: a crash may leave an entry for an act that did not happen, and never an act nobody
//! recorded. For a person's act that changes a record the records' lock is taken first, so an act
//! that cannot have the lock is refused before its entry; for the work a peer causes — an
//! execution, a transfer, a view, a message leaving — the entry is the authorisation, written
//! before the work it allows. There is one exception, and it is deliberate: a person stopping a
//! view of their own screen is recorded after the stop, because the person's ability to stop being
//! watched outranks the log — a stop whose entry cannot be written still ends the view. Rewriting
//! the file would lose all of that: a whole-file publish can lose a concurrent writer's entry, and
//! the record's own merge rules are for facts that only ever grow.
//!
//! # The bytes
//!
//! `mahbot-peer-audit`, one version byte, then entries of `[len u32 big-endian]
//! [body]`, each body `[tag][len u16 big-endian][body]` fields: `0x01` the moment
//! (8, seconds) and `0x02` the act, itself `[code u8]` followed by the same field
//! form. An entry is written once and never touched again, so a reader loses
//! nothing by ignoring what it does not know: an unknown field is read past, an
//! unknown act code is kept as [`Act::Unrecognised`], and a code this build knows but
//! whose fields it cannot read — a newer build's shape of that act, or a capability
//! this build does not know — is kept as its code too. Only the frame decides what is
//! torn: a length that runs past the end of the file is a half-written entry, and
//! everything framed is complete.
//!
//! # The torn tail
//!
//! A crash can leave the last entry half written. Both places the log is opened for
//! writing find the first entry that is incomplete or malformed: opening the log, and
//! every append, under the same exclusive lock the write takes. If nothing follows
//! that entry it is a torn tail and the file is cut back to the last complete one — a
//! process that died mid-append must not make the next process's entry the corruption
//! that hides every entry after it. A malformed entry with complete entries after it
//! is corruption, not a torn write, and is refused rather than quietly skipped. A
//! crash inside the log's own first write leaves less than the header, and the bytes
//! there are the header's prefix: the file is given a whole header, because a
//! half-written header that refused for ever would make the log — and with it every
//! right — impossible to open.
//!
//! # Privacy and concurrency
//!
//! The file is private to the account the product runs as, with the key file's rule,
//! and a file reachable by another account is refused. It is created through the same
//! private temporary file and publish as the key and the record, so it carries the
//! rule before its first byte lands. Every open — the create, the repair, each append,
//! each read — is held to the rule on the descriptor it then uses, so a log swapped
//! for a link or re-permissioned after it was created is refused instead of receiving
//! the next grant, refusal or person's name. Appends take an exclusive lock on the
//! file, so the two processes the self-update window keeps on one root cannot
//! interleave a write; reads take it shared, so a read cannot see an append half
//! written. The storage root's own privacy is the product's, and a root another
//! account can write is outside this crate's rule.
//!
//! # The cap, and the room a person keeps
//!
//! The log is not compacted or rotated. It holds at most [`MAX_FILE_BYTES`], and a file
//! past it is refused rather than read into memory. Within it, the bytes above
//! [`RESERVED_FOR_PERSON_BYTES`] below the cap are kept for a person's acts: the acts
//! `Act::is_peer_driven` names are not written once they would reach into that reserve, and
//! every other act — a person's — still is. So a peer cannot fill the log and take away the
//! acts that stop it, and a refusal that cannot be written is still answered: nothing changes
//! when a question is refused, so the answer does not depend on the entry. An ending that
//! cannot be written leaves its row unmarked and refuses all the same — the term passed, and
//! the row's own `expires_at` names it. Nothing frees that room: the log is never compacted, so
//! the part a peer may fill only shrinks, and an ending or refusal skipped for want of room
//! stays unrecorded. A product at the cap must decide what to keep before a person's own acts
//! fill the reserve.
//!
//! A read is not a repair. `AuditLog::open` and every append cut a torn tail before
//! they judge the cap, because they hold the file for writing; [`AuditLog::entries`]
//! holds it shared and refuses a file past the cap instead. So a log another process
//! pushed past its cap by a torn write is readable again after the next open or append,
//! and not before.

use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::identity::Fingerprint;
use crate::identity::access::Insecurity;
use crate::peer::access::{Capability, Issuer, Label, Pair, PersonName};
use crate::peer::record::Timestamp;
use crate::peer::rights::{Refusal, Step};
use crate::peer::tlv;
use crate::private;

/// The file's name under the storage root.
const FILE_NAME: &str = "audit.log";

/// The bytes the log opens with.
const MAGIC: &[u8] = b"mahbot-peer-audit";

/// The log format this build writes. A higher version is read as this version's prefix; version
/// zero is refused.
const VERSION: u8 = 1;

/// The most bytes one entry may have.
const MAX_ENTRY_BYTES: u32 = 16 * 1024;

/// The most bytes the whole log may have.
///
/// Past this the log is refused rather than read into memory, and a person's own act
/// that would pass it is refused until the product makes room; see the module docs.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// The bytes below [`MAX_FILE_BYTES`] that the entries a peer can cause may not use.
///
/// A peer causes an entry by asking, and it can ask again and again, so the acts
/// `Act::is_peer_driven` names stop here, while a person's own acts may use the whole file.
/// One mebibyte is thousands of acts: far more than a person performs, and small enough that
/// the volume a peer can write is bounded.
pub const RESERVED_FOR_PERSON_BYTES: u64 = 1024 * 1024;

/// The most bytes of a floor's reason the log keeps.
///
/// The reason is the host's own sentence, not a document. A longer one is cut on a
/// character boundary for the record; the refusal the caller gets carries it whole.
const MAX_DETAIL_BYTES: usize = 1024;

/// The most bytes an opening reads: the cap, plus room for the one entry a torn write
/// can leave past it.
///
/// A crash can leave a partial entry, and a log that was just under the cap would then
/// be just over it. The tail is cut before the cap is judged, so the read has to reach
/// past the cap by as much as one entry and its length word.
const READ_LIMIT: u64 = MAX_FILE_BYTES + MAX_ENTRY_BYTES as u64 + 4;

/// The act codes. An unknown code is kept as [`Act::Unrecognised`].
mod code {
    pub const GRANTED: u8 = 1;
    pub const REFUSED: u8 = 2;
    pub const ENDED: u8 = 3;
    pub const WITHDRAWN: u8 = 4;
    pub const TRUST_WITHDRAWN: u8 = 5;
    pub const TRUST_RESTORED: u8 = 6;
    pub const ATTEMPT_LOCK_CLEARED: u8 = 7;
    pub const WRITE_REFUSED: u8 = 8;
    pub const MESSAGE_REFUSED: u8 = 9;
    pub const MESSAGES_DROPPED: u8 = 10;
    pub const ACTION_EXECUTED: u8 = 11;
    pub const TRANSFER_ALLOWED: u8 = 12;
    pub const SCREEN_ALLOWED: u8 = 13;
    pub const SCREEN_STOPPED: u8 = 14;
    pub const TOOL_EXECUTED: u8 = 15;
    pub const LISTING_REFUSED: u8 = 16;
}

/// The reason bytes an [`Act::Refused`] row carries, one per fact a refusal row can name.
///
/// A closed set: a byte outside it is not a refusal this build can read. A row naming
/// [`Refusal::Unreadable`] is only ever read back: a record that cannot be read is answered to
/// the peer and never recorded.
mod refusal_code {
    pub const NOT_AUTHENTICATED: u8 = 1;
    pub const NOT_PAIRED: u8 = 2;
    pub const CLOSED: u8 = 3;
    pub const TRUST_WITHDRAWN: u8 = 4;
    pub const UNREADABLE: u8 = 5;
    pub const NO_RIGHT: u8 = 6;
    pub const RIGHT_WITHDRAWN: u8 = 7;
    pub const RIGHT_ENDED: u8 = 8;
    pub const FLOOR: u8 = 9;
}

/// The act body's field tags.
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
    pub const REMOTE: u8 = 0x0d;
    pub const WRITE_REFUSAL: u8 = 0x0e;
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
}

/// The entry body's field tags.
mod entry_tag {
    pub const AT: u8 = 0x01;
    pub const ACT: u8 = 0x02;
}

/// One thing that happened, and when the caller says it did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The moment, supplied by the caller.
    pub at: Timestamp,
    /// What was decided.
    pub act: Act,
}

/// What a write or a question decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Act {
    /// A right was created, widened or restored.
    Granted {
        pair: Pair,
        capability: Capability,
        issuer: Issuer,
        expires_at: Option<Timestamp>,
        kind: GrantKind,
    },
    /// A question was refused, naming the step and the reason.
    Refused {
        pair: Pair,
        capability: Capability,
        refusal: Refusal,
    },
    /// A listing of this machine's catalogue was refused, at this step.
    ///
    /// Its own row rather than a [`Self::Refused`] one, because the same "work on me" right
    /// answers both a request to act and a request to see what this machine offers, and a
    /// person reading the log must be able to tell a peer that tried to enumerate this
    /// machine's tools from one that tried to run something. It names the pair, the
    /// capability and the step, and it is written before it is answered — except when the
    /// pair's record is gone: there is no pair to record against, so no row is written.
    ListingRefused {
        pair: Pair,
        capability: Capability,
        refusal: Refusal,
    },
    /// A right's term passed and the ending is now on file.
    Ended { pair: Pair, capability: Capability },
    /// A person withdrew a right. The row stays, which is what stops the default
    /// re-creating it.
    Withdrawn {
        pair: Pair,
        capability: Capability,
        by: PersonName,
    },
    /// A person withdrew trust in a machine; `rights` is how many rows it held.
    TrustWithdrawn {
        peer: Fingerprint,
        by: PersonName,
        rights: usize,
    },
    /// A person restored a withdrawn machine, and the default issued again.
    TrustRestored { peer: Fingerprint, by: PersonName },
    /// A person cleared the pairing attempt lock.
    AttemptLockCleared { peer: Fingerprint, by: PersonName },
    /// A write was refused before it changed anything.
    WriteRefused {
        pair: Pair,
        capability: Capability,
        reason: WriteRefusal,
    },
    /// A message this machine dropped because a receiver refused it or could not read it.
    MessageRefused {
        peer: Fingerprint,
        /// The envelope's identifier, 16 bytes: the message is named without its body.
        id: [u8; 16],
        /// The envelope's count, so a person can order what was refused.
        count: u64,
        /// Why this machine dropped it. A class, not a sentence: nothing a peer sends is
        /// written here.
        reason: RefusedReason,
    },
    /// Messages were dropped: what waited past the retention, or a whole queue whose peer's
    /// trust was withdrawn.
    MessagesDropped {
        peer: Fingerprint,
        /// What was dropped, oldest first.
        dropped: Vec<Dropped>,
        /// Why they went.
        reason: DropReason,
    },
    /// An action was recorded before it ran, naming the peer, the right it ran under and the
    /// operation's identifier. It never carries the body: what the command actually was is the
    /// product's own record, keyed by the identifier.
    ///
    /// The entry is written before the run it describes, as every entry that authorises work is:
    /// a crash may leave a recorded execution that did not happen and never an execution
    /// nobody recorded. An execution the machine's own code declines leaves the entry behind,
    /// which is the same direction.
    ActionExecuted {
        pair: Pair,
        capability: Capability,
        /// The operation's identifier, 16 bytes.
        id: [u8; 16],
        /// Who issued the right it ran under.
        issuer: Issuer,
        /// The right's term, when it had one.
        expires_at: Option<Timestamp>,
    },
    /// A named tool was authorised before it ran, naming the tool exactly as this machine
    /// declared it, the pair it was authorised for and the operation's identifier.
    ///
    /// It never carries the body: what the tool does with it is the product's. The row is
    /// written before the run, like [`Self::ActionExecuted`], so it says which tool was
    /// authorised and not what the executor then did with it, and it is peer-driven, so a
    /// peer's tool calls can never eat the room kept for a person's own acts.
    ToolExecuted {
        pair: Pair,
        capability: Capability,
        /// The tool's name, exactly as this machine declared it.
        name: Vec<u8>,
        /// The operation's identifier, 16 bytes.
        id: [u8; 16],
        /// Who issued the right it ran under.
        issuer: Issuer,
        /// The right's term, when it had one.
        expires_at: Option<Timestamp>,
    },
    /// A file transfer was authorised, naming the permission, the transfer's name, its length
    /// and the digest it must have. It never carries the file: where the bytes land is the
    /// product's, and the crate has none of them.
    ///
    /// The entry is written before the transfer starts, as every entry that authorises work is:
    /// a crash may leave an authorised transfer that moved nothing and never a transfer
    /// nobody recorded. An authorisation that finds no room in the log's peer-driven part is
    /// not written, and the transfer is not run — the sender is answered `not recorded`.
    TransferAllowed {
        pair: Pair,
        capability: Capability,
        /// The transfer's name, exactly as the product supplied it: the crate never mints
        /// one and never interprets one.
        name: Vec<u8>,
        /// The file's length in bytes.
        length: u64,
        /// SHA-256 over the whole file, as the product supplied it.
        digest: [u8; 32],
        /// Who issued the right it was authorised under.
        issuer: Issuer,
        /// The right's term, when it had one.
        expires_at: Option<Timestamp>,
    },
    /// A view of this machine's screen was allowed, naming the permission, the size and the pace
    /// the watched machine applied, and the right it ran under. It never carries a frame: what a
    /// screen showed is the product's, and the crate has none of it.
    ///
    /// The entry is written before the first capture, as every entry that authorises work is: a
    /// machine with the right and no screen leaves no "allowed" entry, and no screen is captured
    /// before the act is recorded. It is peer-driven, so a peer that keeps asking for views stops
    /// at the log's part for peer-driven acts; an authorisation that finds no room there is not
    /// written, and the view is refused as unauthorised.
    ScreenAllowed {
        pair: Pair,
        capability: Capability,
        /// The most bytes one frame may have, as the watched machine applied it.
        bytes: u32,
        /// How often a frame is captured, as the watched machine applied it.
        every: Duration,
        /// Who issued the right the view was allowed under.
        issuer: Issuer,
        /// The right's term, when it had one.
        expires_at: Option<Timestamp>,
    },
    /// A person stopped a view of this machine's screen.
    ///
    /// It is the one entry a person's act writes after the act it describes rather than before:
    /// the person's ability to stop being watched outranks the log, so a stop whose entry cannot
    /// be written still ends the view. What it records is that a person stopped a view they found
    /// running, so it is written even when another cause ended the view in the same instant.
    ScreenStopped {
        pair: Pair,
        /// The person who stopped it.
        by: PersonName,
    },
    /// An act a newer build wrote: kept so nothing hides, never acted on.
    Unrecognised { code: u8 },
}

/// Why this machine dropped a message the receiver would not take.
///
/// A closed set for this build: the log writes one byte, and a byte it does not know is not
/// guessed. The entry is kept as [`Act::Unrecognised`] — the act's code without its fields —
/// so a newer build's reason costs the detail of that one entry, never the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusedReason {
    /// The receiver decided against the message: its rights, or its floor.
    Rights,
    /// The receiver could not read the frame.
    Unreadable,
}

impl fmt::Display for RefusedReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Rights => "the receiver refused the message",
            Self::Unreadable => "the receiver could not read the message",
        })
    }
}

/// Why messages were dropped.
///
/// A closed set for this build, for the reason [`RefusedReason`] gives. Every reason here is
/// this machine's own doing: a peer's answer never drops a message, so it never writes one of
/// these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    /// The message waited past the layer's retention.
    Expired,
    /// This machine's trust in the peer was withdrawn, so its queue went with it.
    TrustWithdrawn,
}

/// One dropped message, named without its body.
///
/// A plain record rather than the message layer's own type: the log keeps what it needs
/// to say which messages went, and a dependency the other way would make the audit
/// module know the queue's shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dropped {
    /// The envelope's count.
    pub count: u64,
    /// The envelope's identifier, 16 bytes.
    pub id: [u8; 16],
}

impl Act {
    /// Whether a question or a peer's write can cause this act.
    ///
    /// A refused question, a refused listing, a refused write, an ending a question notices, a
    /// message a receiver refuses, an action a receiver executes, an authorised tool call, a
    /// transfer a receiver authorises and a view of this machine's screen allowed are the acts a
    /// peer causes by asking: none of them changes a right, and a peer that keeps asking can cause
    /// another one each time — an ending that cannot be marked on the row is noticed again by the
    /// next question, a peer that keeps sending actions causes an execution entry for each one it
    /// is allowed, one that keeps offering files causes an authorisation entry for each transfer
    /// it is allowed to start, and one that keeps asking for a view causes an allowed-view entry
    /// for each start its right and the screen's own start limit allow.
    /// Every other act is a person's, or the default's at a pair's coming-into-being, and is
    /// bounded by what the record holds. Only these stop at [`RESERVED_FOR_PERSON_BYTES`]. A
    /// drop is not among them: every drop is this machine's own — a sweep, or a withdrawal a
    /// person made — so a peer cannot cause one at all.
    #[must_use]
    pub(crate) const fn is_peer_driven(&self) -> bool {
        matches!(
            self,
            Self::Refused { .. }
                | Self::ListingRefused { .. }
                | Self::WriteRefused { .. }
                | Self::Ended { .. }
                | Self::MessageRefused { .. }
                | Self::ActionExecuted { .. }
                | Self::ToolExecuted { .. }
                | Self::TransferAllowed { .. }
                | Self::ScreenAllowed { .. }
        )
    }
}

/// How a grant changed the pair's rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantKind {
    /// The pair had no row for the capability.
    Created,
    /// A live row's term or issuer changed.
    Widened,
    /// A withdrawn or ended row was restored.
    Restored,
    /// The default acted for a pair that already held the capability: nothing was
    /// written, and the marker is what stops it acting again.
    AlreadyHeld,
}

/// Why a write was refused.
///
/// One reason today, and a vocabulary rather than a bare key so a further reason costs
/// a variant and a byte without reshaping the record: the log keeps the reason, and a
/// reason a newer build wrote is kept as the act's code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteRefusal {
    /// The write was attributed to a peer. Only this machine's person may write a
    /// right.
    RemoteAuthority { peer: Fingerprint },
}

impl fmt::Display for WriteRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RemoteAuthority { peer } => write!(
                f,
                "a right cannot be attributed to {peer:?}: only this machine's own person may write one"
            ),
        }
    }
}

/// The append-only log of one storage root.
///
/// Cheap to clone: every clone names the same file. Nothing is held open between
/// calls, so a restart and a second process see the same log.
#[derive(Clone, Debug)]
pub struct AuditLog {
    path: PathBuf,
    /// The length this handle last saw the log whole at, or `None` when it does not
    /// know. An append reads only what follows it: a torn tail another process left
    /// is in that window, and the bytes before it were complete when this handle left
    /// them.
    known: Arc<Mutex<Option<u64>>>,
}

impl PartialEq for AuditLog {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
    }
}

impl Eq for AuditLog {}

impl AuditLog {
    /// The log's path under `root`.
    ///
    /// The log's name is this module's, so a caller that must name it without opening
    /// it — a repair, a backup, a log that is already torn — asks here instead of
    /// spelling `audit.log`. Opening would create the file when it is absent and repair
    /// it when it is torn, which is not what such a caller is doing. Crate-internal:
    /// [`crate::peer::paths::audit`] is the public spelling.
    #[must_use]
    pub(crate) fn path_in(root: &Path) -> PathBuf {
        root.join(FILE_NAME)
    }

    /// Open the log under `root`, creating it on the first start and cutting a torn
    /// tail back to the last complete entry.
    ///
    /// The root must exist and is never created. The file is created through a
    /// private temporary file and a publish that never replaces, so it carries the
    /// rule before its first byte lands and a log another process created in the same
    /// instant is that process's; a log that is already there is not replaced. Opening
    /// repairs, so it takes the write access a repair needs — a log on a read-only mount
    /// is refused, and [`Self::entries`] is the read that does not.
    ///
    /// A log reachable by another account is refused, never trusted.
    pub(crate) fn open(root: &Path) -> Result<Self, AuditError> {
        if !root.is_dir() {
            return Err(AuditError::RootMissing {
                path: root.to_owned(),
            });
        }
        let path = Self::path_in(root);
        // Created only when it is not there: an existing log is never replaced, and a
        // create that loses the race to another process leaves that process's file.
        if private::open_private(&path)
            .map_err(|error| opened_error(&path, error))?
            .is_none()
        {
            private::create_private(&path, ".audit.", &header())
                .map_err(|error| created_error(&path, error))?;
        }
        let log = Self {
            path,
            known: Arc::new(Mutex::new(None)),
        };
        log.repair()?;
        Ok(log)
    }

    /// The log's path under the root.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append one entry, durably, before returning.
    ///
    /// The file is opened through the privacy rule and locked for the write, so the
    /// self-update window's two processes cannot interleave one and a log another
    /// account can reach is refused before a grant, a refusal or a person's name is
    /// written into it; the entry is flushed before the call returns, so it is durable
    /// before the caller goes on to the act it describes.
    ///
    /// A tail another process left half written is cut back before this one writes
    /// past it, so the entry this call writes is never the corruption that hides it.
    ///
    /// An act the peer drove — the class [`Act::is_peer_driven`] names — stops at
    /// [`RESERVED_FOR_PERSON_BYTES`] below the cap and is answered with [`AuditError::NoRoom`],
    /// which a caller that only answers a question may ignore: nothing changes when a question is
    /// refused, so the answer does not depend on the entry. A person's act may use the whole file,
    /// and an entry that would pass [`MAX_FILE_BYTES`] is refused with [`AuditError::TooLarge`]:
    /// the act it describes has not been written yet, so the person's act is refused before it
    /// lands and the log never names one that did not.
    pub(crate) fn append(&self, entry: &Entry) -> Result<(), AuditError> {
        let body = encode_entry(entry).map_err(|detail| AuditError::Malformed {
            path: self.path.clone(),
            detail,
        })?;
        let length = u32::try_from(body.len()).map_err(|_| AuditError::TooLarge {
            path: self.path.clone(),
            bytes: body.len() as u64,
            cap: u64::from(MAX_ENTRY_BYTES),
        })?;
        if length > MAX_ENTRY_BYTES {
            return Err(AuditError::TooLarge {
                path: self.path.clone(),
                bytes: u64::from(length),
                cap: u64::from(MAX_ENTRY_BYTES),
            });
        }
        let mut framed = Vec::with_capacity(body.len() + 4);
        framed.extend_from_slice(&length.to_be_bytes());
        framed.extend_from_slice(&body);
        let mut file = self.opened(private::repair_private(&self.path))?;
        file.lock().map_err(|source| AuditError::Io {
            path: self.path.clone(),
            source,
        })?;
        let real = self.length(&file)?;
        // A log longer than one torn entry past its cap is not a torn write: it is
        // refused rather than walked, so a hostile file cannot make this allocate.
        if real > READ_LIMIT {
            return Err(AuditError::TooLarge {
                path: self.path.clone(),
                bytes: real,
                cap: MAX_FILE_BYTES,
            });
        }
        let whole = self.whole(&mut file, real, self.delta(real))?;
        // What the walk found whole is the baseline whatever happens next: a tail it
        // cut is gone, so the next append must not walk past it again.
        self.remember(whole);
        let total = whole.saturating_add(framed.len() as u64);
        if total > MAX_FILE_BYTES {
            return Err(AuditError::TooLarge {
                path: self.path.clone(),
                bytes: total,
                cap: MAX_FILE_BYTES,
            });
        }
        if entry.act.is_peer_driven() && total > MAX_FILE_BYTES - RESERVED_FOR_PERSON_BYTES {
            return Err(AuditError::NoRoom {
                path: self.path.clone(),
                kept: RESERVED_FOR_PERSON_BYTES,
            });
        }
        file.seek(SeekFrom::Start(whole))
            .map_err(|source| AuditError::Io {
                path: self.path.clone(),
                source,
            })?;
        if let Err(source) = file.write_all(&framed) {
            // A partial write would leave a torn entry with nothing after it, which the
            // next append or open cuts back; cutting it here keeps the log readable for
            // the appends that follow if the space is freed.
            let _ = file.set_len(whole);
            return Err(AuditError::Io {
                path: self.path.clone(),
                source,
            });
        }
        file.sync_all().map_err(|source| AuditError::Io {
            path: self.path.clone(),
            source,
        })?;
        self.remember(total);
        Ok(())
    }

    /// Every complete entry, in the order they were written.
    pub fn entries(&self) -> Result<Vec<Entry>, AuditError> {
        let file = self.opened(private::open_private(&self.path))?;
        // Shared: a read that raced an append would see the entry half written and
        // report a tail the writer is about to complete.
        file.lock_shared().map_err(|source| AuditError::Io {
            path: self.path.clone(),
            source,
        })?;
        let bytes = capped(file, MAX_FILE_BYTES, &self.path)?;
        let (_, body) = split_header(&bytes, &self.path)?;
        let (entries, _) = walk_entries(body, &self.path, true)?;
        Ok(entries)
    }

    /// Cut a torn tail back to the last complete entry, and refuse corruption.
    ///
    /// The cut comes before the cap is judged: a torn tail can push a log that was
    /// under the cap past it, and refusing that log would make it unopenable for ever.
    /// The file is read up to [`READ_LIMIT`], which is as far past the cap as a torn
    /// write can reach.
    fn repair(&self) -> Result<(), AuditError> {
        let mut file = self.opened(private::repair_private(&self.path))?;
        file.lock().map_err(|source| AuditError::Io {
            path: self.path.clone(),
            source,
        })?;
        let real = self.length(&file)?;
        if real > READ_LIMIT {
            return Err(AuditError::TooLarge {
                path: self.path.clone(),
                bytes: real,
                cap: MAX_FILE_BYTES,
            });
        }
        let whole = self.whole(&mut file, real, 0)?;
        self.remember(whole);
        if whole > MAX_FILE_BYTES {
            return Err(AuditError::TooLarge {
                path: self.path.clone(),
                bytes: whole,
                cap: MAX_FILE_BYTES,
            });
        }
        Ok(())
    }

    /// Cut what follows `from` back to the last complete entry, and answer the length
    /// the log is whole at.
    ///
    /// `from` is a length this handle last saw the log whole at, or zero to walk the
    /// whole file, and `length` is where the file ends — both callers hold the lock and
    /// refuse a file past [`READ_LIMIT`] first, so the walk always reaches the end. A
    /// file shorter than the header whose bytes are the header's own prefix is a create
    /// that was interrupted inside it: it holds no entry, so it is given a whole header
    /// rather than refused. A file whose bytes are not the header's prefix is corruption.
    fn whole(&self, file: &mut File, length: u64, from: u64) -> Result<u64, AuditError> {
        let tail = length.saturating_sub(from);
        let mut bytes = Vec::with_capacity(usize::try_from(tail).unwrap_or(0));
        file.seek(SeekFrom::Start(from))
            .map_err(|source| AuditError::Io {
                path: self.path.clone(),
                source,
            })?;
        (&mut *file)
            .take(tail)
            .read_to_end(&mut bytes)
            .map_err(|source| AuditError::Unreadable {
                path: self.path.clone(),
                source,
            })?;
        if from == 0 && bytes.len() < MAGIC.len() + 1 && MAGIC.starts_with(&bytes) {
            let header = header();
            file.set_len(0).map_err(|source| AuditError::Io {
                path: self.path.clone(),
                source,
            })?;
            file.seek(SeekFrom::Start(0))
                .map_err(|source| AuditError::Io {
                    path: self.path.clone(),
                    source,
                })?;
            file.write_all(&header).map_err(|source| AuditError::Io {
                path: self.path.clone(),
                source,
            })?;
            file.sync_all().map_err(|source| AuditError::Io {
                path: self.path.clone(),
                source,
            })?;
            return Ok(header.len() as u64);
        }
        let (base, body) = if from == 0 {
            let (header, body) = split_header(&bytes, &self.path)?;
            (header as u64, body)
        } else {
            (from, &bytes[..])
        };
        let (_, torn) = walk_entries(body, &self.path, false)?;
        let Some(offset) = torn else {
            return Ok(length);
        };
        let whole = base + offset as u64;
        file.set_len(whole).map_err(|source| AuditError::Io {
            path: self.path.clone(),
            source,
        })?;
        file.sync_all().map_err(|source| AuditError::Io {
            path: self.path.clone(),
            source,
        })?;
        Ok(whole)
    }

    /// The log's length on disk.
    fn length(&self, file: &File) -> Result<u64, AuditError> {
        file.metadata()
            .map(|metadata| metadata.len())
            .map_err(|source| AuditError::Io {
                path: self.path.clone(),
                source,
            })
    }

    /// Where this handle's own check of the log starts: the length it last left the
    /// log at, or the start of the file when it does not know, when that length is
    /// gone or when the file shrank under it.
    fn delta(&self, length: u64) -> u64 {
        match *self.known.lock().expect("the log's length is not poisoned") {
            Some(known) if known <= length => known,
            _ => 0,
        }
    }

    /// Remember the length this handle last saw the log whole at.
    fn remember(&self, length: u64) {
        *self.known.lock().expect("the log's length is not poisoned") = Some(length);
    }

    /// Open the log through the privacy rule, naming this module's errors.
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

/// The log's bytes, held to `cap`: one byte more is read, so a file past the cap is
/// refused with the size it holds.
fn capped(file: File, cap: u64, path: &Path) -> Result<Vec<u8>, AuditError> {
    let (bytes, length) =
        private::read_capped(file, cap + 1).map_err(|source| AuditError::Unreadable {
            path: path.to_owned(),
            source,
        })?;
    if length.is_some_and(|length| length > cap) || bytes.len() as u64 > cap {
        return Err(AuditError::TooLarge {
            path: path.to_owned(),
            bytes: length.unwrap_or(bytes.len() as u64),
            cap,
        });
    }
    Ok(bytes)
}

/// A private open's refusal, named as this module's.
fn opened_error(path: &Path, error: private::PrivateFileError) -> AuditError {
    match error {
        private::PrivateFileError::Insecure(reason) => AuditError::Insecure {
            path: path.to_owned(),
            reason,
        },
        private::PrivateFileError::Io(source) => AuditError::Unreadable {
            path: path.to_owned(),
            source,
        },
    }
}

/// A private create's refusal, named as this module's: a create that failed could not
/// write, which is not the same as a log that cannot be read.
fn created_error(path: &Path, error: private::PrivateFileError) -> AuditError {
    match error {
        private::PrivateFileError::Insecure(reason) => AuditError::Insecure {
            path: path.to_owned(),
            reason,
        },
        private::PrivateFileError::Io(source) => AuditError::Io {
            path: path.to_owned(),
            source,
        },
    }
}

/// The bytes the log opens with: the magic and this build's version.
fn header() -> Vec<u8> {
    let mut header = Vec::with_capacity(MAGIC.len() + 1);
    header.extend_from_slice(MAGIC);
    header.push(VERSION);
    header
}

/// Split the header off, answering its length and the entries' bytes.
fn split_header<'a>(bytes: &'a [u8], path: &Path) -> Result<(usize, &'a [u8]), AuditError> {
    let rest = bytes
        .strip_prefix(MAGIC)
        .ok_or_else(|| AuditError::Malformed {
            path: path.to_owned(),
            detail: "the file does not open with the log magic".to_owned(),
        })?;
    let (&version, body) = rest.split_first().ok_or_else(|| AuditError::Malformed {
        path: path.to_owned(),
        detail: "the file has no version byte".to_owned(),
    })?;
    if version < VERSION {
        return Err(AuditError::Malformed {
            path: path.to_owned(),
            detail: format!("the version byte is {version}, which is not this build's log"),
        });
    }
    Ok((MAGIC.len() + 1, body))
}

/// Walk every complete entry, validating each, and answer them when `keep` says so plus
/// the offset of a torn tail.
///
/// A malformed entry with complete entries after it is corruption: it is refused. Only
/// the last entry may be incomplete, and its offset is what [`AuditLog::repair`] cuts
/// back to. A caller that only needs the offset passes `keep: false`, so a dense log —
/// hundreds of thousands of small entries — is validated without a vector of them.
fn walk_entries(
    body: &[u8],
    path: &Path,
    keep: bool,
) -> Result<(Vec<Entry>, Option<usize>), AuditError> {
    let mut entries = Vec::new();
    let mut rest = body;
    let mut offset = 0;
    while !rest.is_empty() {
        let Some((&length, after)) = rest.split_first_chunk::<4>() else {
            return Ok((entries, Some(offset)));
        };
        let length = u32::from_be_bytes(length);
        if length == 0 || length > MAX_ENTRY_BYTES {
            // A complete length word this build never writes is corruption: a partial
            // write can only leave fewer than four bytes, or a body short of the length
            // those four name.
            return Err(AuditError::Malformed {
                path: path.to_owned(),
                detail: format!("the entry at byte {offset} names a length of {length}"),
            });
        }
        let length = length as usize;
        let Some((entry, after)) = after.split_at_checked(length) else {
            return Ok((entries, Some(offset)));
        };
        let entry = decode_entry(entry).map_err(|detail| AuditError::Malformed {
            path: path.to_owned(),
            detail,
        })?;
        if keep {
            entries.push(entry);
        }
        rest = after;
        offset += 4 + length;
    }
    Ok((entries, None))
}

/// Append one `[tag][len u16 big-endian][body]` field.
fn put_field(bytes: &mut Vec<u8>, tag: u8, body: &[u8]) -> Result<(), String> {
    tlv::put(bytes, tag, body).map_err(|_| "a field is longer than 65535 bytes".to_owned())
}

/// The fields one act body carries, as they were read.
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
    remote: Option<Fingerprint>,
    write_refusal: Option<u8>,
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
}

impl Fields {
    fn decode(body: &[u8]) -> Result<Self, String> {
        let mut fields = Self::default();
        for field in tlv::Fields::new(body) {
            let (tag, body) = field.map_err(|error| field_detail(error.tag, error.detail))?;
            match tag {
                field_tag::PEER => fields.peer = Some(read_peer(tag, body)?),
                field_tag::ASSISTANT => fields.assistant = Some(read_label(tag, body)?),
                field_tag::CAPABILITY => {
                    fields.capability = Some(Capability::from_raw(one_byte(tag, body)?));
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
                field_tag::REMOTE => fields.remote = Some(read_peer(tag, body)?),
                field_tag::WRITE_REFUSAL => {
                    fields.write_refusal = Some(one_byte(tag, body)?);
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
                // An act field a newer build wrote: read past it, keep the rest.
                _ => {}
            }
        }
        Ok(fields)
    }

    fn pair(&self) -> Result<Pair, String> {
        let peer = self.peer.ok_or("the act names no machine")?;
        let assistant = self.assistant.clone().ok_or("the act names no assistant")?;
        Ok(Pair::from_parts(peer, assistant))
    }

    fn capability(&self) -> Result<Capability, String> {
        self.capability
            .ok_or_else(|| "the act names no capability".to_owned())
    }

    fn person(&self) -> Result<PersonName, String> {
        self.person
            .clone()
            .ok_or_else(|| "the act names no person".to_owned())
    }

    fn at(&self) -> Result<Timestamp, String> {
        self.at.ok_or_else(|| "the act names no moment".to_owned())
    }
}

fn field_detail(tag: u8, detail: &str) -> String {
    format!("act field {tag:#04x} {detail}")
}

/// The framing's fault, in the act field's words.
fn field_error(error: tlv::FieldError) -> String {
    field_detail(error.tag, error.detail)
}

/// One byte, or the act field's refusal naming the tag.
fn one_byte(tag: u8, body: &[u8]) -> Result<u8, String> {
    let [byte] = body else {
        return Err(field_detail(tag, "is not one byte"));
    };
    Ok(*byte)
}

fn read_peer(tag: u8, body: &[u8]) -> Result<Fingerprint, String> {
    let bytes: [u8; crate::identity::FINGERPRINT_LEN] = body
        .try_into()
        .map_err(|_| field_detail(tag, "is not a 32-byte name"))?;
    Ok(Fingerprint::from_digest(bytes))
}

/// One label field whole, or the act field's refusal naming the tag.
fn read_label(tag: u8, body: &[u8]) -> Result<Label, String> {
    Label::decode_whole(body).map_err(|detail| field_detail(tag, &detail))
}

fn read_moment(tag: u8, body: &[u8]) -> Result<Timestamp, String> {
    Ok(Timestamp::from_unix_seconds(
        tlv::u64_of(tag, body).map_err(field_error)?,
    ))
}

fn read_u32(tag: u8, body: &[u8]) -> Result<u32, String> {
    let bytes: [u8; 4] = body
        .try_into()
        .map_err(|_| field_detail(tag, "is not four bytes"))?;
    Ok(u32::from_be_bytes(bytes))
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
        let count: [u8; 8] = count
            .try_into()
            .map_err(|_| field_detail(tag, "is not 24-byte records"))?;
        let id: [u8; 16] = id
            .try_into()
            .map_err(|_| field_detail(tag, "is not 24-byte records"))?;
        dropped.push(Dropped {
            count: u64::from_be_bytes(count),
            id,
        });
    }
    Ok(dropped)
}

/// A `DROP` field: why messages went.
fn read_drop_reason(tag: u8, body: &[u8]) -> Result<DropReason, String> {
    match one_byte(tag, body)? {
        1 => Ok(DropReason::Expired),
        2 => Ok(DropReason::TrustWithdrawn),
        other => Err(field_detail(tag, &format!("is {other}"))),
    }
}

/// One entry's body: the moment and the act.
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

/// One act's bytes: its code and the fields that code names.
#[expect(
    clippy::too_many_lines,
    reason = "one arm per act, each three lines: the act table is read in one place"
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
        } => {
            bytes.push(code::REFUSED);
            put_refusal(&mut bytes, pair, *capability, refusal)?;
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
        Act::WriteRefused {
            pair,
            capability,
            reason,
        } => {
            bytes.push(code::WRITE_REFUSED);
            put_capability(&mut bytes, pair, *capability)?;
            let (refusal, remote) = match reason {
                WriteRefusal::RemoteAuthority { peer } => (1, Some(peer)),
            };
            put_field(&mut bytes, field_tag::WRITE_REFUSAL, &[refusal])?;
            if let Some(remote) = remote {
                put_field(&mut bytes, field_tag::REMOTE, remote.as_bytes())?;
            }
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
        Act::Unrecognised { code } => bytes.push(*code),
    }
    Ok(bytes)
}

/// Append an allowed view: the pair and capability, the applied size and pace, the issuer and the
/// term.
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
    if let Some(expires_at) = expires_at {
        put_field(
            act,
            field_tag::EXPIRY,
            &expires_at.unix_seconds().to_be_bytes(),
        )?;
    }
    Ok(())
}

/// Append a grant: the pair and capability, the issuer, the term and the kind.
fn put_granted(
    act: &mut Vec<u8>,
    pair: &Pair,
    capability: Capability,
    issuer: &Issuer,
    expires_at: Option<Timestamp>,
    kind: GrantKind,
) -> Result<(), String> {
    put_capability(act, pair, capability)?;
    put_issuer(act, issuer)?;
    if let Some(expires_at) = expires_at {
        put_field(
            act,
            field_tag::EXPIRY,
            &expires_at.unix_seconds().to_be_bytes(),
        )?;
    }
    put_field(act, field_tag::KIND, &[grant_kind_byte(kind)])
}

/// Append an executed action, naming its tool when it was one: the pair and capability, the
/// identifier, the tool's name if any, the issuer and the term.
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
    if let Some(expires_at) = expires_at {
        put_field(
            act,
            field_tag::EXPIRY,
            &expires_at.unix_seconds().to_be_bytes(),
        )?;
    }
    Ok(())
}

/// Append an authorised transfer: the pair and capability, the name, the length, the digest,
/// the issuer and the term.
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
    if let Some(expires_at) = expires_at {
        put_field(
            act,
            field_tag::EXPIRY,
            &expires_at.unix_seconds().to_be_bytes(),
        )?;
    }
    Ok(())
}

/// Append a refused message: the machine, the envelope and the class of the refusal.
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

/// Append a dropped queue: the machine, the messages and the reason.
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

/// Append the dropped messages: 24 bytes each, a count and an identifier.
fn put_dropped(act: &mut Vec<u8>, dropped: &[Dropped]) -> Result<(), String> {
    let mut body = Vec::with_capacity(dropped.len() * 24);
    for one in dropped {
        body.extend_from_slice(&one.count.to_be_bytes());
        body.extend_from_slice(&one.id);
    }
    put_field(act, field_tag::DROPPED, &body)
}

/// Append a refusal: its step, its reason, and the moment or the floor's words.
fn put_refusal(
    act: &mut Vec<u8>,
    pair: &Pair,
    capability: Capability,
    refusal: &Refusal,
) -> Result<(), String> {
    put_capability(act, pair, capability)?;
    put_field(act, field_tag::STEP, &[refusal.step().as_byte()])?;
    let reason = match refusal {
        Refusal::NotAuthenticated => refusal_code::NOT_AUTHENTICATED,
        Refusal::NotPaired => refusal_code::NOT_PAIRED,
        Refusal::Closed => refusal_code::CLOSED,
        Refusal::TrustWithdrawn => refusal_code::TRUST_WITHDRAWN,
        // No live decision records this: a record read failure is a `RightsError`. The arm keeps
        // the mapping total, beside the code that reads it back.
        Refusal::Unreadable { .. } => refusal_code::UNREADABLE,
        Refusal::NoRight { .. } => refusal_code::NO_RIGHT,
        Refusal::RightWithdrawn { .. } => refusal_code::RIGHT_WITHDRAWN,
        Refusal::RightEnded { .. } => refusal_code::RIGHT_ENDED,
        Refusal::Floor { .. } => refusal_code::FLOOR,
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

/// A reason as the log keeps it: at most [`MAX_DETAIL_BYTES`], cut on a character
/// boundary.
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

/// Append the pair and the capability the act names.
fn put_capability(bytes: &mut Vec<u8>, pair: &Pair, capability: Capability) -> Result<(), String> {
    put_pair(bytes, pair)?;
    put_field(bytes, field_tag::CAPABILITY, &[capability.as_byte()])
}

/// Append the acting person's label as the act's person field.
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
    }
}

/// One entry's body, back to an [`Entry`].
fn decode_entry(body: &[u8]) -> Result<Entry, String> {
    let mut at = None;
    let mut act = None;
    for field in tlv::Fields::new(body) {
        let (tag, body) =
            field.map_err(|error| format!("entry field {:#04x} {}", error.tag, error.detail))?;
        match tag {
            entry_tag::AT => at = Some(read_moment(tag, body)?),
            entry_tag::ACT => act = Some(decode_act(body)?),
            _ => {}
        }
    }
    Ok(Entry {
        at: at.ok_or("the entry names no moment")?,
        act: act.ok_or("the entry names no act")?,
    })
}

fn decode_act(body: &[u8]) -> Result<Act, String> {
    let (&code, fields) = body.split_first().ok_or("the act names no code")?;
    if code == 0 {
        return Err("the act code is zero".to_owned());
    }
    if !(code::GRANTED..=code::LISTING_REFUSED).contains(&code) {
        return Ok(Act::Unrecognised { code });
    }
    // A code this build knows but whose fields it cannot read is a newer build's
    // shape of that act: it is kept as its code, never guessed and never dropped.
    Ok(decode_known_act(code, fields).unwrap_or(Act::Unrecognised { code }))
}

/// One act this build knows, from the fields it wrote.
#[expect(
    clippy::too_many_lines,
    reason = "one arm per act, each three lines: the act table is read in one place"
)]
fn decode_known_act(code: u8, fields: &[u8]) -> Result<Act, String> {
    let fields = Fields::decode(fields)?;
    match code {
        code::GRANTED => Ok(Act::Granted {
            pair: fields.pair()?,
            capability: fields.capability()?,
            issuer: fields.issuer.clone().ok_or("the grant names no issuer")?,
            expires_at: fields.expiry,
            kind: fields.kind.ok_or("the grant names no kind")?,
        }),
        code::REFUSED => Ok(Act::Refused {
            pair: fields.pair()?,
            capability: fields.capability()?,
            refusal: refusal_of(&fields)?,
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
            peer: fields.peer.ok_or("the act names no machine")?,
            by: fields.person()?,
            rights: fields.removed.ok_or("the act names no count")?,
        }),
        code::TRUST_RESTORED => Ok(Act::TrustRestored {
            peer: fields.peer.ok_or("the act names no machine")?,
            by: fields.person()?,
        }),
        code::ATTEMPT_LOCK_CLEARED => Ok(Act::AttemptLockCleared {
            peer: fields.peer.ok_or("the act names no machine")?,
            by: fields.person()?,
        }),
        code::WRITE_REFUSED => {
            let reason = match fields.write_refusal.ok_or("the refusal names no reason")? {
                1 => WriteRefusal::RemoteAuthority {
                    peer: fields.remote.ok_or("the refusal names no machine")?,
                },
                other => return Err(format!("the write refusal is {other}")),
            };
            Ok(Act::WriteRefused {
                pair: fields.pair()?,
                capability: fields.capability()?,
                reason,
            })
        }
        code::MESSAGE_REFUSED => Ok(Act::MessageRefused {
            peer: fields.peer.ok_or("the act names no machine")?,
            id: fields.message_id.ok_or("the act names no message")?,
            count: fields.count.ok_or("the act names no count")?,
            reason: match fields.reason.ok_or("the act names no reason")? {
                1 => RefusedReason::Rights,
                2 => RefusedReason::Unreadable,
                other => return Err(format!("a refused message has reason {other}")),
            },
        }),
        code::MESSAGES_DROPPED => Ok(Act::MessagesDropped {
            peer: fields.peer.ok_or("the act names no machine")?,
            dropped: fields.dropped.clone().ok_or("the act names no messages")?,
            reason: fields.drop.ok_or("the act names no reason")?,
        }),
        code::ACTION_EXECUTED => Ok(Act::ActionExecuted {
            pair: fields.pair()?,
            capability: fields.capability()?,
            id: fields.action_id.ok_or("the act names no action")?,
            issuer: fields
                .issuer
                .clone()
                .ok_or("the execution names no issuer")?,
            expires_at: fields.expiry,
        }),
        code::TOOL_EXECUTED => Ok(Act::ToolExecuted {
            pair: fields.pair()?,
            capability: fields.capability()?,
            name: fields
                .tool_name
                .clone()
                .ok_or("the tool row names no tool")?,
            id: fields.action_id.ok_or("the act names no action")?,
            issuer: fields
                .issuer
                .clone()
                .ok_or("the execution names no issuer")?,
            expires_at: fields.expiry,
        }),
        code::TRANSFER_ALLOWED => Ok(Act::TransferAllowed {
            pair: fields.pair()?,
            capability: fields.capability()?,
            name: fields
                .transfer_name
                .clone()
                .ok_or("the transfer names no name")?,
            length: fields
                .transfer_length
                .ok_or("the transfer names no length")?,
            digest: fields
                .transfer_digest
                .ok_or("the transfer names no digest")?,
            issuer: fields
                .issuer
                .clone()
                .ok_or("the transfer names no issuer")?,
            expires_at: fields.expiry,
        }),
        code::SCREEN_ALLOWED => Ok(Act::ScreenAllowed {
            pair: fields.pair()?,
            capability: fields.capability()?,
            bytes: fields.screen_bytes.ok_or("the view names no size")?,
            every: Duration::from_millis(u64::from(
                fields.screen_every.ok_or("the view names no pace")?,
            )),
            issuer: fields.issuer.clone().ok_or("the view names no issuer")?,
            expires_at: fields.expiry,
        }),
        code::SCREEN_STOPPED => Ok(Act::ScreenStopped {
            pair: fields.pair()?,
            by: fields.person()?,
        }),
        _ => Ok(Act::Unrecognised { code }),
    }
}

/// The refusal a refusal row names, from its step, its reason and the moment or the floor's words.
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
        (Step::Authenticate, refusal_code::UNREADABLE) => Ok(Refusal::Unreadable {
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
        (step, reason) => Err(format!(
            "the refusal's step {step:?} and reason {reason} do not go together"
        )),
    }
}

/// Why the log could not be read, written or believed.
#[derive(Debug)]
pub enum AuditError {
    /// The storage root does not exist. It is never created here, so this is `AuditLog::open`'s
    /// loud refusal and not a state a retry passes.
    RootMissing { path: PathBuf },
    /// The operating system could not read the file.
    Unreadable { path: PathBuf, source: io::Error },
    /// The file is reachable by an account the rule does not allow.
    Insecure { path: PathBuf, reason: Insecurity },
    /// The bytes are not a log, or an entry is corrupt.
    Malformed { path: PathBuf, detail: String },
    /// A write or a read failed.
    Io { path: PathBuf, source: io::Error },
    /// The file or one entry is past its cap.
    ///
    /// `bytes` is what the file holds, or what it would hold with the entry the caller
    /// tried to write; `cap` is the limit it passes.
    TooLarge { path: PathBuf, bytes: u64, cap: u64 },
    /// The entry would use bytes the log keeps for a person's acts.
    ///
    /// Only an entry `Act::is_peer_driven` names is refused this way, and nothing a peer asks
    /// changes anything, so a caller that only answers a question may carry on without the
    /// entry.
    NoRoom { path: PathBuf, kept: u64 },
}

impl AuditError {
    /// Whether this is a fault of the moment that another attempt may pass, rather than a
    /// decision a person must act on.
    ///
    /// The name is [`crate::peer::record::RecordError::deferrable`]'s, so one word means one
    /// thing across the crate, and the rule is that one: what this machine could not reach this
    /// instant is retried, and a state somebody must change is not. Two answers are a fault of the
    /// moment: [`Self::Unreadable`] is the operating system refusing the read — the bytes were not
    /// seen — and [`Self::Io`] is the same refusal on a write, so the entry was not written. A log
    /// has no `Busy` of its own: the lock it takes is on the file itself, and it waits rather than
    /// refusing. It has no directory inside the root that can go missing by itself either, so it
    /// has no `Gone` to retry, and [`Self::RootMissing`] is not here: it is `AuditLog::open`'s
    /// refusal of a root that is not a directory, which a caller must see rather than retry.
    ///
    /// Everything else is a decision: a log another account can read, bytes that are not a log,
    /// a file or an entry past its cap, and a peer's entry that would take the room this log
    /// keeps for a person's acts.
    #[must_use]
    pub fn deferrable(&self) -> bool {
        matches!(self, Self::Unreadable { .. } | Self::Io { .. })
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
            Self::Unreadable { path, source } => {
                write!(f, "{} cannot be read: {source}", path.display())
            }
            Self::Insecure { path, reason } => {
                write!(f, "{} is not private: {reason}", path.display())?;
                if let Some(remedy) = reason.remedy(path) {
                    write!(f, "; {remedy}")?;
                }
                Ok(())
            }
            Self::Malformed { path, detail } => {
                write!(
                    f,
                    "{} cannot be framed as an audit log: {detail}",
                    path.display()
                )
            }
            Self::Io { path, source } => {
                write!(f, "{} cannot be written: {source}", path.display())
            }
            Self::TooLarge { path, bytes, cap } => write!(
                f,
                "{} needs {bytes} bytes, more than the {cap} it may have",
                path.display()
            ),
            Self::NoRoom { path, kept } => write!(
                f,
                "{} has no room for a peer's entry: {kept} bytes are kept for a person's acts",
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
            | Self::TooLarge { .. }
            | Self::NoRoom { .. } => None,
        }
    }
}
