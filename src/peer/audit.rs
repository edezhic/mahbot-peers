//! The record of what happened: one log under the storage root, in two parts.
//!
//! # What it holds
//!
//! Every act [`Act`] names, with the moment it happened and, where the act has one, the right it
//! was decided under. The moment is the machine's, from the clock it was given, like every other
//! moment this crate records. A message's body, an action's body, a file's bytes and a screen's
//! frames are never here: an entry names the envelope, the operation, the transfer's name or the
//! view's size and pace, so
//! the log says what happened without keeping what was said, what was asked, what was moved or
//! what was shown.
//!
//! # Two parts, and the budget each has
//!
//! An entry belongs to one of two parts, decided by the act it records and never stored:
//! `Part::Person` holds the acts a person took — a right they granted, widened or restored, a
//! right or a trust they withdrew or restored, an attempt lock they cleared, a view of their own
//! screen they stopped — and `Part::PeerDriven` holds everything else, which is what a peer's
//! behaviour caused and what the machine did on its own: a term ending, a dropped queue, and the
//! default right acting on acquaintance. A grant the default issued is peer-driven even though a
//! person is named as its witness, because the person did not act, and so is the marker that a
//! pair already held the right.
//!
//! The header states each part's byte budget, and neither part can take a byte of the other's.
//! The person's part is a ring too, but only a person's own act may push an older person's act
//! out: no peer's behaviour ever removes one, so a person is never locked out of withdrawing a
//! right. The peer-driven part is a record of the most recent activity within its budget.
//!
//! # Fairness, and why the log cannot jam
//!
//! A part with no room for the entry being written makes room, and the one rewrite a compaction
//! makes is what pays for it: the whole file is read, written again and flushed under the lock
//! every other decision waits on. The peer-driven part charges the peer whose behaviour caused the
//! overflow first, out of its own history, and stops once a quarter of the part is free: a peer
//! holding a quarter or more pays for one rewrite per quarter, and a peer holding less pays for one
//! rewrite per its own history's worth of entries, because that history is the room the part is
//! left with. Whatever the overflow still is after that comes from the oldest of the part — all of
//! it when the peer has no history at all, and the rest when its history is smaller than the
//! overflow — and only as far as the overflow, so a peer with little of its own takes as little of
//! another peer's activity as its entry needs. An entry with no peer to charge — a person's, or one
//! the machine caused — frees a quarter of its part, since there is nothing to charge. So a peer
//! that floods spends its own history first, another peer's activity is touched only by what the
//! flooding peer cannot pay for, and no person's act is ever among the candidates. The log can
//! never jam, and no peer and no amount of ordinary work can make an action, a transfer or a view
//! unrecordable.
//!
//! A log over the cap its header states is brought back under it before the next entry is written,
//! the same way: the part over its budget gives way, a quarter of it, whether or not the entry
//! being written belongs to that part. So a file another hand left past the cap — or one a stale
//! hint let grow there — never reaches a read that would refuse it.
//!
//! What gave way is counted in the header, which no frame and no eviction can reach, so the
//! record of what was removed survives the flood that caused it: [`AuditLog::removed`] answers
//! those counters — how many entries each part has given way over this log's life — and
//! [`AuditLog::entries`] answers what is left. The peer-driven part is a record of recent
//! activity, and how far back it reaches depends on how busy the machine is.
//!
//! # Why written before
//!
//! An entry is never rewritten, and each one is written before the act it describes takes
//! effect: a crash may leave an entry for an act that did not happen, and never an act nobody
//! recorded. For a person's act that changes a record the records' lock is taken first, so an act
//! that cannot have the lock is refused before its entry; for the work a peer causes — an
//! execution, a transfer, a view, a message leaving — the entry is the authorisation, written
//! before the work it allows. There is one exception, and it is deliberate: a person stopping a
//! view of their own screen is recorded after the stop, because the person's ability to stop being
//! watched outranks the log — a stop whose entry cannot be written still ends the view. An
//! entry, once framed, is never rewritten either: the log's one rewrite is a compaction, and it
//! publishes the survivors of the frames it read under the lock, in their own order.
//!
//! # The bytes
//!
//! `mahbot-peer-audit`, one version byte, then the header's fields: the generation (8, big-endian,
//! raised by every compaction, so a handle can tell that the file it cached was replaced), the
//! entries of the person's part that gave way (8), the entries of the peer-driven part that gave
//! way (8), the person's byte budget (4) and the peer-driven part's byte budget (4), and 14
//! reserved zero bytes. The magic, the version and those fields are the 64 bytes every frame's
//! offset is measured from. Frames follow to the end of the file:
//! `[len u32 big-endian][body]`, each body `[tag][len u16 big-endian][body]` fields:
//! `0x01` the moment (8, seconds) and `0x02` the act, itself `[code u8]` followed by the same
//! field form. A frame is written once and never touched again. An act code outside the closed
//! set this build writes is refused, and so is a known code whose fields do not decode and a
//! field tag this build does not read: the log is exact, with no tolerance for another build's
//! shape. Only the frame decides what is torn: a length that runs past the end of the file is a
//! half-written entry, and everything framed is complete.
//!
//! A header that is not this build's is refused: another magic, another version, a budget smaller
//! than one entry, or budgets and header past [`MAX_FILE_BYTES`]. The fields after the version are
//! read at the offsets this build chose, so a version this build does not know is not a prefix it
//! may guess at.
//!
//! # The torn tail
//!
//! A crash can leave the last entry half written. Both places the log is opened for
//! writing find the first entry that is incomplete or malformed: opening the log, and
//! every append, under the exclusive lock the write takes. If nothing follows
//! that entry it is a torn tail and the file is cut back to the last complete one — a
//! process that died mid-append must not make the next process's entry the corruption
//! that hides every entry after it. A malformed entry with complete entries after it
//! is corruption, not a torn write, and is refused rather than quietly skipped. A
//! crash inside the log's own first write leaves less than the header, and the bytes
//! there are the header's prefix: the file is given a whole header, because a
//! half-written header that refused for ever would make the log — and with it every
//! right — impossible to open.
//!
//! # Reading
//!
//! [`AuditLog::entries`] answers every entry the file holds, in the order they were written.
//! Reading always works: a log this build wrote is read whatever its size, and a log that is not
//! there is an empty one — a person may delete `audit.log` while the machine runs, and the next
//! append creates it again, with a handle that had walked the old file walking the new one from its
//! header. A read is not a repair: it tolerates a torn tail without cutting it,
//! and refuses only what it cannot believe — a foreign header, a corrupt frame, a file past what
//! this build reads, or a log another account can reach, which is the privacy rule and not a
//! judgement about the bytes.
//!
//! # Privacy and concurrency
//!
//! The file is private to the account the product runs as, with the key file's rule,
//! and a file reachable by another account is refused. It is created through the same
//! private temporary file and publish as the key and the record, so it carries the
//! rule before its first byte lands. Every open — the create, the repair, each append,
//! each read, and the temporary file a compaction publishes — is held to the rule on the
//! descriptor it then uses, so a log swapped for a link or re-permissioned after it was
//! created is refused instead of receiving the next grant, refusal or person's name.
//! The storage root and the directory that holds it are judged by
//! [`judge_root`](crate::identity::access) before the log is opened, so a root another
//! account can write in never reaches this file.
//!
//! The log is replaced by a compaction, so a descriptor of it is not a lock: a writer waiting on one
//! would wake to the file that was replaced. The lock is `audit.lock` beside it, which is created
//! once and never replaced: a write holds it exclusive, and a read holds it shared when it can, so
//! one write touches the log's bytes at a time and a reader that holds the lock cannot see an append
//! half written. The two processes the self-update window keeps on one root therefore cannot
//! interleave a write. The lock is held on the open file description rather than on the process, so
//! two handles one process opens over one root contend for it exactly as two processes do.
//!
//! A compaction is the one write that is not an append: it rewrites the whole log into a private
//! temporary file beside it and publishes it with a replacing rename, so a crash before the rename
//! leaves the previous log intact and a reader sees either the old file or the new one. Its own
//! descriptor of the log is dropped before the rename, and every reader that took the lock has
//! finished, so no writer can append to the file being replaced; a reader that could not take the
//! lock may still be inside the old file, which is why the publish replaces the directory entry
//! rather than writing in place — that reader finishes against the file it opened, whole, and the
//! next one opens the new file.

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

/// The lock file beside the log.
///
/// The log itself is replaced by a compaction, so a descriptor of it is not a lock a second writer
/// can wait on: it would wake holding the file that was replaced. This one is created once and
/// never replaced, so every write holds it exclusively and a read holds it shared when it can: one
/// writer touches the log's bytes at a time, and a reader that holds the lock cannot see an append
/// half written. A reader that cannot take it reads unlocked; [`AuditLog::hold`] states why.
const LOCK_NAME: &str = "audit.lock";

/// The bytes of a log this build creates with `budgets`, and no entry.
///
/// It is the one place the header is framed, so a caller that must hand a machine an empty log —
/// the rig does — writes the crate's own bytes rather than a copy of the layout.
#[must_use]
#[cfg_attr(not(feature = "internals"), allow(dead_code))]
pub(crate) fn empty(budgets: Budgets) -> Vec<u8> {
    Header::fresh(budgets).encode()
}

/// The bytes the log opens with.
const MAGIC: &[u8] = b"mahbot-peer-audit";

/// The log format this build writes. Any other version is refused: the header's fields after the
/// version are read at the offsets this build chose, so a version it does not know is not a prefix
/// it may guess at.
const VERSION: u8 = 1;

/// The bytes the header takes: the magic, the version, the generation, the two counters of entries
/// that gave way, the two budgets, and what is reserved. Stated as a slice offset, because that is
/// where the frames start.
pub(crate) const HEADER_LEN: usize = 64;

/// The header's length in the file's own units.
const HEADER_BYTES: u64 = HEADER_LEN as u64;

/// The most bytes one entry may have.
pub(crate) const MAX_ENTRY_BYTES: u32 = 16 * 1024;

/// The most bytes the whole log may have, the header and both parts' budgets together.
///
/// A log is read up to this and one torn entry past it, and refused past that rather than read
/// into memory. A part is compacted before an append would leave it over its budget, and a log
/// over this is brought back under it by the next append, so this build's own writes never leave
/// the file more than one entry past it; see the module docs.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// The bytes of the file the person's part may use.
///
/// The part holds only the acts a person took, and only another of the person's own acts may push
/// one out, so this is the room a person's own history has and a peer can never take. One mebibyte
/// is thousands of acts: far more than a person performs, and small enough that the part the peers
/// and the machine fill keeps the rest of the file.
pub const PERSON_BUDGET: u64 = 1024 * 1024;

/// The bytes of the file the peer-driven part may use: everything the person's part does not.
///
/// The part holds what a peer's behaviour caused and what the machine did on its own, as a record
/// of the most recent activity within this budget; see the module docs for how it makes room.
pub const PEER_BUDGET: u64 = MAX_FILE_BYTES - HEADER_BYTES - PERSON_BUDGET;

// Each part always holds one whole entry, so an entry of that part always has room somewhere: a
// budget smaller than one frame and its length word would make a part that could never take an
// entry it was given, and the log would refuse an act for want of room rather than make it.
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

/// The act codes. The set is closed: a code outside it is refused, never kept.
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
    pub const VERSION_REFUSED: u8 = 17;
}

/// The reason bytes an [`Act::Refused`] row carries, one per fact a refusal row can name.
///
/// A closed set: a byte outside it is not a refusal this build can read. A row naming
/// [`Refusal::RecordUnusable`] is only ever read back: a record that is not one this machine may
/// use is answered to the peer and never recorded.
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
    pub const SPOKEN: u8 = 0x1a;
    pub const THEIRS: u8 = 0x1b;
}

/// The entry body's field tags.
mod entry_tag {
    pub const AT: u8 = 0x01;
    pub const ACT: u8 = 0x02;
}

/// One thing that happened, and when the machine's clock says it did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The moment the machine stamped it, from the clock it was given.
    pub at: Timestamp,
    /// What was decided.
    pub act: Act,
}

/// What a write or a question decided.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Act {
    /// A right was created, widened or restored.
    ///
    /// A grant a person issued is their act and is kept with the acts a person took; one the
    /// default issued on acquaintance, and the marker that a pair already held the right, are the
    /// machine acting rather than a person, and are kept with what the peers caused.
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
    /// peer's tool calls can never push a person's own act out of the log.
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
    /// nobody recorded. Room is always made for it in the log's peer-driven part, so a transfer
    /// is never refused for want of one.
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
    /// before the act is recorded. It is peer-driven, so a peer that keeps asking for views pushes
    /// its own earlier entries out of the log rather than a person's.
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
    /// A peer spoke another version of the peer protocol: the version byte was read and this
    /// build's answered, and nothing else on the connection was read or kept.
    ///
    /// Written by the machine that holds the pair before the refusal is answered, and it names both
    /// versions. A dial writes one row however many of its addresses answered with another build; a
    /// connection that arrives from one writes its own, because an arrival is not a dial. It is
    /// peer-driven, so a peer that keeps dialling evicts its own earlier rows and never a person's.
    VersionRefused {
        peer: Fingerprint,
        /// The version this machine speaks.
        spoken: u8,
        /// The version the peer speaks.
        theirs: u8,
    },
}

/// Why this machine dropped a message the receiver would not take.
///
/// A closed set for this build: the log writes one byte, and a byte it does not know is not
/// guessed. A log carrying one is refused when it is read, and a log of another version is refused
/// before any of its entries are read at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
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
#[non_exhaustive]
pub enum DropReason {
    /// The message waited past the layer's retention.
    Expired,
    /// This machine's trust in the peer was withdrawn, so its queue went with it.
    TrustWithdrawn,
}

impl DropReason {
    /// Whether a person's act can change this: the one question every failure answers the same way.
    ///
    /// A withdrawn trust is a person's; the retention passing is a moment's.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        matches!(self, Self::TrustWithdrawn)
    }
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

/// Which of the log's two parts an entry belongs to.
///
/// The part is derived from the act an entry records and never stored, so a frame carries no part
/// of its own and the file's layout does not depend on it. See the module docs for what each part
/// holds and what may push an entry out of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Part {
    /// The acts a person took. Only another of the person's own acts may push one out.
    Person,
    /// What a peer's behaviour caused and what the machine did on its own: a record of the most
    /// recent activity within the part's budget.
    PeerDriven,
}

impl Act {
    /// Which of the log's two parts this act's entry belongs to.
    ///
    /// A person's act is theirs: a right they granted, widened or restored, a right or a trust
    /// they withdrew or restored, an attempt lock they cleared, a view of their own screen they
    /// stopped. Everything else is peer-driven — in particular a grant the default issued
    /// ([`Issuer::Default`]) and the marker that a pair already held the right
    /// ([`GrantKind::AlreadyHeld`]), because those are the machine acting on acquaintance rather
    /// than a person acting, and they are written as often as peers appear.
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

    /// The peer whose behaviour caused this act.
    ///
    /// The pair's peer for every act that names a pair, and the named machine for the acts that
    /// name one without a pair. Every act this build writes names a peer.
    #[must_use]
    pub(crate) fn peer(&self) -> Fingerprint {
        match self {
            Self::Granted { pair, .. }
            | Self::Refused { pair, .. }
            | Self::ListingRefused { pair, .. }
            | Self::Ended { pair, .. }
            | Self::Withdrawn { pair, .. }
            | Self::WriteRefused { pair, .. }
            | Self::ActionExecuted { pair, .. }
            | Self::ToolExecuted { pair, .. }
            | Self::TransferAllowed { pair, .. }
            | Self::ScreenAllowed { pair, .. }
            | Self::ScreenStopped { pair, .. } => *pair.peer(),
            Self::TrustWithdrawn { peer, .. }
            | Self::TrustRestored { peer, .. }
            | Self::AttemptLockCleared { peer, .. }
            | Self::MessageRefused { peer, .. }
            | Self::MessagesDropped { peer, .. }
            | Self::VersionRefused { peer, .. } => *peer,
        }
    }
}

/// How a grant changed the pair's rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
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
/// reason this build does not write is refused when the log is read.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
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

/// The byte budgets a log this handle creates is given.
///
/// A log that is already there states its own budgets in its header, and those are what every
/// handle uses: these are written only into a file this handle creates, or creates again because
/// the file was deleted. The rig sets them small so that a part can be filled without writing a
/// hundred thousand entries; a product uses [`Default`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct Budgets {
    /// The bytes the person's part may use.
    pub person: u64,
    /// The bytes the peer-driven part may use.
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
    /// The budgets as the header states them: four bytes each, so a budget past that is written as
    /// the largest the header can name, and refused when the header is read back.
    fn as_u32(self) -> (u32, u32) {
        (
            u32::try_from(self.person).unwrap_or(u32::MAX),
            u32::try_from(self.peer).unwrap_or(u32::MAX),
        )
    }
}

/// The log's fixed header: what the file states about itself.
///
/// Written only when the file is created or replaced, so it is the one part of the log that a frame
/// cannot overwrite and no eviction can reach.
#[derive(Clone, Copy, Debug)]
struct Header {
    /// Raised by every compaction, so a handle whose descriptor is the file a compaction replaced
    /// can tell that it is stale.
    generation: u64,
    /// How many entries of the person's part have given way, over this log's life.
    person_removed: u64,
    /// How many entries of the peer-driven part have given way, over this log's life.
    peer_removed: u64,
    /// The bytes the person's part may use.
    person_budget: u32,
    /// The bytes the peer-driven part may use.
    peer_budget: u32,
}

impl Header {
    /// The header of a log this build creates: no generation, nothing removed yet, and the budgets
    /// the handle states.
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

    /// The bytes this header is written as.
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

    /// The header those bytes are, refusing anything this build did not write.
    ///
    /// The magic and the version must be this build's, because the fields after them are read at
    /// the offsets this build chose; each budget must hold one whole entry, or the part it names
    /// could never take an entry it was given; and the header and both budgets must fit the cap.
    fn decode(bytes: &[u8], path: &Path) -> Result<Self, AuditError> {
        let malformed = |detail: &str| AuditError::Malformed {
            path: path.to_owned(),
            detail: detail.to_owned(),
        };
        if bytes.len() < HEADER_LEN {
            return Err(malformed("the file is shorter than the log's header"));
        }
        let rest = bytes
            .strip_prefix(MAGIC)
            .ok_or_else(|| malformed("the file does not open with the log magic"))?;
        let (&version, _) = rest
            .split_first()
            .ok_or_else(|| malformed("the file has no version byte"))?;
        if version != VERSION {
            return Err(malformed(&version_detail(version)));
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

    /// The bytes `part` may use, as the file states them.
    const fn budget(&self, part: Part) -> u64 {
        match part {
            Part::Person => self.person_budget as u64,
            Part::PeerDriven => self.peer_budget as u64,
        }
    }

    /// The most bytes a log with these budgets may hold: the header and both parts.
    const fn cap(&self) -> u64 {
        HEADER_BYTES + self.budget(Part::Person) + self.budget(Part::PeerDriven)
    }
}

/// What a log whose version byte is not this build's says, naming both numbers.
///
/// The one wording of the fact, whether the header that carries the byte is whole or short.
fn version_detail(found: u8) -> String {
    format!("the version byte is {found}; this build writes {VERSION}")
}

/// `N` bytes of a header, at `offset`.
///
/// Only called on a slice that [`Header::decode`] has already found to be at least a whole header
/// long, so the range is inside it.
fn at<const N: usize>(bytes: &[u8], offset: usize) -> [u8; N] {
    let mut field = [0u8; N];
    field.copy_from_slice(&bytes[offset..offset + N]);
    field
}

/// What this handle last saw the log whole at.
#[derive(Clone, Copy, Debug)]
struct Cache {
    /// The generation of the file it was taken of.
    generation: u64,
    /// The length the log was whole at.
    length: u64,
    /// The eight bytes that end at [`Self::length`]: the hint `boundary` describes.
    boundary: [u8; 8],
    /// The bytes the person's part held.
    person: u64,
    /// The bytes the peer-driven part held.
    peer: u64,
}

impl Cache {
    /// The start of a walk: the file's header, and nothing counted.
    const fn start(header: &Header) -> Self {
        Self {
            generation: header.generation,
            length: HEADER_BYTES,
            boundary: [0; 8],
            person: 0,
            peer: 0,
        }
    }

    /// The bytes the part held.
    const fn bytes(&self, part: Part) -> u64 {
        match part {
            Part::Person => self.person,
            Part::PeerDriven => self.peer,
        }
    }
}

/// How many entries each of the log's parts has given way over this log's life.
///
/// The peer-driven part is a record of recent activity, and how far back it reaches depends on how
/// busy the machine is: these counters say how much has gone, and [`AuditLog::entries`] says what
/// is left. The person's part gives way only to another of the person's own acts, so its counter
/// stays at zero on a machine where no person has acted often enough to fill it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Removed {
    /// The entries of the person's part that gave way.
    pub person: u64,
    /// The entries of the peer-driven part that gave way.
    pub peer: u64,
}

/// The log of one storage root.
///
/// Cheap to clone: every clone names the same file. Nothing is held open between calls, so a
/// restart and a second process see the same log.
#[derive(Clone, Debug)]
pub struct AuditLog {
    path: PathBuf,
    /// The lock file beside it: the one file every write to the log holds, and every read that can,
    /// and which no compaction replaces.
    lock: PathBuf,
    /// The budgets a log this handle creates is given. A log that is already there states its own,
    /// and those win: the file is the authority on its own bounds.
    budgets: Budgets,
    /// The generation, the length and the boundary this handle last saw the log whole at, or
    /// `None` when it does not know. An append walks only what follows it: a torn tail another
    /// process left is in that window, and the bytes before it were complete when this handle left
    /// them. The cache is a shortcut and not an authority; see [`AuditLog::scan`].
    cache: Arc<Mutex<Option<Cache>>>,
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

    /// The lock file's path under `root`, beside the log.
    ///
    /// Named for a backup or a repair as the log is: it is one of the files the crate keeps under a
    /// root. Crate-internal: [`crate::peer::paths::audit_lock`] is the public spelling.
    #[must_use]
    pub(crate) fn lock_in(root: &Path) -> PathBuf {
        root.join(LOCK_NAME)
    }

    /// Open the log under `root`, creating it on the first start and cutting a torn tail back to
    /// the last complete entry.
    ///
    /// The root must exist and is never created. The file is created through a private temporary
    /// file and a publish that never replaces, so it carries the rule before its first byte lands
    /// and a log another process created in the same instant is that process's; a log that is
    /// already there is not replaced. Opening repairs, so it takes the write access a repair
    /// needs — a log on a read-only mount is refused, and [`Self::entries`] is the read that does
    /// not.
    ///
    /// A log reachable by another account is refused, never trusted.
    pub(crate) fn open(root: &Path) -> Result<Self, AuditError> {
        Self::open_with(root, Budgets::default())
    }

    /// Open the log under `root`, creating it with `budgets` when it is not there.
    ///
    /// A log that is already there states its own budgets in its header, and those are what this
    /// handle uses: `budgets` are written only into a file this call creates, or one a later
    /// append creates because the file was deleted.
    pub(crate) fn open_with(root: &Path, budgets: Budgets) -> Result<Self, AuditError> {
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
        };
        let _held = log.hold(false)?;
        let mut file = log.ensure()?;
        let header = log.header_of(&mut file)?;
        log.scan(&mut file, &header)?;
        Ok(log)
    }

    /// The log's path under the root.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append one entry, durably, before returning.
    ///
    /// The log is opened through the privacy rule and written under the lock file, so the
    /// self-update window's two processes cannot interleave one and a log another account can
    /// reach is refused before a grant, a refusal or a person's name is written into it; the entry
    /// is flushed before the call returns, so it is durable before the caller goes on to the act it
    /// describes.
    ///
    /// A tail another process left half written is cut back before this one writes past it, so the
    /// entry this call writes is never the corruption that hides it. Room is always made for the
    /// entry: when its part has none, entries of that part give way first — the module docs state
    /// the batch and the peer-driven part's fairness rule — and a log over the cap its header
    /// states is brought back under it, so an append never fails for want of room and no peer can
    /// take a person's acts away.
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
        let frame = framed.len() as u64;
        let part = entry.act.part();
        let peer = Some(entry.act.peer());
        let _held = self.hold(false)?;
        let mut file = self.ensure()?;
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
            // holds one whole entry, and a compaction frees a quarter of the part it shortens.
            file = self.ensure()?;
            let header = self.header_of(&mut file)?;
            cache = self.scan(&mut file, &header)?;
        }
        file.seek(SeekFrom::Start(cache.length))
            .map_err(|source| AuditError::Io {
                path: self.path.clone(),
                source,
            })?;
        if let Err(source) = file.write_all(&framed) {
            // A partial write would leave a torn entry with nothing after it, which the next
            // append or open cuts back; cutting it here keeps the log readable for the appends
            // that follow if the space is freed.
            let _ = file.set_len(cache.length);
            return Err(AuditError::Io {
                path: self.path.clone(),
                source,
            });
        }
        file.sync_all().map_err(|source| AuditError::Io {
            path: self.path.clone(),
            source,
        })?;
        let after = Cache {
            generation: cache.generation,
            length: cache.length + frame,
            boundary: self.boundary(&mut file, cache.length + frame)?,
            person: cache.person,
            peer: cache.peer,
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

    /// Every complete entry, in the order they were written.
    ///
    /// The peer-driven part is a record of recent activity, and how far back it reaches depends on
    /// how busy the machine is: [`Self::removed`] says how much has given way. A log that is not
    /// there is an empty one.
    pub fn entries(&self) -> Result<Vec<Entry>, AuditError> {
        let _held = self.hold(true)?;
        let Some(file) =
            private::open_private(&self.path).map_err(|error| opened_error(&self.path, error))?
        else {
            return Ok(Vec::new());
        };
        let bytes = capped(file, READ_LIMIT, &self.path)?;
        Header::decode(&bytes, &self.path)?;
        let mut entries = Vec::new();
        walk_frames(
            &bytes[HEADER_LEN..],
            HEADER_BYTES,
            &self.path,
            |entry, _, _| entries.push(entry.clone()),
        )?;
        Ok(entries)
    }

    /// How many entries each part has given way over this log's life.
    ///
    /// The counters are in the header, which no frame and no eviction can reach, so they survive
    /// the flood that caused them. A log that is not there has given nothing away.
    pub fn removed(&self) -> Result<Removed, AuditError> {
        let _held = self.hold(true)?;
        let Some(file) =
            private::open_private(&self.path).map_err(|error| opened_error(&self.path, error))?
        else {
            return Ok(Removed::default());
        };
        let header = read_header(&file, &self.path)?;
        Ok(Removed {
            person: header.person_removed,
            peer: header.peer_removed,
        })
    }

    /// Take the lock file, creating it when it is absent, and hold it until the answer drops.
    ///
    /// `shared` is a read: it takes the lock shared, so it waits for a write and writes wait for
    /// it, which is what keeps a read from seeing an append half written. A read asks nothing of
    /// the lock file and cannot be refused by it: one that is absent, a link, reachable by another
    /// account, or that will not take the lock leaves the log read unlocked, because reading
    /// always works and what the shared lock adds is only that no append is half written under the
    /// read — a torn tail the reader's own descriptor tolerates anyway.
    ///
    /// A write keeps the rule the rest of this crate keeps: a lock file another account can reach is
    /// refused, with the file named and the command that fixes it. The tolerance is the reader's and
    /// only the reader's, because an account that can open the lock file can hold it and stall every
    /// decision, while a read it slips past changes nothing the log says.
    fn hold(&self, shared: bool) -> Result<Option<File>, AuditError> {
        if shared {
            let Some(lock) = private::open_private(&self.lock).ok().flatten() else {
                return Ok(None);
            };
            if lock.lock_shared().is_err() {
                return Ok(None);
            }
            return Ok(Some(lock));
        }
        let lock = self.lock_file()?;
        lock.lock().map_err(|source| AuditError::Io {
            path: self.lock.clone(),
            source,
        })?;
        Ok(Some(lock))
    }

    /// The lock file opened for writing, created empty when it is not there.
    fn lock_file(&self) -> Result<File, AuditError> {
        private::open_or_create_private(&self.lock).map_err(|error| opened_error(&self.lock, error))
    }

    /// Open the log for writing, creating it with this handle's budgets when it is absent.
    ///
    /// The create is the private temporary file and the publish that never replaces, so the log
    /// carries the rule before its first byte lands and a log another process created in the same
    /// instant is that process's.
    fn ensure(&self) -> Result<File, AuditError> {
        if let Some(file) =
            private::repair_private(&self.path).map_err(|error| opened_error(&self.path, error))?
        {
            return Ok(file);
        }
        let header = Header::fresh(self.budgets).encode();
        private::create_private(&self.path, ".audit.", &header)
            .map_err(|error| created_error(&self.path, error))?;
        self.opened(private::repair_private(&self.path))
    }

    /// The log's header, read from the descriptor.
    ///
    /// A file shorter than the header whose bytes are the header's own start is a create that was
    /// interrupted inside it: it holds no entry, so it is given a whole header rather than refused,
    /// because a half-written header that refused for ever would make the log impossible to open.
    /// A file shorter than the header that is not its start is corruption.
    fn header_of(&self, file: &mut File) -> Result<Header, AuditError> {
        let length = self.length(file)?;
        if length < HEADER_BYTES {
            self.whole_header(file, length)?;
        }
        read_header(file, &self.path)
    }

    /// Give a file shorter than the header a whole one, when what is there is the header's start.
    fn whole_header(&self, file: &mut File, length: u64) -> Result<(), AuditError> {
        let header = Header::fresh(self.budgets).encode();
        let mut there = vec![0u8; usize::try_from(length).unwrap_or(0)];
        file.seek(SeekFrom::Start(0))
            .map_err(|source| AuditError::Io {
                path: self.path.clone(),
                source,
            })?;
        file.read_exact(&mut there)
            .map_err(|source| AuditError::Unreadable {
                path: self.path.clone(),
                source,
            })?;
        if !header.starts_with(&there) {
            // A short file that opens with the magic and another build's version byte is that
            // fact, not a truncated start: naming both numbers is what a person can act on.
            if let Some(&version) = there.strip_prefix(MAGIC).and_then(<[u8]>::first)
                && version != VERSION
            {
                return Err(AuditError::Malformed {
                    path: self.path.clone(),
                    detail: version_detail(version),
                });
            }
            return Err(AuditError::Malformed {
                path: self.path.clone(),
                detail: "the file is shorter than the log's header and is not its start".to_owned(),
            });
        }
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
        // The caller reads the header from this descriptor next, and a write leaves the cursor at
        // its end.
        file.seek(SeekFrom::Start(0))
            .map_err(|source| AuditError::Io {
                path: self.path.clone(),
                source,
            })?;
        Ok(())
    }

    /// The eight bytes that end at `at`, or zeros when the log is not that long.
    ///
    /// The cache holds them as a hint that the prefix it counted is still the file's: a compaction
    /// moves every frame it keeps, and a log deleted and created again usually has different bytes
    /// at the same offset. It is a hint and not a proof — eight bytes can coincide — which is why a
    /// walk that began at the cache never cuts a tail or refuses: one that comes out anything but
    /// clean is thrown away and the log is walked from its header instead.
    fn boundary(&self, file: &mut File, at: u64) -> Result<[u8; 8], AuditError> {
        let mut bytes = [0u8; 8];
        if at >= 8 {
            file.seek(SeekFrom::Start(at - 8))
                .map_err(|source| AuditError::Io {
                    path: self.path.clone(),
                    source,
                })?;
            file.read_exact(&mut bytes)
                .map_err(|source| AuditError::Unreadable {
                    path: self.path.clone(),
                    source,
                })?;
        }
        Ok(bytes)
    }

    /// The cache, when it still describes this file: the same generation, a log no shorter than it
    /// counted and no longer than the cap its header states, and the same bytes at its boundary.
    ///
    /// The cap is part of it so that a hint which under-counted a part cannot outlive the room the
    /// parts have: past the cap the log is walked from its header, and [`AuditLog::append`] brings
    /// it back under the cap before it writes.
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
            && self.boundary(file, cache.length)? == cache.boundary;
        Ok(describes.then_some(cache))
    }

    /// Walk what this handle has not seen yet, cut a torn tail back, and answer what each part
    /// holds.
    ///
    /// Only a walk that began at the header cuts a torn tail back, refuses, or decides a compaction
    /// — [`AuditLog::append`] walks from the header before it makes room — so a hint taken of
    /// another file costs a walk and, at worst, mis-counts a part's bytes.
    fn scan(&self, file: &mut File, header: &Header) -> Result<Cache, AuditError> {
        let length = self.length(file)?;
        // A log longer than one torn entry past its cap is not a torn write: it is refused rather
        // than walked, so a hostile file cannot make this allocate.
        if length > READ_LIMIT {
            return Err(AuditError::TooLarge {
                path: self.path.clone(),
                bytes: length,
                cap: READ_LIMIT,
            });
        }
        if let Some(start) = self.cached(file, header, length)? {
            if let Ok((cache, None)) = self.walk(file, length, start) {
                return Ok(self.remembered(cache));
            }
            self.forget();
        }
        let (cache, torn) = self.walk(file, length, Cache::start(header))?;
        if let Some(whole) = torn {
            file.set_len(whole).map_err(|source| AuditError::Io {
                path: self.path.clone(),
                source,
            })?;
            file.sync_all().map_err(|source| AuditError::Io {
                path: self.path.clone(),
                source,
            })?;
        }
        Ok(self.remembered(cache))
    }

    /// Walk the log from `start` to its end: what each part holds, and the length the log is whole
    /// at when its tail is half written.
    fn walk(
        &self,
        file: &mut File,
        length: u64,
        start: Cache,
    ) -> Result<(Cache, Option<u64>), AuditError> {
        let tail = length.saturating_sub(start.length);
        let mut bytes = Vec::with_capacity(usize::try_from(tail).unwrap_or(0));
        file.seek(SeekFrom::Start(start.length))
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
            person,
            peer,
        };
        Ok((cache, torn))
    }

    /// The cache, kept for the next walk.
    fn remembered(&self, cache: Cache) -> Cache {
        self.remember(cache);
        cache
    }

    /// Rewrite the log without the entries of `short`'s part that give way, and publish it.
    ///
    /// The survivors keep their order and their bytes; the header goes on to the next generation,
    /// counts what gave way, and keeps the file's own budgets. The whole file is written to a
    /// private temporary file beside the log, flushed, and published with a replacing rename, so a
    /// crash before the rename leaves the previous log intact.
    ///
    /// The caller holds the lock file exclusively, and no descriptor of the log is open while the
    /// rename lands — this one is dropped first and no reader that took the lock is inside one — so
    /// nothing is appended to the file being replaced and the publish is the same call on every
    /// platform.
    fn compact(
        &self,
        mut file: File,
        header: &Header,
        short: &Shortfall,
    ) -> Result<(), AuditError> {
        let length = self.length(&file)?;
        if length > READ_LIMIT {
            return Err(AuditError::TooLarge {
                path: self.path.clone(),
                bytes: length,
                cap: READ_LIMIT,
            });
        }
        let mut bytes = Vec::with_capacity(usize::try_from(length).unwrap_or(0));
        file.seek(SeekFrom::Start(0))
            .map_err(|source| AuditError::Io {
                path: self.path.clone(),
                source,
            })?;
        (&mut file)
            .take(length)
            .read_to_end(&mut bytes)
            .map_err(|source| AuditError::Unreadable {
                path: self.path.clone(),
                source,
            })?;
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
        let mut temp = private::private_temp(&self.path, ".audit.")
            .map_err(|error| created_error(&self.path, error))?;
        temp.write_all(&kept).map_err(|source| AuditError::Io {
            path: self.path.clone(),
            source,
        })?;
        temp.as_file().sync_all().map_err(|source| AuditError::Io {
            path: self.path.clone(),
            source,
        })?;
        // The log's own descriptor is dropped before the rename, and every reader that took the
        // lock has finished, so no append can land in the file being replaced. A reader that could
        // not take the lock may be inside the old file; the rename leaves it reading the file it
        // opened, whole, and the next reader opens the new one.
        drop(file);
        temp.persist(&self.path).map_err(|error| AuditError::Io {
            path: self.path.clone(),
            source: error.error,
        })?;
        // The file under the path is new, and what this handle knew was the file it replaced.
        self.forget();
        Ok(())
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

    /// Remember what this handle last saw the log whole at.
    fn remember(&self, cache: Cache) {
        *self.cache.lock().expect("the log's cache is not poisoned") = Some(cache);
    }

    /// Forget it, so the next walk starts at the header.
    fn forget(&self) {
        *self.cache.lock().expect("the log's cache is not poisoned") = None;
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

/// One frame as a walk found it.
struct Frame {
    /// Where the frame starts in the file.
    offset: u64,
    /// The frame's length, its four-byte length word included.
    size: u64,
    /// Which part the entry belongs to.
    part: Part,
    /// The peer whose behaviour caused it.
    peer: Fingerprint,
}

/// What a part is short of, when the entry being written does not fit it.
struct Shortfall {
    /// The part the entry belongs to.
    part: Part,
    /// The peer whose behaviour caused it, when one did: the first entries to give way are its own.
    peer: Option<Fingerprint>,
    /// The bytes the part held when the file was walked.
    used: u64,
    /// The bytes the part may hold.
    budget: u64,
    /// The entry being written, its length word included.
    frame: u64,
}

impl Shortfall {
    /// What must give way before `frame` is written, if anything.
    ///
    /// The entry's own part when it has no room for the entry. Otherwise the part over its budget
    /// when the log is over the cap its header states: a hint that under-counted a part can leave
    /// one part over and the other under, and an append to the under one would carry the file on
    /// past the cap until a read refused it. The part that is over gives way, so the log comes back
    /// under its cap; the entry did not cause that overflow, so no peer is charged for it.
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

/// What a compaction takes out.
struct Eviction {
    /// One flag per frame: whether it gives way.
    gone: Vec<bool>,
    /// How many entries of the person's part gave way.
    person: u64,
    /// How many entries of the peer-driven part gave way.
    peer: u64,
}

/// Which frames give way so that `short`'s part has room for the entry, or the log has room under
/// its cap.
///
/// The peer-driven part charges the peer whose behaviour caused the overflow first, out of its own
/// history, and stops once a quarter of the part's budget is free: that is what keeps a peer with a
/// history of its own from rewriting the log for every entry. A peer whose history is shorter than
/// that quarter gives all of it. Whatever the entry still needs after that comes from the oldest of
/// the part — all of it when the peer had no history, and only the rest when its history was smaller
/// than the entry — so a peer with nothing of its own takes as little of another peer's activity as
/// the overflow forces, and no person's entry is ever among the candidates of this part.
///
/// The person's part, and a peer-driven entry whose act names no peer, free a quarter of the budget
/// with nothing to charge first. At least one entry always gives way, and a single frame always
/// fits, because a part's budget holds one whole entry.
fn victims(frames: &[Frame], short: &Shortfall) -> Eviction {
    let target = short.budget - short.budget / 4;
    // The peer whose behaviour caused the overflow, when the act names one: only the peer-driven
    // part charges one, and an act that names no peer has nothing to charge.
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
    // With a peer to charge and nothing of its own left, only what the entry needs comes out of
    // the part; with no peer to charge, the batch goes on to a quarter as a part's does.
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

/// The header of the log, read from a descriptor that is at least a whole header long.
fn read_header(file: &File, path: &Path) -> Result<Header, AuditError> {
    let mut bytes = Vec::with_capacity(HEADER_LEN);
    file.take(HEADER_BYTES)
        .read_to_end(&mut bytes)
        .map_err(|source| AuditError::Unreadable {
            path: path.to_owned(),
            source,
        })?;
    Header::decode(&bytes, path)
}

/// Walk every complete frame, validating each entry, and answer where a torn tail starts.
///
/// `base` is where `body` starts in the file, so a frame's offset is the file's own. A malformed
/// frame with complete frames after it is corruption: it is refused. Only the last frame may be
/// incomplete, and its offset is what an append cuts the file back to. The walk hands each entry
/// to `on_frame` with its offset and its length, so a caller that needs only the counts keeps no
/// vector of a dense log — hundreds of thousands of small entries — and one that needs them
/// collects them.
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
            // A complete length word this build never writes is corruption: a partial
            // write can only leave fewer than four bytes, or a body short of the length
            // those four name.
            return Err(AuditError::Malformed {
                path: path.to_owned(),
                detail: format!(
                    "the entry at byte {} names a length of {length}",
                    base + offset as u64
                ),
            });
        }
        let length = length as usize;
        let Some((frame, after)) = after.split_at_checked(length) else {
            return Ok(Some(base + offset as u64));
        };
        let entry = decode_entry(frame).map_err(|detail| AuditError::Malformed {
            path: path.to_owned(),
            detail,
        })?;
        on_frame(&entry, base + offset as u64, 4 + length as u64);
        rest = after;
        offset += 4 + length;
    }
    Ok(None)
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
    spoken: Option<u8>,
    theirs: Option<u8>,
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
                field_tag::SPOKEN => fields.spoken = Some(one_byte(tag, body)?),
                field_tag::THEIRS => fields.theirs = Some(one_byte(tag, body)?),
                // An act field this build does not read is refused, never guessed.
                _ => return Err(field_detail(tag, "is not a field this build reads")),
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
    put_field(act, field_tag::STEP, &[refusal.wire_step().as_byte()])?;
    let reason = match refusal {
        Refusal::NotAuthenticated => refusal_code::NOT_AUTHENTICATED,
        Refusal::NotPaired => refusal_code::NOT_PAIRED,
        Refusal::Closed => refusal_code::CLOSED,
        Refusal::TrustWithdrawn => refusal_code::TRUST_WITHDRAWN,
        // No live decision records this: a record read failure is a `RightsError`. The arm keeps
        // the mapping total, beside the code that reads it back.
        Refusal::RecordUnusable { .. } => refusal_code::RECORD_UNUSABLE,
        Refusal::NoRight { .. } => refusal_code::NO_RIGHT,
        Refusal::RightWithdrawn { .. } => refusal_code::RIGHT_WITHDRAWN,
        Refusal::RightEnded { .. } => refusal_code::RIGHT_ENDED,
        Refusal::Floor { .. } => refusal_code::FLOOR,
        Refusal::NotSupplied { .. } => refusal_code::NOT_SUPPLIED,
        Refusal::FloorBroken => refusal_code::FLOOR_BROKEN,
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

fn decode_act(body: &[u8]) -> Result<Act, String> {
    let (&code, fields) = body.split_first().ok_or("the act names no code")?;
    if code == 0 {
        return Err("the act code is zero".to_owned());
    }
    if !(code::GRANTED..=code::VERSION_REFUSED).contains(&code) {
        return Err(format!(
            "the act code is {code}, which this build does not write"
        ));
    }
    // A code this build knows but whose fields it cannot read is refused, never guessed and
    // never dropped: the log is exact.
    decode_known_act(code, fields)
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
        code::VERSION_REFUSED => Ok(Act::VersionRefused {
            peer: fields.peer.ok_or("the act names no machine")?,
            spoken: fields.spoken.ok_or("the act names no spoken version")?,
            theirs: fields.theirs.ok_or("the act names no peer version")?,
        }),
        _ => Err(format!(
            "the act code is {code}, which this build does not write"
        )),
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
        (step, reason) => Err(format!(
            "the refusal's step {step:?} and reason {reason} do not go together"
        )),
    }
}

/// Why the log could not be read, written or believed.
#[derive(Debug)]
#[non_exhaustive]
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
    /// An entry larger than a part's budget, or a file past what this build can read.
    ///
    /// `bytes` is what the file holds, or what the entry the caller tried to write would take;
    /// `cap` is the limit it passes. Neither can be produced by this build's own writes: every
    /// part's budget holds one whole entry, and a log over its cap is brought back under it by the
    /// next append.
    TooLarge { path: PathBuf, bytes: u64, cap: u64 },
}

impl AuditError {
    /// Whether this is a fault of the moment that another attempt may pass, rather than a
    /// decision a person must act on.
    ///
    /// The name is [`crate::peer::RecordError::deferrable`]'s, so one word means one
    /// thing across the crate, and the rule is that one: what this machine could not reach this
    /// instant is retried, and a state somebody must change is not. Two answers are a fault of the
    /// moment: [`Self::Unreadable`] is the operating system refusing the read — the bytes were not
    /// seen — and [`Self::Io`] is the same refusal on a write, so the entry was not written. A log
    /// has no `Busy` of its own: the lock it takes is `audit.lock` beside it, and it waits rather
    /// than refusing. It has no directory inside the root that can go missing by itself either,
    /// so it has no `Gone` to retry, and [`Self::RootMissing`] is not here: it is
    /// `AuditLog::open`'s refusal of a root that is not a directory, which a caller must see
    /// rather than retry.
    ///
    /// Everything else is a decision: a log another account can read, bytes that are not a log,
    /// and a file or an entry past what this build can read. An access list the platform refused to
    /// read is the one [`Self::Insecure`] that is a fault of the moment: the rule has no finding,
    /// and reading it again may have one.
    #[must_use]
    pub fn deferrable(&self) -> bool {
        match self {
            Self::Unreadable { .. } | Self::Io { .. } => true,
            Self::Insecure { reason, .. } => !reason.person_can_help(),
            Self::RootMissing { .. } | Self::Malformed { .. } | Self::TooLarge { .. } => false,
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
            Self::Unreadable { path, source } => {
                write!(f, "{} cannot be read: {source}", path.display())
            }
            Self::Insecure { path, reason } => {
                write!(f, "{} {}: {reason}", path.display(), reason.fault())?;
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
            | Self::TooLarge { .. } => None,
        }
    }
}

impl AuditError {
    /// Whether a person's act can change this: the one question every failure answers the same way.
    ///
    /// A fault [`Self::deferrable`] calls the moment's is the machine's to retry, a root the host
    /// mistyped is the host's to correct, and an access rule that refused the log answers as its
    /// reason does — an access list the platform could not read is the moment's too. Everything
    /// else is a person's to repair.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Insecure { reason, .. } => reason.person_can_help(),
            Self::RootMissing { .. } => false,
            other => !other.deferrable(),
        }
    }
}

impl WriteRefusal {
    /// Whether a person's act can change this: the one question every failure answers the same way.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        false
    }
}

impl RefusedReason {
    /// Whether a person's act can change this: the one question every failure answers the same way.
    ///
    /// The reason is the receiver's own decision, and a floor it was given or a supply it does not
    /// have decides as many of those as a right a person could grant. The answer that holds for
    /// every refusal this reason stands for is that no person's act is promised to change it; the
    /// refusal's own answer says which, where a host has the refusal.
    #[must_use]
    pub const fn person_can_help(self) -> bool {
        false
    }
}
