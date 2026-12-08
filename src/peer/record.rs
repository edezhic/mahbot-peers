//! The durable peer record: one file per peer under the storage root.
//!
//! # What a record is
//!
//! One file per peer in a `peers/` directory beside the key file. The peer's name is the
//! digest of its public key, and the key is a fact of the record: a record a person paired
//! keeps the key the comparison attested, so the name on file is provably the digest of a key
//! this machine saw rather than a bare string. The two are never trusted apart — every read
//! recomputes the digest of the key and refuses a record that claims a name its key does not
//! answer to.
//!
//! # The bytes
//!
//! `mahbot-peer-record`, one version byte, then fields: `[tag][len u16 big-endian]
//! [body]`. The tags are `0x01` the name (the 32-byte digest), `0x02` the pairing
//! moment (8, seconds), `0x03` the failures (1), `0x04` the attempt (8 expiry,
//! 4 lifetime seconds), `0x05` the trust withdrawal's moment (8), `0x06` the binding
//! (`peer::access`'s body), `0x07` the claim (the other side's fact, as this build writes one),
//! `0x08` one default marker (the pair's assistant as a label and 8 seconds, or a zero
//! length where the marker is the peer with no binding), `0x09`
//! one right (`peer::access`'s body), `0x0a` the most recent withdrawal's moment
//! (8), kept after a return so the action memory knows what to forget, `0x0b` the
//! addresses (a count and that many addresses, newest first), `0x0c` the moment each
//! remembered address last answered (a count, then an address and 8 seconds per entry, one for
//! every address `0x0b` lists), `0x0d` the addresses a handshake disproved (a count and
//! that many addresses, newest first), and `0x0e` the peer's public key (1334 bytes, the digest
//! of which is `0x01`). The file is named by the 64 lowercase hex characters of the name.
//!
//! # The format is versioned, and exact
//!
//! A change to the format would silently un-pair every machine, so it is versioned: the version
//! this build writes is the only one it reads, and any other is refused, naming the file and both
//! versions. A field tag this build does not know is refused the same way: there is no additivity
//! and no forward compatibility, and the file is never rewritten. The other refusals are a record
//! that cannot be parsed and a record reachable by accounts other than the product's.
//!
//! A record this build did not write is refused, naming the file: a field it always writes is
//! missing, a field it writes at most once appears twice, a name that is not the file's, an address
//! listed twice, an address with no moment beside it or a moment naming an address the record does
//! not list, a disproved address still listed, a field only a pair holds with no pairing moment
//! beside it, a record that says it is a pair with no key on file, a withdrawal with no last
//! moment at least as late or with a right or a default still standing, a stored fact that is not
//! the bytes this build writes, or a key that is not the digest the record is named under. The
//! repair is deleting that file and pairing again — never editing it by hand, because a
//! hand-written record is a shape this build never writes and cannot vouch for.
//!
//! # What it guarantees
//!
//! - **Atomic publish.** A record is written beside its own path, flushed, and
//!   published by one rename, so a reader never sees a half-written file and a
//!   crash leaves the previous record in place. Every write is flushed before the
//!   rename, the address hint included: a rename of an unflushed file can leave an
//!   empty or torn record that this build then refuses to open. The directory entry
//!   itself is not fsynced, as the key file's is not: a power loss in the instant
//!   after a publish can lose the record, which costs a comparison, not a wrong one.
//! - **A write never removes a completed pairing.** Every write takes the records directory's
//!   one lock file, re-reads the file and merges conservatively: a pairing is never
//!   removed, a failure count is only ever lowered by a person's reset, and a writer never
//!   overwrites a peer it did not touch — one file per peer is what makes that structural. The
//!   lock is `peers/lock`, held across the whole re-read and publish, so the second process a
//!   self-update leaves on the root cannot lose or corrupt a write. It is taken before this
//!   store's own write guard, so the store holds nothing else while it tries the lock, and what a
//!   writer does with a held lock is [`Locking`]'s. A fact about an address is written when it
//!   can be, and held in this store rather than waited for. Why it is one lock for the directory
//!   and not one per peer is [`store::LOCK`]'s. A record that cannot be read is a typed refusal;
//!   the store does not open over it.
//! - **A person's act is locked, then recorded, then written.** `RecordStore::locked` is how
//!   the rights layer writes one: the lock is taken first, so an act that cannot have it is
//!   refused before anything is written; the audit entry is appended next; the record is
//!   published last. What that order leaves in the log — for an act a crash cut short and for one
//!   whose write the record refuses — is the audit log's *Why written before*.
//! - **A write never produces a file this build cannot read.** A record that would
//!   grow past `MAX_RECORD_BYTES` is refused before anything is written, so a rewrite of a
//!   record left near the cap cannot turn into a file the next open refuses.
//!   The cap is not part of the format, so a build that raises it reads what a lower cap
//!   wrote, but not the reverse: a record that grew past the lower cap is a record that
//!   build refuses, and with it the store. A restored or copied root, and the two processes a
//!   self-update window keeps on one root, both put a lower-cap build in front of a higher-cap
//!   record.
//! - **A ceremony with a stranger leaves nothing behind.** An unfinished attempt is
//!   recorded on the peer's record so it can expire; when the attempt ends and the
//!   record holds nothing else — no pairing moment, no failure, no remembered address (a
//!   disproved one alone is nothing to keep) — the file is removed, and nothing named by
//!   that peer is left in `peers/`, because the directory's lock is one file for all records. The
//!   machine runner drops expired attempts with [`RecordStore::prune_expired`] at start-up and on
//!   its cadence, which removes a record left holding nothing: a machine with a beacon session can
//!   therefore start many ceremonies but cannot grow `peers/` one file per invented identity, and
//!   a crash leaves one behind only until the next `prune_expired` call.
//! - **Privacy.** A record is reachable only by the account the product runs as,
//!   with the key file's rule, Windows allowed set included; the `peers/` directory
//!   is held to the same rule, because a directory another account can write lets it
//!   delete a record. The directory is created here, so it is hardened here before
//!   the rule reads it — a fresh directory inherits what the platform gave it. A
//!   record or directory reachable by anyone else is refused loudly, never trusted.
//! - **The root must exist, and a root that goes away is a fault and never a decision.**
//!   It is never created, and a `peers/` directory that is not private is never used: a
//!   mistyped or deleted root fails loudly at start-up instead of answering an empty set that
//!   looks like a machine which knows nobody. A `peers/` directory that goes away under a store
//!   that is already open is [`RecordError::Gone`] — a fault of the moment, retried, and never a
//!   record that says the pair is not trusted. Only a present `peers/` with no record for the peer
//!   means "not paired".
//! - **No silent trust.** A record that cannot be read, that is insecure, or whose
//!   bytes are not a record is a typed refusal naming the file; it never becomes a
//!   pairing. A one-sided record is not a contradiction to be resolved here: the
//!   ceremony sees that the other side does not hold the pair and runs the comparison
//!   again.
//! - **The library never reads a clock.** Every moment is a [`Timestamp`] the
//!   caller supplies; an attempt's lifetime is recorded with the attempt, so the
//!   expiry a record carries is the one it was made with, not one recomputed from a
//!   configuration that may have changed since.
//!
//! # The self-update window
//!
//! A self-update leaves two processes on one root for a few seconds, and the record is what
//! survives that window: the merge above re-reads the file under the directory's lock, so a pairing
//! written by either process is what the other reads. A live connection does **not** survive the
//! window: the two processes share no socket, and a record, not a connection, is what is durable —
//! whichever process ends up running re-dials the pair.
//!
//! # The connection level's own rules
//!
//! - **The binding is this machine's own record of the pair, the claim is a claim.** [`Binding`]
//!   is written only by the machine whose pair it is — the one that decided which assistant the
//!   peer is connected to, or the one that bound itself to the assistant the far side's claim
//!   names. The other side keeps the fact it was shown as a claim, re-encoded into the bytes this
//!   build writes, and the claim grants nothing: it names the pair — [`PeerRecord::pair`] falls
//!   back to it when this machine bound none — and what that pair is allowed is this machine's own
//!   decision.
//! - **A claim keeps the newer decision.** A fact whose moment is older than the one
//!   on file is ignored, so a re-delivered stale fact cannot undo a rebind.
//! - **The default acts once per pair.** Its marker is written with its one grant, and
//!   a right a person withdrew or one that ended stays on file — its presence is what
//!   stops the default re-creating it. A trust withdrawal removes the rights and the
//!   markers, which is what lets a return issue the default again.
//! - **A withdrawal is not a right's withdrawal.** A trust withdrawal makes the peer
//!   untrusted, which refuses its next handshake and stops the connection manager
//!   reaching for it; the removal of the rights it held is the same act's other half,
//!   and [`crate::peer::Rights::withdraw_trust`] is the only caller of both. A right or a
//!   default that would land beside the flag — another process's write racing the withdrawal —
//!   is refused rather than written ([`RecordError::TrustWithdrawn`]), so the file never holds
//!   the shape its own read refuses.
//!   The rights layer is the only writer of rights and of the binding, so no right
//!   changes without its entry in `peer::audit`. The received claim is the connection
//!   manager's write — [`RecordStore::record_claim`] — and it is never a right.
//! - **A decision re-reads.** [`RecordStore::reread`] is what
//!   [`crate::peer::Rights`] calls before every question and every write, so a
//!   right withdrawn by another process on this root refuses the next question on this
//!   one. The merge above is conservative for facts that only grow; a right can stop,
//!   so the read is what keeps the answer fresh.
//!
//! The store's writes are small blocking file operations, like the key file's one
//! create: a caller runs them where blocking is allowed.
//!
//! Who the person was is the product's fact, not the network's: the record says that
//! a comparison happened and when, and the product says which person made it.

// The record's own readings — the pairing moment, the last address, the withdrawal — are what
// the rig reaches through `internals`; a default build reads them through the layers that act on
// them.
#![cfg_attr(not(feature = "internals"), allow(dead_code))]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock, RwLockWriteGuard};
use std::time::Duration;

use crate::hex;
use crate::identity::access::Insecurity;
use crate::identity::{FINGERPRINT_LEN, Fingerprint, PeerId, PublicKey};
use crate::peer::access::{
    Binding, Capability, Claim, Fact, FactError, Label, Pair, Right, Standing,
};
use crate::peer::address;
use crate::peer::store::{self, Fault, LOCK_ATTEMPTS, Lock, Locking, ONE_ATTEMPT};
use crate::peer::tlv;
use crate::private;
use crate::tls::PeerPolicy;

/// The directory under a storage root that holds the records.
const PEERS_DIR: &str = "peers";

/// The record file's extension. A file in `peers/` without it is ignored — a
/// desktop's metadata or an operator's note is not a record. A file with it must be
/// a record: a name that is not a key, or bytes that are not a record, are refused,
/// because a file that claims to be a record and is not one is exactly what must not
/// be silently trusted.
const RECORD_EXTENSION: &str = "record";

/// The bytes every record opens with.
const MAGIC: &[u8] = b"mahbot-peer-record";

/// The record format this build writes.
///
/// A name is a digest rather than a key, and the peer's public key is a fact of its own (tag
/// `0x0e`). The version this build writes is the only one it reads; any other is refused, naming
/// the file and both versions.
const VERSION: u8 = 1;

/// The most addresses the peer record keeps for one peer; newest first.
///
/// Bounded so a peer that moves cannot grow the file without limit.
///
/// This is a permanent format bound, like the shape of a right's body: a reader refuses a count
/// above it as malformed, which stops the pair. A later build that needs more addresses raises the
/// format's version and ships the migration with it, because a record of another version is refused
/// outright; raising the bound inside this version would write records this build itself refuses.
pub const MAX_REMEMBERED_ADDRESSES: usize = 4;

/// The list's count is one byte on the wire, and every write path cuts the list here: a bound
/// that stopped fitting would write a record this build refuses to read back.
const _: () = assert!(MAX_REMEMBERED_ADDRESSES <= u8::MAX as usize);

/// How many peers' address facts this store holds in memory while a write of their record has not
/// landed.
///
/// A held fact is memory rather than a file, so this is a bound on a rare and short-lived state —
/// except when the records' directory itself is gone, or when the peer's record is never read or
/// written again, where a fact waits for the life of the process rather than for a lock. Sixteen
/// peers with up to four addresses each is far more than a self-update window's contention
/// produces, and the bound is a constant rather than a count of loaded records so that it does not
/// grow with the peers a machine knows. A fact that does not fit is dropped. A lost disproof costs
/// one dial that meets the wrong key again. A lost proof costs more: the record keeps the moment
/// the address already had, so a disproof newer than that moment removes an address this machine
/// has since proved; and an address the record did not hold at all is never remembered, so the next
/// dial has to learn it again.
pub const MAX_HELD_PEERS: usize = 16;

/// One fact about an address whose write has not landed yet.
///
/// Both directions are held for the same reason: a fact the file does not carry yet must still
/// decide what this machine dials, and a fact that is newer than the file's must win when the write
/// finally lands. A proof is held too, because a proof whose write met another writer's lock would
/// otherwise be forgotten, and an older disproof written after it would then be believed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AddressFact {
    /// The address the fact is about.
    address: SocketAddr,
    /// When the fact was learned.
    at: Timestamp,
    /// A completed handshake proved the address when this is set; a dial met another machine's key
    /// or another build of this one there when it is clear.
    proved: bool,
}

/// The most bytes a record may have. The machine level alone is about 2.7 KiB — the name, the
/// peer's 1334-byte public key, the moments, up to four addresses at the widest an address
/// encoding goes, a moment beside each remembered address, and up to four disproved addresses;
/// the connection level adds a binding, a claim, one default marker per pair and five rights per
/// pair, and a machine moved between assistants keeps the pairs it left. Nine pairs with every
/// right a person can grant, every label at its own cap, still fit beside the binding and the
/// claim — about 16.7 KiB — and a product's ordinary labels cost a fifth of that per pair, so a
/// machine that has moved between a few dozen assistants still fits. The cap is sized for the
/// post-quantum key, which is what the record carries beside the pairs a machine can hold; the
/// number of pairs is a product decision that a format change does not get to make. The cap
/// keeps a hostile file from being read into memory, and a write that would pass it is refused
/// rather than producing a file the next open cannot read.
pub const MAX_RECORD_BYTES: u64 = 20 * 1024;

/// The field tags.
mod tag {
    /// The peer's name: the 32-byte digest of its public key, and the file's name.
    pub const NAME: u8 = 0x01;
    pub const PAIRED_AT: u8 = 0x02;
    pub const FAILURES: u8 = 0x03;
    pub const ATTEMPT: u8 = 0x04;
    // The connection level, `peer::access`: trust withdrawn, the binding this
    // machine decided, the claim the other side's decision left here, one default
    // marker per pair, and one right per pair and capability.
    pub const WITHDRAWN: u8 = 0x05;
    pub const BINDING: u8 = 0x06;
    pub const CLAIM: u8 = 0x07;
    pub const DEFAULT: u8 = 0x08;
    pub const RIGHT: u8 = 0x09;
    /// The most recent withdrawal's moment, kept after a return.
    pub const LAST_WITHDRAWN: u8 = 0x0a;
    /// The addresses this machine remembers for the peer, newest first.
    pub const ADDRESSES: u8 = 0x0b;
    /// The moment each remembered address last answered, in the address list's order.
    pub const ADDRESS_MOMENTS: u8 = 0x0c;
    /// The addresses a handshake proved another machine's key at, or that answered with another
    /// build, newest first.
    pub const DISPROVED: u8 = 0x0d;
    /// The peer's public key: the 1334 bytes its name is the digest of.
    ///
    /// Stored beside the name and checked against it on every read, so the name on file is
    /// provably the digest of a key this machine saw rather than a bare string.
    pub const PUBLIC_KEY: u8 = 0x0e;
}

/// A moment the caller supplies. The library never reads a clock.
///
/// Whole seconds since the Unix epoch, because that is what a record can carry
/// portably and what the product already stores. A caller with a finer clock
/// rounds; a lifetime below one second is therefore recorded as zero and an
/// attempt made with it has already expired.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(u64);

impl Timestamp {
    /// Read a moment from whole seconds since the Unix epoch.
    #[must_use]
    pub const fn from_unix_seconds(seconds: u64) -> Self {
        Self(seconds)
    }

    /// The moment as whole seconds since the Unix epoch.
    #[must_use]
    pub const fn unix_seconds(self) -> u64 {
        self.0
    }

    /// This moment moved forward by `after`, saturating at the end of time.
    #[must_use]
    pub fn plus(self, after: Duration) -> Self {
        Self(self.0.saturating_add(after.as_secs()))
    }

    /// How much time is left until this moment, at `now`; zero once it has passed.
    #[must_use]
    pub(crate) fn remaining(self, now: Self) -> Duration {
        Duration::from_secs(self.0.saturating_sub(now.0))
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The limits a store applies, stated once so a record and a ceremony agree.
///
/// A value no machine can run with is refused — `max_failures` of zero, an attempt lifetime under
/// [`MIN_ATTEMPT_LIFETIME`] — and `Machine::open` judges them before anything is created, so a
/// machine refused for its limits leaves nothing behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    max_failures: u8,
    attempt_lifetime: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_failures: 3,
            attempt_lifetime: Duration::from_mins(15),
        }
    }
}

impl Limits {
    /// How many failed comparisons close the pair on this machine.
    #[must_use]
    pub const fn max_failures(self) -> u8 {
        self.max_failures
    }

    /// The same limits with this failure count. Three is the default; zero is refused.
    #[must_use]
    pub const fn with_max_failures(mut self, max_failures: u8) -> Self {
        self.max_failures = max_failures;
        self
    }

    /// How long an unfinished attempt stays unfinished.
    #[must_use]
    pub const fn attempt_lifetime(self) -> Duration {
        self.attempt_lifetime
    }

    /// The same limits with this attempt lifetime. Fifteen minutes is the default; a value under
    /// [`MIN_ATTEMPT_LIFETIME`] is refused.
    #[must_use]
    pub const fn with_attempt_lifetime(mut self, attempt_lifetime: Duration) -> Self {
        self.attempt_lifetime = attempt_lifetime;
        self
    }
}

/// The shortest attempt lifetime a machine can run with: below one second, an unfinished
/// attempt expires before a person can finish comparing the strings, so the record's
/// attempt guard would lock nothing.
pub const MIN_ATTEMPT_LIFETIME: Duration = Duration::from_secs(1);

/// Why the limits a store applies are ones no machine can run with.
///
/// Checked before anything is created: a limit is configuration, and a machine refused for
/// one leaves no key, no log and no directory behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LimitsError {
    /// The failure limit is zero, so every pair would be closed from its first read: no
    /// comparison a person made could ever confirm one.
    NoFailures,
    /// An attempt would expire before a person could finish comparing: a lifetime under
    /// [`MIN_ATTEMPT_LIFETIME`] is a lock that means nothing.
    AttemptLifetime {
        /// The lifetime the caller asked for.
        attempt_lifetime: Duration,
    },
}

impl fmt::Display for LimitsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoFailures => write!(
                f,
                "the failure limit is zero, so every pair is closed from its first read"
            ),
            Self::AttemptLifetime { attempt_lifetime } => write!(
                f,
                "the attempt lifetime {attempt_lifetime:?} is under the {MIN_ATTEMPT_LIFETIME:?} \
                 an attempt needs to mean anything"
            ),
        }
    }
}

impl std::error::Error for LimitsError {}

impl Limits {
    /// Refuse a limit no machine can run with.
    ///
    /// # Errors
    ///
    /// [`LimitsError::NoFailures`] when `max_failures` is zero, and
    /// [`LimitsError::AttemptLifetime`] when `attempt_lifetime` is under
    /// [`MIN_ATTEMPT_LIFETIME`].
    pub(crate) fn validate(self) -> Result<(), LimitsError> {
        if self.max_failures == 0 {
            return Err(LimitsError::NoFailures);
        }
        if self.attempt_lifetime < MIN_ATTEMPT_LIFETIME {
            return Err(LimitsError::AttemptLifetime {
                attempt_lifetime: self.attempt_lifetime,
            });
        }
        Ok(())
    }
}

/// An unfinished acquaintance, as the record carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attempt {
    /// When this attempt stops being one.
    pub expires_at: Timestamp,
    /// The lifetime it was made with, so a reader sees the value the expiry was
    /// computed from.
    pub lifetime: Duration,
}

impl Attempt {
    /// Whether the attempt has expired at `now`.
    fn expired(self, now: Timestamp) -> bool {
        now >= self.expires_at
    }
}

/// Why a pair is not trusted, when `PeerRecord::trusted` says it is not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Untrusted {
    /// A person withdrew this machine's trust in the peer.
    Withdrawn(PeerId),
    /// The pair is closed: the rule is `PeerRecord::is_closed`'s.
    Closed(PeerId),
    /// No person on this machine made the comparison.
    NotPaired(PeerId),
}

/// One peer as this machine remembers it.
///
/// Constructed by [`RecordStore`] only: a record is what a file says, and the
/// store is the one place that reads and writes one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRecord {
    name: PeerId,
    public: Option<PublicKey>,
    paired_at: Option<Timestamp>,
    /// The addresses this machine remembers for the peer, newest first. See
    /// [`Self::addresses`] for what may be written here and what leaves the list. An address in
    /// `disproved` is never in this list: a record that lists one in both is refused where it is
    /// read.
    addresses: Vec<SocketAddr>,
    /// When each remembered address last answered a completed handshake, keyed by address.
    ///
    /// One moment for every address in `addresses` and none for any other: this build writes one
    /// per listed address, and a record that lists an address without a moment, or names a moment
    /// for an address it does not list, is refused where it is read.
    learned: BTreeMap<SocketAddr, Timestamp>,
    /// Addresses this machine was told were the peer's and which answered with another machine's
    /// key, or with the peer's key and another build, newest first. The record does not offer them
    /// to a dial; see [`Self::disproved`].
    disproved: Vec<SocketAddr>,
    failures: u8,
    attempt: Option<Attempt>,
    /// When this machine withdrew its trust in the peer. The rights the peer held
    /// are removed by the same act; the binding is kept, because a return restores
    /// the acquaintance without a new comparison.
    withdrawn_at: Option<Timestamp>,
    /// The moment of the most recent withdrawal, kept after a return.
    ///
    /// A withdrawal is the repair for a full action memory, and it ends the peer's runner, so
    /// nothing is left to notice the moment it happened. What the action layer must forget is
    /// therefore read from here: anything recorded before this moment is gone whenever the layer
    /// next looks.
    last_withdrawn_at: Option<Timestamp>,
    /// The connection level this machine decided: which account on which instance,
    /// and to which assistant.
    binding: Option<Binding>,
    /// The other side's fact, in the bytes this build writes. Decoded by [`Self::claim`].
    claim: Option<Vec<u8>>,
    /// The pairs the default has acted for, with the moment it did, keyed by what this machine
    /// knows of the pair. The marker is what makes "the default never acts again" structural: a
    /// right a person withdrew stays on file and its marker with it, so no default re-creates it.
    ///
    /// `None` is this peer while this machine has bound nothing — the pair is then the far side's
    /// own claim, and a claim that renames itself must not earn a second default — and
    /// `Some(assistant)` is the pair a binding names.
    defaults: Vec<(Option<Label>, Timestamp)>,
    /// One right per pair and capability, the pair being the record's name and the
    /// right's assistant.
    rights: Vec<Right>,
}

impl PeerRecord {
    /// A record for `name` with nothing remembered yet.
    fn empty(name: PeerId) -> Self {
        Self {
            name,
            public: None,
            paired_at: None,
            addresses: Vec::new(),
            learned: BTreeMap::new(),
            disproved: Vec::new(),
            failures: 0,
            attempt: None,
            withdrawn_at: None,
            last_withdrawn_at: None,
            binding: None,
            claim: None,
            defaults: Vec::new(),
            rights: Vec::new(),
        }
    }

    /// The peer's fingerprint: the name the record is filed under, and the digest of
    /// [`Self::public_key`].
    #[must_use]
    pub const fn fingerprint(&self) -> Fingerprint {
        self.name
    }

    /// The peer's public key, once this machine has seen it.
    ///
    /// A record a person paired always has one — the comparison attests it — and a record an
    /// address fact created for a stranger has none, because nothing has proved one yet. A key
    /// on file is checked against the name on every read, so this cannot be a key that disagrees
    /// with the peer it is filed under.
    #[must_use]
    pub fn public_key(&self) -> Option<&PublicKey> {
        self.public.as_ref()
    }

    /// When a person made the comparison, if they did.
    #[must_use]
    pub const fn paired_at(&self) -> Option<Timestamp> {
        self.paired_at
    }

    /// Whether a person on this machine made the comparison.
    ///
    /// This is this machine's half of the pair. Whether the other machine holds it
    /// too is the ceremony's question: a one-sided record is still a record, and the
    /// ceremony runs the comparison again rather than treating it as both sides.
    #[must_use]
    pub const fn is_paired(&self) -> bool {
        self.paired_at.is_some()
    }

    /// The address this machine most recently proved for the peer.
    ///
    /// The first of [`Self::addresses`], which states what may be written and what leaves the
    /// list.
    #[must_use]
    pub fn last_address(&self) -> Option<SocketAddr> {
        self.addresses.first().copied()
    }

    /// Every address this machine remembers for the peer, the most recently proved first.
    ///
    /// The rule for what may be written is *the source address of an accepted connection the
    /// tie-break kept, or the address a dial completed at when that dial is the connection the
    /// pair kept*: a completed authenticated handshake is authenticated data — the peer answered
    /// at that address, with the key this machine trusts — and a dial that loses the tie-break
    /// writes nothing, so it cannot overwrite the address the pair's connection is at. It is
    /// **never** an address that arrived only as a hint from the network: not the caller's hint,
    /// not a candidate a peer named, and not the address the beacon observed. And it is never this
    /// machine's own appearance, which says where this machine is and nothing about the peer.
    ///
    /// An address leaves the list when a handshake at it proves a key which is not the peer's, or
    /// when it answers with the peer's key and another build of this one: the claim above is then
    /// disproved, so the address is dropped and the record does not offer it to a dial again. A
    /// fresh statement from the beacon, from the caller or from the peer is new knowledge and is
    /// tried once more, and a handshake there brings the address back.
    ///
    /// The order is the order the proofs were written in — with one clock that is newest first —
    /// and it is the order the addresses are reported in and the order they are evicted in, the
    /// last written last. It is not a schedule: a dial tries every address at once, and
    /// [`Self::learned_at`] is what says how fresh each one is. No address in
    /// [`Self::disproved`] is ever in this list.
    #[must_use]
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// When a completed handshake at `address` last confirmed it, if this record knows.
    ///
    /// Every address in [`Self::addresses`] has a moment: this build writes one for each and
    /// refuses a record that lists an address without one. `None` therefore means `address` is not
    /// one this record remembers, not that its age is unknown.
    #[must_use]
    pub fn learned_at(&self, address: SocketAddr) -> Option<Timestamp> {
        self.learned.get(&address).copied()
    }

    /// The moment this record proved `address` at, for an address it lists.
    pub(crate) fn moment_of(&self, address: SocketAddr) -> Timestamp {
        self.learned_at(address).expect(
            "every remembered address has a moment: `prove` writes one and the reader refuses \
             without",
        )
    }

    /// The addresses this machine was told were the peer's and which answered with another
    /// machine's key or another build of this one, newest first.
    ///
    /// The record does not offer them to a dial: they are out of [`Self::addresses`], so no dial
    /// reads them from memory again. A fresh statement from the beacon, from the caller or from the
    /// peer is new knowledge and may be tried once more, and a handshake there proves the address
    /// the peer's again, which is what brings it back.
    ///
    /// The list is what lets the manager say "this machine has nowhere left to dial" instead of a
    /// generic "the beacon does not know the peer": every address this machine remembered was
    /// disproved and the beacon knows nothing. It survives a restart once it has been written, as
    /// long as the record holds anything else; a record left holding nothing but disproved
    /// addresses is removed.
    #[must_use]
    pub fn disproved(&self) -> &[SocketAddr] {
        &self.disproved
    }

    /// Stop remembering `address` and remember that it was disproved, answering whether that
    /// changed anything.
    ///
    /// The address leaves [`Self::addresses`] with its moment and joins [`Self::disproved`],
    /// newest first and bounded like any other remembered address. A later handshake at the
    /// address puts it back through
    /// [`RecordStore::record_address`](crate::peer::RecordStore::record_address). Only
    /// [`Self::apply`] calls this, so a disproof is never applied without its moment being weighed
    /// against the proof on file.
    fn disprove(&mut self, address: SocketAddr) -> bool {
        let known = self.addresses.len();
        let disproved = self.disproved.clone();
        self.addresses.retain(|remembered| *remembered != address);
        self.learned.remove(&address);
        self.disproved = address::distinct(
            std::iter::once(address).chain(self.disproved.iter().copied()),
            MAX_REMEMBERED_ADDRESSES,
        );
        self.addresses.len() != known || self.disproved != disproved
    }

    /// Remember `address` as proved at `at`, answering whether that changed anything.
    ///
    /// The address becomes the head of [`Self::addresses`] with `at` as its moment, and it leaves
    /// [`Self::disproved`]. Only [`Self::apply`] calls this, and it has already refused a fact
    /// strictly older than a proof on file, so a moment never moves backwards here.
    fn prove(&mut self, address: SocketAddr, at: Timestamp) -> bool {
        let addresses = address::distinct(
            std::iter::once(address).chain(self.addresses.iter().copied()),
            MAX_REMEMBERED_ADDRESSES,
        );
        let learned = addresses
            .iter()
            .map(|remembered| {
                let known = if *remembered == address {
                    at
                } else {
                    self.moment_of(*remembered)
                };
                (*remembered, known)
            })
            .collect::<BTreeMap<_, _>>();
        let disproved = self.disproved.len();
        self.disproved.retain(|remembered| *remembered != address);
        let changed = addresses != self.addresses
            || learned != self.learned
            || self.disproved.len() != disproved;
        self.addresses = addresses;
        self.learned = learned;
        changed
    }

    /// Whether the record holds a proof of `address` strictly newer than `at`.
    ///
    /// A strictly newer proof wins whatever order the two facts arrive in: a disproof of `address`
    /// is refused by it, and so is a proof carrying an older moment. Two facts of one whole second
    /// are neither newer than the other, so the record keeps the one written last: a disproof
    /// written after a proof of the same moment removes the address, and a proof written after a
    /// disproof of the same moment brings it back.
    fn proves(&self, address: SocketAddr, at: Timestamp) -> bool {
        self.learned
            .get(&address)
            .is_some_and(|proved| *proved > at)
    }

    /// Fold one fact in, answering whether the record changed.
    ///
    /// A disproof is not applied to an address a proof on file answers with a strictly newer
    /// moment, and a proof is never dropped because an older disproof was written after it. A
    /// disproof carries no moment of its own — the disproved list is addresses only — so a
    /// proof always brings a disproved address back, whichever of the two was learned first.
    fn apply(&mut self, fact: AddressFact) -> bool {
        if self.proves(fact.address, fact.at) {
            return false;
        }
        if fact.proved {
            self.prove(fact.address, fact.at)
        } else {
            self.disprove(fact.address)
        }
    }

    /// Fold in the facts this store is holding for the peer, then the fact this write is about.
    ///
    /// The facts are applied oldest first, so each one prepended to the record's lists leaves them
    /// newest first. The stated fact replaces a held fact about the same address unless the held
    /// one is strictly newer; the held set already holds one fact per address, because
    /// [`RecordStore::hold`] keeps only the newest. Answers whether the record changed.
    fn absorb(&mut self, stated: Option<AddressFact>, held: &[AddressFact]) -> bool {
        let mut facts = held.to_vec();
        if let Some(stated) = stated {
            // A strictly newer held fact is the newer news and outranks the stated one.
            if !held
                .iter()
                .any(|held| held.address == stated.address && held.at > stated.at)
            {
                facts.retain(|held| held.address != stated.address);
                facts.push(stated);
            }
        }
        // Oldest first, so each fact prepended to the record's lists leaves them newest first.
        facts.sort_by_key(|fact| fact.at);
        let mut changed = false;
        for fact in facts {
            if self.apply(fact) {
                changed = true;
            }
        }
        changed
    }

    /// How many failed comparisons this machine has counted.
    #[must_use]
    pub const fn failures(&self) -> u8 {
        self.failures
    }

    /// The unfinished attempt, if one is recorded.
    #[must_use]
    pub const fn attempt(&self) -> Option<Attempt> {
        self.attempt
    }

    /// When this machine withdrew its trust in the peer, if it did.
    ///
    /// A withdrawn machine is not trusted: its next handshake is refused, the
    /// connection manager does not reach for it, and the rights it held are gone.
    #[must_use]
    pub const fn withdrawn_at(&self) -> Option<Timestamp> {
        self.withdrawn_at
    }

    /// Whether this machine has withdrawn its trust in the peer.
    #[must_use]
    pub const fn is_withdrawn(&self) -> bool {
        self.withdrawn_at.is_some()
    }

    /// The moment of the most recent withdrawal, kept after the trust returns.
    #[must_use]
    pub const fn last_withdrawn_at(&self) -> Option<Timestamp> {
        self.last_withdrawn_at
    }

    /// The connection level this machine decided, if it decided one.
    #[must_use]
    pub const fn binding(&self) -> Option<&Binding> {
        self.binding.as_ref()
    }

    /// The other side's fact, as this machine keeps it: a claim its person may be
    /// shown, never authority.
    ///
    /// `None` when no claim arrived. A claim is decoded and re-encoded before it is stored, and
    /// the record's read holds the stored bytes to that shape — [`Self::record_claim`] refuses
    /// bytes that are not a fact — so a claim on file always reads; a record this machine cannot
    /// read at all is that read's own refusal, not this answer.
    #[must_use]
    pub fn claim(&self) -> Option<Claim> {
        let bytes = self.claim.as_deref()?;
        let fact = Fact::decode(bytes).expect(
            "a claim is decoded before it is stored: the record's read refuses bytes that are not \
             a fact, naming the path, and record_claim refuses them naming the peer",
        );
        Some(fact.claim(self.name))
    }

    /// The pair this record names: its own binding when it has one, and the other side's
    /// claim otherwise.
    #[must_use]
    pub fn pair(&self) -> Option<Pair> {
        self.binding()
            .map(|binding| Pair::of_binding(self.name, binding))
            .or_else(|| self.claim().map(|claim| Pair::of_claim(&claim)))
    }

    /// Every right on file, for every pair.
    #[must_use]
    pub fn rights(&self) -> &[Right] {
        &self.rights
    }

    /// The rights on file for one pair.
    pub fn rights_of(&self, pair: &Pair) -> impl Iterator<Item = &Right> {
        self.rights
            .iter()
            .filter(move |right| right.assistant() == pair.assistant())
    }

    /// The right for one pair and capability, if one is on file.
    #[must_use]
    pub fn right(&self, pair: &Pair, capability: Capability) -> Option<&Right> {
        self.rights
            .iter()
            .find(|right| right.assistant() == pair.assistant() && right.capability() == capability)
    }

    /// When the default acted for the pair, if it did.
    ///
    /// The marker is keyed by what this machine knows of the pair: the bound pair when the record
    /// carries a binding, and the peer itself — `None` — when it carries none, because an unbound
    /// pair's assistant is the far side's own claim and a claim that renames itself must not earn
    /// a fresh default. When an unbound pair is later bound, the bound pair's default is what
    /// counts: the per-peer marker never grants anything on top of it.
    ///
    /// Absence means one thing: the default's one act is still owed. A machine that serves no
    /// "write to me" marks nothing when it is asked, so a return on a machine that has a delivery
    /// sink finishes the act instead of finding it done.
    #[must_use]
    pub fn default_spent(&self, pair: &Pair) -> Option<Timestamp> {
        let key = self.default_key(pair);
        self.defaults
            .iter()
            .find(|(stored, _)| *stored == key)
            .map(|(_, at)| *at)
    }

    /// The marker a default for `pair` is filed under: the bound pair's assistant when this
    /// machine decided one, and the peer with no binding otherwise.
    fn default_key(&self, pair: &Pair) -> Option<Label> {
        self.binding.as_ref().map(|_| pair.assistant().clone())
    }

    /// Whether this machine trusts the peer at `limits`: a person paired it, the pair
    /// is not closed, and its trust was not withdrawn.
    ///
    /// This is `untrusted` with the reason dropped: one predicate, so the handshake's
    /// read of the record on disk and the decision's read of the record it just re-read cannot
    /// drift apart.
    #[must_use]
    pub fn trusted(&self, limits: &Limits) -> bool {
        self.untrusted(limits).is_none()
    }

    /// Whether failed comparisons have closed the pair at `limits`.
    ///
    /// The rule, stated once: `max_failures` failed comparisons close the pair on this
    /// machine, and only a person's clear — [`crate::peer::Rights::clear_attempt_lock`] — opens
    /// it again; a restart does not. [`RecordStore::is_closed`] asks the same question of the
    /// stored record and [`crate::peer::Refusal::Closed`] is the refusal it becomes, so the
    /// count and the way out are kept here and every other site points at this one.
    #[must_use]
    pub const fn is_closed(&self, limits: &Limits) -> bool {
        self.failures >= limits.max_failures
    }

    /// Which of the three reasons [`Self::trusted`] rejected the pair, when it did.
    #[must_use]
    pub(crate) const fn untrusted(&self, limits: &Limits) -> Option<Untrusted> {
        if self.is_withdrawn() {
            Some(Untrusted::Withdrawn(self.name))
        } else if self.is_closed(limits) {
            Some(Untrusted::Closed(self.name))
        } else if self.is_paired() {
            None
        } else {
            Some(Untrusted::NotPaired(self.name))
        }
    }

    /// Whether a record with no pairing moment holds a field only a pair holds: its name, its
    /// failures, an attempt and its addresses are all a stranger's record carries, and every other
    /// field is written by an act that requires the pairing. A claim needs no clause of its own: a
    /// record with a claim and no key is [`RecordMalformed::NoPublicKey`]'s, and one with a key is
    /// caught by `public`.
    fn stranger_disagrees(&self) -> bool {
        self.paired_at.is_none()
            && (self.public.is_some()
                || self.binding.is_some()
                || !self.rights.is_empty()
                || !self.defaults.is_empty()
                || self.withdrawn_at.is_some()
                || self.last_withdrawn_at.is_some())
    }

    /// Whether the record's withdrawal disagrees with the rest of it: this build writes a
    /// withdrawal with a last moment at least as late, and removes every right and default in the
    /// same publish, so a record that holds anything else is not one this build wrote.
    fn withdrawal_disagrees(&self) -> bool {
        self.withdrawn_at.is_some_and(|withdrawn| {
            self.last_withdrawn_at.is_none_or(|last| last < withdrawn)
                || !self.rights.is_empty()
                || !self.defaults.is_empty()
        })
    }

    /// Whether the record says nothing worth keeping.
    fn is_empty(&self) -> bool {
        self.paired_at.is_none()
            && self.addresses.is_empty()
            && self.failures == 0
            && self.attempt.is_none()
            && self.withdrawn_at.is_none()
            && self.binding.is_none()
            && self.claim.is_none()
            && self.defaults.is_empty()
            && self.rights.is_empty()
    }
}

/// The durable records of one storage root, and the trust they answer for.
///
/// Cheap to clone: every clone shares one map and one directory. The store is
/// also the [`PeerPolicy`] the transport asks during a handshake, so a peer is
/// trusted exactly when its record says a person paired it, the pair is not
/// closed, and the trust was not withdrawn.
///
/// The map is a cache of the files. [`Self::get`], [`Self::is_paired`] and
/// [`Self::is_closed`] answer from it; a caller that must
/// see what another handle over the same root, or another process, wrote re-reads the
/// record it is about with [`Self::reread`]. An address fact whose write has not landed yet
/// enters the cache through [`Self::reread`], which merges it into its answer; [`Self::get`]
/// then answers that merged record until the file is read again.
#[derive(Clone)]
pub struct RecordStore {
    inner: Arc<Inner>,
}

struct Inner {
    dir: PathBuf,
    limits: Limits,
    /// The loaded records. The write guard is also the writer lock: a mutation holds it across
    /// the change and the publish, after the re-read, so two writers in one process cannot
    /// interleave.
    records: RwLock<BTreeMap<PeerId, PeerRecord>>,
    /// The address facts whose write has not reached the file yet — one per address, the newest
    /// this machine knows. [`RecordStore::write_fact`] is where a failed write hands them over;
    /// [`RecordStore::hold`] keeps them and [`RecordStore::reread`] folds them into the record it
    /// answers.
    unpublished: Mutex<BTreeMap<PeerId, Vec<AddressFact>>>,
}

impl fmt::Debug for RecordStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordStore")
            .field("dir", &self.inner.dir)
            .field("limits", &self.inner.limits)
            .field("records", &self.records())
            .finish()
    }
}

impl RecordStore {
    /// Open the records under `root`, creating the `peers/` directory if this is
    /// the first start.
    ///
    /// The root itself must exist and is never created: a mistyped or deleted root
    /// must fail loudly, not answer an empty set that looks like a machine which
    /// knows nobody. Every record in the directory is read now; a record that cannot
    /// be read, is reachable by another account, or is not a record is a typed
    /// refusal naming the file.
    ///
    /// Opening writes nothing but a first-run `peers/`: expired attempts are dropped
    /// by [`Self::prune_expired`], which the machine runner calls at start-up, so a live
    /// attempt another process is running survives this open.
    pub fn open(root: &Path, limits: Limits) -> Result<Self, RecordError> {
        if !root.is_dir() {
            return Err(RecordError::RootMissing {
                path: root.to_owned(),
            });
        }
        let dir = Self::dir_in(root);
        private::create_private_dir(&dir).map_err(|error| match error {
            private::PrivateFileError::Io(source) => RecordError::Io {
                path: dir.clone(),
                source,
            },
            private::PrivateFileError::Insecure(reason) => RecordError::Insecure {
                path: dir.clone(),
                reason,
            },
        })?;
        let records = load(&dir)?;
        Ok(Self {
            inner: Arc::new(Inner {
                dir,
                limits,
                records: RwLock::new(records),
                unpublished: Mutex::new(BTreeMap::new()),
            }),
        })
    }

    /// Drop every attempt that has expired at `now`, and remove a record left
    /// holding nothing.
    ///
    /// A machine runner calls this at start-up and on its cadence. Only an expired attempt goes:
    /// an attempt belongs to the process that made it, and one still running — the self-update
    /// window keeps two processes on one root — keeps its guard against a second ceremony for one
    /// peer. Each file is re-read and its attempt checked again against what the file holds, so
    /// an attempt another process started after this store loaded it is kept. The walk covers the
    /// records this store has loaded; a record another process wrote after this open is pruned by
    /// that process's own start-up call.
    ///
    /// This is the one operation a start-up needs a writable `peers/` for: opening
    /// and reading do not. A record that cannot be re-read or published does not
    /// stop the sweep — the rest are still pruned, and the first failure is returned
    /// at the end. The prune is a start-up sweep rather than a person's act, so it answers
    /// [`RecordError::Busy`] when the other process of a self-update window is publishing; the
    /// error is a fault of the moment, and the runner's next cadence prunes what this one did
    /// not.
    pub fn prune_expired(&self, now: Timestamp) -> Result<(), RecordError> {
        let peers: Vec<PeerId> = self
            .records()
            .iter()
            .filter(|(_, record)| record.attempt.is_some_and(|attempt| attempt.expired(now)))
            .map(|(peer, _)| *peer)
            .collect();
        let mut first_error = None;
        for peer in peers {
            let pruned = self.update_existing(&peer, Locking::Try, |record, _| {
                Ok(match record.attempt {
                    Some(attempt) if attempt.expired(now) => drop_attempt(record),
                    _ => Change::Nothing,
                })
            });
            if let Err(error) = pruned
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// The limits this store applies.
    #[must_use]
    pub fn limits(&self) -> Limits {
        self.inner.limits
    }

    /// The record for `peer`, if this machine remembers anything about it.
    #[must_use]
    pub fn get(&self, peer: &PeerId) -> Option<PeerRecord> {
        self.records().get(peer).cloned()
    }

    /// Every peer the records directory names, without reading the records.
    ///
    /// A caller that reads each record on its own — the machine's state — cannot be blinded by the
    /// first record it cannot parse. A file whose name is not a peer's is a fault of the directory,
    /// as it is for [`Self::reload`].
    ///
    /// # Errors
    ///
    /// [`RecordError::Io`] when the directory cannot be listed, or [`RecordError::Malformed`] for
    /// a file whose name is not 64 lowercase hex characters.
    pub(crate) fn listed(&self) -> Result<Vec<PeerId>, RecordError> {
        list(&self.inner.dir)
    }

    /// Whether a person on this machine made the comparison for `peer`.
    #[must_use]
    pub fn is_paired(&self, peer: &PeerId) -> bool {
        self.records().get(peer).is_some_and(PeerRecord::is_paired)
    }

    /// The binding this machine's copy of `peer`'s record names, as the last read or write left it.
    ///
    /// The machine's pairing call asks this of the record the ceremony has just written, so the
    /// binding decision comes from what the ceremony produced rather than from a read of the
    /// file. `None` when this handle holds no record for the peer or the record names no binding.
    #[must_use]
    pub(crate) fn binding(&self, peer: &PeerId) -> Option<Binding> {
        self.records()
            .get(peer)
            .and_then(|record| record.binding().cloned())
    }

    /// Whether failed comparisons have closed the pair on this machine.
    ///
    /// The rule is `PeerRecord::is_closed`'s.
    #[must_use]
    pub fn is_closed(&self, peer: &PeerId) -> bool {
        self.records()
            .get(peer)
            .is_some_and(|record| record.is_closed(&self.inner.limits))
    }

    /// Whether this machine trusts `peer` now, read from the record on disk.
    ///
    /// The file is what answers it: a withdrawal written through any handle of the
    /// root — or by the other process the self-update window keeps — refuses the next
    /// handshake, the next dial and the next keeper round. A record that cannot be read
    /// is not trusted: the caller fails closed. [`crate::peer::PeerRecord::trusted`] is
    /// the rule, and [`crate::tls::PeerPolicy::trusts`] is the public question, so the
    /// handshake and the manager ask one thing.
    pub(crate) fn trusted(&self, peer: &PeerId) -> bool {
        self.reread(peer)
            .ok()
            .flatten()
            .is_some_and(|record| record.trusted(&self.inner.limits))
    }

    /// Re-read every record from disk, replacing the loaded map.
    ///
    /// A second store over one root — two handles on one directory — calls this to see what the
    /// other wrote. The caller owns the moment: nothing in this crate calls it behind a caller's
    /// back. It answers the whole directory at once, so one unreadable record refuses the reload;
    /// a caller that must show the peers beside a bad record reads them one at a time, through
    /// `listed` and `reread`. A record the reload does not find
    /// takes its held facts with it, as a record a write removes does.
    pub fn reload(&self) -> Result<(), RecordError> {
        let records = load(&self.inner.dir)?;
        let mut map = self.write_map();
        // A record the reload did not find is gone, and a held fact about it has no file left to be
        // published into.
        self.inner
            .unpublished
            .lock()
            .expect("the unpublished address facts are not poisoned")
            .retain(|peer, _| records.contains_key(peer));
        *map = records;
        Ok(())
    }

    /// Record that a person paired this machine with the machine whose key is `key`, at `at`.
    ///
    /// The peer is the key's own digest, so a caller cannot file a pairing under a name the key
    /// does not answer to. An existing pairing keeps the moment it was made: a re-comparison
    /// repairs a one-sided pair, it does not re-date the acquaintance. A closed pair is
    /// refused: the rule is `PeerRecord::is_closed`'s. A pairing does not
    /// restore a withdrawn trust either: the key never changed, and returning is the
    /// separate act [`crate::peer::Rights::restore_trust`] records.
    pub fn record_pairing(&self, key: &PublicKey, at: Timestamp) -> Result<(), RecordError> {
        let peer = key.fingerprint();
        self.update(&peer, Locking::Bounded, |record, limits| {
            if record.is_closed(limits) {
                return Err(RecordError::Closed { peer });
            }
            let changed = record.paired_at.is_none() || record.attempt.is_some();
            if record.paired_at.is_none() {
                record.paired_at = Some(at);
            }
            // The key the comparison attested: a re-comparison of a pair this machine already
            // holds keeps the moment it was made and rewrites nothing else.
            record.public = Some(key.clone());
            record.attempt = None;
            Ok(if changed {
                Change::Write
            } else {
                Change::Nothing
            })
        })
        .map(drop)
    }

    /// Record `address` as the newest address this machine remembers for `peer`, learned at
    /// `at`.
    ///
    /// What may be written is `PeerRecord::addresses`' rule: the source address of an
    /// accepted connection, or the address a dial completed at. An address that arrived only as a
    /// hint and did not complete is never written; a proved address is published and flushed like
    /// any other write, because it saves a beacon trip and is not identity — the key is checked
    /// on every handshake. A write that would leave the list and every moment as they are is not
    /// made; a handshake at the address already at the head still writes when its moment is newer,
    /// because that moment is what tells a stale address from a fresh one.
    ///
    /// `at` is the moment the completed handshake proved the address, and it is kept beside the
    /// address so a manager can tell a stale one from a fresh one.
    ///
    /// The fact is folded in by `PeerRecord::absorb`: a proof the merge applies makes the address
    /// the head of the list and takes it out of `PeerRecord::disproved`. The merge refuses a fact
    /// strictly older than a proof of the same address on file, and drops a stated fact strictly
    /// older than a held one about that same address; `PeerRecord::proves` and
    /// `PeerRecord::absorb` are where those two rules live.
    pub fn record_address(
        &self,
        peer: &PeerId,
        address: SocketAddr,
        at: Timestamp,
    ) -> Result<(), RecordError> {
        self.write_fact(
            peer,
            AddressFact {
                address,
                at,
                proved: true,
            },
        )
    }

    /// Stop remembering `address` for `peer`, because a handshake at it proved another machine's
    /// key or the peer's key with another build, and remember that it was disproved. `at` is the
    /// moment the dial met that fact: a disproof is not applied to an address a completed handshake
    /// proved strictly after it, whether that proof is already in the file, is held in memory, or
    /// lands before this one is published.
    ///
    /// Nothing else about the pair changes: an address only saves a beacon trip, the peer is still
    /// paired, and the next completed handshake writes wherever the peer answers from. The
    /// disproved list is bounded at `MAX_REMEMBERED_ADDRESSES` and newest first, and it survives
    /// a restart as long as the record holds anything else; a record left holding nothing but
    /// disproved addresses is removed, because a disproved address alone is nothing to keep. A
    /// completed handshake at the address removes it again through [`Self::record_address`].
    /// [`crate::peer::recovery::ConnectFailure::WrongPeer`] states when this is called, and
    /// `MAX_HELD_PEERS` states what a failed write costs.
    ///
    /// The write is tried once and never waited on, because a dial must not stall behind another
    /// process's publish. `Ok` says only that nothing refused the write: the file may not carry the
    /// disproof, because a proof strictly newer than `at`, on file or held in memory, refuses it. A
    /// peer with no record and no held facts leaves nothing to write into; facts held for it are
    /// folded into the record this write creates, so it is published when they leave something to
    /// keep. `Err` says the write did not land.
    pub fn forget_address(
        &self,
        peer: &PeerId,
        address: SocketAddr,
        at: Timestamp,
    ) -> Result<(), RecordError> {
        self.write_fact(
            peer,
            AddressFact {
                address,
                at,
                proved: false,
            },
        )
    }

    /// Count one failed comparison for `peer`, saturating at the limit.
    ///
    /// [`RecordStore::get`] is how a caller sees whether the pair is now closed.
    pub fn record_failure(&self, peer: &PeerId) -> Result<(), RecordError> {
        self.update(peer, Locking::Bounded, |record, limits| {
            record.failures = record.failures.saturating_add(1).min(limits.max_failures);
            record.attempt = None;
            Ok(Change::Write)
        })
        .map(drop)
    }

    /// Write one address fact, handing it to [`Self::hold`] on any failed write — a records
    /// directory that has gone, a file that cannot be read or parsed, a publish that cannot land,
    /// or a lock another writer holds.
    ///
    /// The refusal is not swallowed: the error is still answered because the file does not have the
    /// fact yet. A disproof about a peer with no record writes nothing when the store holds nothing
    /// for that peer: the record this write would create holds nothing but disproved addresses, and
    /// such a record is removed rather than written. Facts held for the peer are folded into the
    /// record this write makes, so it is written when they leave something to keep.
    fn write_fact(&self, peer: &PeerId, fact: AddressFact) -> Result<(), RecordError> {
        let written = self.locked(peer, Locking::Try).and_then(|mut locked| {
            locked.commit(Absent::Create, Some(fact), |_, _| Ok(Change::Nothing))
        });
        match written {
            Ok(_) => Ok(()),
            Err(error) => {
                self.hold(peer, fact);
                Err(error)
            }
        }
    }

    /// The address facts whose write has not landed yet, one per address, the newest this store
    /// knows.
    ///
    /// The two locks this store has are never taken in opposite orders: this one is only ever
    /// taken while the record map's guard is already held, and nothing takes the map's guard while
    /// holding this one, so no two tasks can wait on each other.
    fn unpublished(&self, peer: &PeerId) -> Vec<AddressFact> {
        self.inner
            .unpublished
            .lock()
            .expect("the unpublished address facts are not poisoned")
            .get(peer)
            .cloned()
            .unwrap_or_default()
    }

    /// Keep `fact` even though its write did not land.
    ///
    /// A fact is kept unless the store already holds facts for `MAX_HELD_PEERS` other peers, or
    /// a fact about the same address is held whose moment the rule below prefers. A peer's list
    /// keeps `MAX_REMEMBERED_ADDRESSES` facts: a fact naming an address already held replaces
    /// that address's entry — a strictly older one changes nothing — and a fact naming a new
    /// address evicts the one held first when the list is full. A held fact goes with the file's
    /// newer fact about its address and with the process, because this set is memory: a read that
    /// finds the record gone discards it, a write folds it into the record it publishes, a write
    /// that does not create one and finds the record gone discards it, and a write that leaves
    /// nothing to keep discards it too.
    ///
    /// Of two facts about one address the strictly newer moment wins, and of one moment the fact
    /// that arrives later. The record map's guard is taken first, so a write that is already
    /// publishing cannot snapshot this store's held facts and then publish one a newer fact has
    /// just replaced.
    fn hold(&self, peer: &PeerId, fact: AddressFact) {
        let _records = self.records();
        let mut unpublished = self
            .inner
            .unpublished
            .lock()
            .expect("the unpublished address facts are not poisoned");
        if !unpublished.contains_key(peer) && unpublished.len() >= MAX_HELD_PEERS {
            return;
        }
        let held = unpublished.entry(*peer).or_default();
        if let Some(index) = held.iter().position(|entry| entry.address == fact.address) {
            if held[index].at > fact.at {
                return;
            }
            held.remove(index);
        }
        held.insert(0, fact);
        held.truncate(MAX_REMEMBERED_ADDRESSES);
    }

    /// Stop holding the facts of `peer` that `written` names: the ones this write snapshotted and
    /// folded in.
    ///
    /// One that a newer fact about the same address outranked is dropped here as well, because the
    /// file now answers that address with the newer fact. A fact learned after the snapshot waits
    /// for the record map's guard, so it is not in `written`.
    fn settle(&self, peer: &PeerId, written: &[AddressFact]) {
        let mut unpublished = self
            .inner
            .unpublished
            .lock()
            .expect("the unpublished address facts are not poisoned");
        if let Some(held) = unpublished.get_mut(peer) {
            held.retain(|entry| !written.contains(entry));
            if held.is_empty() {
                unpublished.remove(peer);
            }
        }
    }

    /// Stop holding anything for `peer`: its record is gone, so there is no file left to carry a
    /// fact into.
    fn discard(&self, peer: &PeerId) {
        self.inner
            .unpublished
            .lock()
            .expect("the unpublished address facts are not poisoned")
            .remove(peer);
    }

    /// Re-read `peer`'s record from disk, so a decision sees what another process wrote.
    ///
    /// The self-update window keeps two processes on one root, and a right withdrawn by the other
    /// one must refuse the next question. A record that vanished from a `peers/` directory that is
    /// still there is removed from the map and answered as absent; a record that has become
    /// unreadable is the typed refusal [`Self::open`] would give. A `peers/` directory that is not
    /// there at this instant — a mount that went away, a directory another process is recreating —
    /// is [`RecordError::Gone`], not an absent record: a fault of the moment is not a statement
    /// that the peer is unpaired, and the manager retries it. [`Self::open`] is where a missing
    /// root fails loudly.
    ///
    /// An address fact whose write has not landed yet — [`Self::forget_address`] or
    /// [`Self::record_address`] that could not write — is part of the answer: a
    /// disproved address is out of the list a dial reads and in the disproved one, and a proved one
    /// is in the list, from the moment the fact was learned. A strictly newer proof on file still
    /// outranks an older disproof, so a disproof is not applied to an address the file's newer
    /// proof answers, and an address that answered with the peer's key in between is answered as
    /// the peer's.
    pub fn reread(&self, peer: &PeerId) -> Result<Option<PeerRecord>, RecordError> {
        // The guard is taken before the held facts are read, as a write takes it, so a fact learned
        // in the instant between cannot be answered as the older one.
        let mut map = self.write_map();
        let unpublished = self.unpublished(peer);
        if !self.inner.dir.is_dir() {
            return Err(RecordError::Gone {
                path: self.inner.dir.clone(),
            });
        }
        let Some(mut record) = read_file(
            &store::path_in(&self.inner.dir, peer, RECORD_EXTENSION),
            peer,
        )?
        else {
            // The file can be absent because the directory went away between the check above and
            // this read: that is the same fault of the moment, not an un-pairing.
            if !self.inner.dir.is_dir() {
                return Err(RecordError::Gone {
                    path: self.inner.dir.clone(),
                });
            }
            map.remove(peer);
            // A record that is gone has nothing left to carry a held fact into.
            self.discard(peer);
            return Ok(None);
        };
        // A fact whose write has not landed yet is part of what this machine knows about the peer,
        // so every reader — the dial's address selection included — sees it: a failed write delays
        // the file, never the fact.
        record.absorb(None, &unpublished);
        map.insert(*peer, record.clone());
        Ok(Some(record))
    }

    /// Record the connection level this machine decided: the account on the
    /// instance, and the assistant the peer is bound to.
    ///
    /// A new binding replaces the old one. The old pair's rights stay on file — they
    /// are the record of what was granted, and the pair they belong to is no longer
    /// the pair the machine is bound to — so nothing is inherited and nothing is
    /// unmade.
    pub(crate) fn set_binding(&self, peer: &PeerId, binding: Binding) -> Result<(), RecordError> {
        self.write(
            peer,
            Absent::Refuse("binding"),
            Locking::Bounded,
            |record, _| {
                if record.binding.as_ref() == Some(&binding) {
                    return Ok(Change::Nothing);
                }
                record.binding = Some(binding);
                Ok(Change::Write)
            },
        )
        .map(drop)
    }

    /// Keep the other side's fact.
    ///
    /// This is the storage step of a received claim: the bytes are decoded and re-encoded, so a
    /// claim on file is always the fact this build writes and the record's own read accepts it.
    /// It grants nothing: a claim names the pair the record falls back to when this machine has
    /// no binding, and every decision on that pair is this machine's own. A fact older than the
    /// one already kept is ignored: the claim is the far side's latest decision, and a
    /// re-delivered stale one does not undo it.
    ///
    /// An empty body is no fact at all — a peer with no binding writes nothing — and is
    /// answered as kept with nothing written: a caller that received no bytes does not
    /// have to special-case them, and an empty stream never becomes a refusal.
    ///
    /// It is filed only on a pair this machine already holds: a claim is one side of a pair, and a
    /// record with no pairing moment has no pair to file it under, so the peer is left as it is.
    ///
    /// # Errors
    ///
    /// [`RecordError::Claim`] when the bytes are not a fact at all. The refusal names
    /// the peer that sent them, not this machine's record: nothing here is corrupt.
    pub fn record_claim(&self, peer: &PeerId, fact: &[u8]) -> Result<(), RecordError> {
        if fact.is_empty() {
            return Ok(());
        }
        let claim = Fact::decode(fact).map_err(|reason| RecordError::Claim {
            peer: *peer,
            reason,
        })?;
        let decided_at = claim.decided_at();
        let canonical = claim.encode().map_err(|reason| RecordError::Claim {
            peer: *peer,
            reason,
        })?;
        self.update_existing(peer, Locking::Try, |record, _| {
            // A claim is one side of a pair, and a record this machine holds as a pair is the only
            // one it can be filed on.
            if !record.is_paired() {
                return Ok(Change::Nothing);
            }
            let stored = record.claim().map(|claim| claim.decided_at());
            if stored.is_some_and(|stored| stored > decided_at) {
                return Ok(Change::Nothing);
            }
            if record.claim.as_deref() == Some(canonical.as_slice()) {
                return Ok(Change::Nothing);
            }
            record.claim = Some(canonical);
            Ok(Change::Write)
        })
        .map(drop)
    }

    /// Start an unfinished attempt for `peer` at `now`.
    ///
    /// Refused while the pair is closed and while an attempt that has not expired
    /// is still recorded; an expired one is replaced.
    pub fn begin_attempt(&self, peer: &PeerId, now: Timestamp) -> Result<Attempt, RecordError> {
        self.attempt(peer, now, |record, now| match record.attempt {
            Some(live) if !live.expired(now) => Err(RecordError::AttemptInProgress {
                peer: *peer,
                expires_at: live.expires_at,
            }),
            _ => Ok(()),
        })
    }

    /// Replace the unfinished attempt for `peer` with one starting at `now`.
    ///
    /// This is the simultaneous-start case: this machine's own attempt yields to the
    /// other machine's opening flight, and the attempt it records is restarted, not
    /// ended and begun — one write and one rule. A closed pair is still refused.
    pub fn restart_attempt(&self, peer: &PeerId, now: Timestamp) -> Result<Attempt, RecordError> {
        self.attempt(peer, now, |_, _| Ok(()))
    }

    /// Record an attempt for `peer`, after `guard` accepts the one already there.
    fn attempt<G>(&self, peer: &PeerId, now: Timestamp, guard: G) -> Result<Attempt, RecordError>
    where
        G: FnOnce(&PeerRecord, Timestamp) -> Result<(), RecordError>,
    {
        let lifetime = self.inner.limits.attempt_lifetime;
        let attempt = Attempt {
            expires_at: now.plus(lifetime),
            lifetime,
        };
        self.update(peer, Locking::Bounded, |record, limits| {
            if record.is_closed(limits) {
                return Err(RecordError::Closed { peer: *peer });
            }
            guard(record, now)?;
            record.attempt = Some(attempt);
            Ok(Change::Write)
        })?;
        Ok(attempt)
    }

    /// Clear the unfinished attempt for `peer`, if one is recorded.
    ///
    /// A ceremony that reached an outcome calls this, and one that failed before
    /// reaching one calls it too: an attempt that ended without a comparison
    /// counts against nobody and must not block a retry. A record that does not
    /// exist is left absent — this never creates one — and a record with no
    /// attempt is not rewritten. A record left holding nothing but the attempt is
    /// removed: a ceremony with a stranger leaves no file behind.
    pub fn end_attempt(&self, peer: &PeerId) -> Result<(), RecordError> {
        self.update_existing(peer, Locking::Bounded, |record, _| Ok(drop_attempt(record)))
            .map(drop)
    }

    /// The directory under `root` that holds the records.
    ///
    /// Crate-internal for the same reason [`Self::path_for`] is: a caller that must name the
    /// records without opening the store — a backup, a repair, a directory that cannot
    /// be opened — asks [`crate::peer::paths::records`], which is the public spelling.
    #[must_use]
    pub(crate) fn dir_in(root: &Path) -> PathBuf {
        root.join(PEERS_DIR)
    }

    /// The path of `peer`'s record under `root`.
    ///
    /// A record's name is this module's, so a caller that must name one without opening the
    /// store — a repair, a backup, a record that is already unreadable — asks here instead of
    /// spelling the directory and the extension. Opening a store would fail on exactly the
    /// record such a caller is about, and would create `peers/` under a root that has none.
    /// Crate-internal: [`crate::peer::paths::record`] is the public spelling.
    #[must_use]
    pub(crate) fn path_for(root: &Path, peer: &PeerId) -> PathBuf {
        store::path_in(&Self::dir_in(root), peer, RECORD_EXTENSION)
    }

    /// The lock file a writer of this store's records holds: one file for the directory, not
    /// one per peer.
    ///
    /// Crate-internal for the reason [`Self::path_for`] is: a backup or a repair must be able
    /// to tell the file a writer locks from the records it writes — the two are told apart by
    /// their names, and the lock is not a record — and asks
    /// [`crate::peer::paths::record_lock`]. Why it is one lock for the directory rather than
    /// one per peer is [`store::LOCK`]'s.
    #[must_use]
    pub(crate) fn lock_path(root: &Path) -> PathBuf {
        store::shared_lock_in(&Self::dir_in(root))
    }

    fn records(&self) -> std::sync::RwLockReadGuard<'_, BTreeMap<PeerId, PeerRecord>> {
        self.inner
            .records
            .read()
            .expect("the record map is not poisoned")
    }

    fn write_map(&self) -> RwLockWriteGuard<'_, BTreeMap<PeerId, PeerRecord>> {
        self.inner
            .records
            .write()
            .expect("the record map is not poisoned")
    }

    /// [`Self::write`] with [`Absent::Create`]: a write that may make a record.
    fn update<F>(
        &self,
        peer: &PeerId,
        locking: Locking,
        change: F,
    ) -> Result<Option<PeerRecord>, RecordError>
    where
        F: FnOnce(&mut PeerRecord, &Limits) -> Result<Change, RecordError>,
    {
        self.write(peer, Absent::Create, locking, change)
    }

    /// [`Self::write`] with [`Absent::Skip`]: a change that must not create the record.
    fn update_existing<F>(
        &self,
        peer: &PeerId,
        locking: Locking,
        change: F,
    ) -> Result<Option<PeerRecord>, RecordError>
    where
        F: FnOnce(&mut PeerRecord, &Limits) -> Result<Change, RecordError>,
    {
        self.write(peer, Absent::Skip, locking, change)
    }

    /// Read the file again, apply `change`, publish or remove it, and update the map.
    ///
    /// Re-reading the file is what keeps a writer from overwriting a pairing another process
    /// completed. The merge is conservative: `change` only ever sees the record the file holds
    /// now, so a pairing and a failure count cannot be dropped by a writer that did not touch
    /// them. What a write makes of a file that is not there is [`Absent`]'s, and `None` is a peer
    /// the write left no file for. The lock and the guard are [`Self::locked`]'s.
    fn write<F>(
        &self,
        peer: &PeerId,
        absent: Absent,
        locking: Locking,
        change: F,
    ) -> Result<Option<PeerRecord>, RecordError>
    where
        F: FnOnce(&mut PeerRecord, &Limits) -> Result<Change, RecordError>,
    {
        self.locked(peer, locking)?.change(absent, change)
    }

    /// Take the records' lock for one peer, or answer [`RecordError::Busy`].
    ///
    /// The directory's lock file is taken first and the in-process write guard second, the guard
    /// only inside [`Locked::commit`], for the span of the change and the publish — the re-read
    /// happens before it, so a reader of any peer's record never waits for a caller's entry. That
    /// order is the rule for every writer here: the attempt at the lock holds nothing of this
    /// store, so a reader is never behind it, and nothing that holds the write guard ever tries the
    /// lock. A caller that serialises its own acts — [`crate::peer::Rights`] does — holds its own
    /// lock across the attempt, which is why the attempt is bounded and not a wait. Holding the
    /// guard is what keeps two writers in one process from losing each other's pairing; the lock
    /// file is held for the same span, so the second process a self-update leaves on the root
    /// cannot lose it either. Which of [`Locking`]'s two a write takes is the caller's, and the
    /// lock is also what a person's act holds across its entry, so the entry that records it and
    /// the record itself are written under one lock; see [`Locked`].
    pub(crate) fn locked(
        &self,
        peer: &PeerId,
        locking: Locking,
    ) -> Result<Locked<'_>, RecordError> {
        let lock_path = store::shared_lock_in(&self.inner.dir);
        let lock = match locking {
            Locking::Bounded => Lock::take(&lock_path, LOCK_ATTEMPTS).map_err(faulted)?,
            Locking::Try => Lock::take(&lock_path, ONE_ATTEMPT).map_err(faulted)?,
        };
        let Some(lock) = lock else {
            return Err(RecordError::Busy { peer: *peer });
        };
        Ok(Locked {
            store: self,
            peer: *peer,
            _lock: lock,
        })
    }
}

/// The records' lock, held across a person's act and the entry that records it.
///
/// A person's act is written in three steps: the lock is taken, the entry is appended, and the
/// record is published. Taking the lock first is what makes the entry safe to write — an act
/// that cannot have the lock is refused before anything is written — and holding it across the
/// append keeps the second process a self-update leaves on the root from landing the same act in
/// between. What is left after the entry is an act that does not land, and what the entry then
/// stands for is the audit log's *Why written before*.
///
/// Only the file lock is held here. This process's write guard is taken inside [`Self::commit`],
/// after the re-read and for the span of the change and the publish, so a caller's audit append
/// never makes a reader of any peer's record wait behind it.
///
/// The mutations a person's act makes live here rather than on [`RecordStore`] so that none of
/// them can be written without the lock already held.
pub(crate) struct Locked<'a> {
    store: &'a RecordStore,
    peer: PeerId,
    _lock: store::Lock,
}

impl Locked<'_> {
    /// Every write but a proof or a disproof of an address goes through here: it sees the record
    /// the file holds now and answers whether that record is to be published.
    fn change<F>(&mut self, absent: Absent, change: F) -> Result<Option<PeerRecord>, RecordError>
    where
        F: FnOnce(&mut PeerRecord, &Limits) -> Result<Change, RecordError>,
    {
        self.commit(absent, None, change)
    }

    /// Read the file again, apply `change`, fold in the address facts, publish or remove it, and
    /// update the map.
    fn commit<F>(
        &mut self,
        absent: Absent,
        fact: Option<AddressFact>,
        change: F,
    ) -> Result<Option<PeerRecord>, RecordError>
    where
        F: FnOnce(&mut PeerRecord, &Limits) -> Result<Change, RecordError>,
    {
        let peer = self.peer;
        let dir = &self.store.inner.dir;
        let found = read_file(&store::path_in(dir, &peer, RECORD_EXTENSION), &peer)?;
        // The write guard is taken before the held facts are read, and the file lock is already
        // held: a fact this machine learns while this write is in flight is held under the same
        // guard in `RecordStore::hold`, so it either enters the set before this snapshot or waits
        // until this record is published. Without that order a write could publish a fact a newer
        // one has already replaced.
        let mut map = self.store.write_map();
        let (mut record, from_file) = if let Some(record) = found {
            // The map is what the store answers with, so it holds the record the file holds as of
            // this read: an outcome that writes nothing leaves the store answering the file, not
            // the record this write read past.
            map.insert(peer, record.clone());
            (record, true)
        } else {
            // The file is gone, so nothing may keep the map's copy: every outcome forgets it here,
            // a refusal included. A held fact is different — the record this write may make is
            // where it lands — so only a write that makes no record discards it.
            map.remove(&peer);
            if absent != Absent::Create {
                self.store.discard(&peer);
            }
            if absent == Absent::Skip {
                return Ok(None);
            }
            (PeerRecord::empty(peer), false)
        };
        // A write of a field only a pair holds has nothing to write it into unless a person paired
        // the record: the same check refuses a record the runner left a stranger's.
        if let Absent::Refuse(fact) = absent
            && !record.is_paired()
        {
            return Err(RecordError::Unpaired { peer, fact });
        }
        let unpublished = self.store.unpublished(&peer);
        let outcome = change(&mut record, &self.store.inner.limits)?;
        if matches!(outcome, Change::Remove) {
            return self.remove(&mut map);
        }
        // The writer's half of the withdrawal rule: a write that would publish a right or a default
        // beside the flag lost the race with a withdrawal another process published, and is refused
        // rather than written.
        if record.withdrawal_disagrees() {
            return Err(RecordError::TrustWithdrawn { peer });
        }
        // The facts this machine could not publish yet are part of what this write carries, and so
        // is the fact this write is about. They are folded in after the change, so the record this
        // write is making is what decides which of them still stands: a proof strictly newer than a
        // disproof wins whichever of the two was written first, and a disproof strictly newer than
        // a proof is the newer news and is applied here.
        let carried = record.absorb(fact, &unpublished);
        // A record that ends up holding nothing worth keeping is removed, whatever the change
        // answered: a disproved address alone is nothing to keep.
        if record.is_empty() {
            return self.remove(&mut map);
        }
        // A held fact is carried by any write, even one that changes nothing else: the file must
        // not keep an address this machine has disproved, nor miss one a handshake has proved.
        if matches!(outcome, Change::Write) || carried || !unpublished.is_empty() {
            publish(dir, &record)?;
            map.insert(peer, record.clone());
            self.store.settle(&peer, &unpublished);
            return Ok(Some(record));
        }
        if from_file {
            return Ok(Some(record));
        }
        Ok(None)
    }

    /// Remove the peer's record file and everything held for it, answering `None`.
    ///
    /// A record that is gone has nothing left to carry a held fact into: the next write of this
    /// peer creates a fresh one.
    fn remove(
        &self,
        map: &mut BTreeMap<PeerId, PeerRecord>,
    ) -> Result<Option<PeerRecord>, RecordError> {
        let path = store::path_in(&self.store.inner.dir, &self.peer, RECORD_EXTENSION);
        match fs::remove_file(&path) {
            Ok(()) => {}
            // Another process removed it first: the record it held is gone either way, and this is
            // not an error.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(source) => return Err(RecordError::Io { path, source }),
        }
        map.remove(&self.peer);
        self.store.discard(&self.peer);
        Ok(None)
    }

    /// Put one right on file, replacing the right for the same pair and capability.
    ///
    /// The store keeps one row per pair and capability: the five capabilities are granted
    /// separately, and a grant, a widening and a restore all write the one row the pair has for
    /// that capability.
    pub(crate) fn put_right(&mut self, right: Right) -> Result<(), RecordError> {
        self.change(Absent::Refuse("right"), |record, _| {
            match record.rights.iter_mut().find(|stored| {
                stored.assistant() == right.assistant() && stored.capability() == right.capability()
            }) {
                Some(stored) if *stored == right => return Ok(Change::Nothing),
                Some(stored) => *stored = right,
                None => record.rights.push(right),
            }
            Ok(Change::Write)
        })
        .map(drop)
    }

    /// Record that the default acted for `pair`, so it never acts for it again.
    ///
    /// The marker is filed the way [`Self::default_spent`] looks for it: under the bound pair when
    /// this machine decided one, and under the peer with no binding otherwise. A pair bound later
    /// is a marker of its own, and the per-peer one grants nothing on top of it.
    pub(crate) fn mark_default(&mut self, pair: &Pair, at: Timestamp) -> Result<(), RecordError> {
        self.change(Absent::Refuse("default"), |record, _| {
            if record.default_spent(pair).is_some() {
                return Ok(Change::Nothing);
            }
            let key = record.default_key(pair);
            record.defaults.push((key, at));
            Ok(Change::Write)
        })
        .map(drop)
    }

    /// Whether this lock's record holds a right for `pair` that `at` ends and nothing has ended
    /// yet: the question an ending appends its audit row for.
    ///
    /// The record is read under the lock, so a right another process ended first is not ended a
    /// second time and the audit does not record one ending twice.
    pub(crate) fn ends(
        &self,
        pair: &Pair,
        capability: Capability,
        at: Timestamp,
    ) -> Result<bool, RecordError> {
        let Some(record) = read_file(
            &store::path_in(&self.store.inner.dir, &self.peer, RECORD_EXTENSION),
            &self.peer,
        )?
        else {
            return Ok(false);
        };
        Ok(record.rights.iter().any(|right| {
            right.assistant() == pair.assistant()
                && right.capability() == capability
                && ends_now(right, at)
        }))
    }

    /// Record that a right's term passed, so the ending is on file once.
    ///
    /// A right that is absent, or whose ending is already recorded, changes nothing, and a record
    /// that does not exist is left absent rather than created. Answers whether the row was stamped:
    /// a right another writer re-granted since the question was asked, and one already ended, both
    /// answer `false`.
    pub(crate) fn mark_ended(
        &mut self,
        pair: &Pair,
        capability: Capability,
        at: Timestamp,
    ) -> Result<bool, RecordError> {
        let mut marked = false;
        self.change(Absent::Skip, |record, _| {
            let Some(right) = record.rights.iter_mut().find(|right| {
                right.assistant() == pair.assistant() && right.capability() == capability
            }) else {
                return Ok(Change::Nothing);
            };
            // The row is read again here, so a grant that landed since the question was
            // asked is not ended by it: only a row that still stands ended is stamped.
            if !ends_now(right, at) {
                return Ok(Change::Nothing);
            }
            *right = right.clone().ended(at);
            marked = true;
            Ok(kept(record))
        })?;
        Ok(marked)
    }

    /// Withdraw this machine's trust in `peer`: the flag, every right and every default marker, in
    /// one publish.
    ///
    /// One publish is what makes the withdrawal one act. The flag without the removal would be a
    /// withdrawal whose rights still stand, and a return from it would clear the flag and find the
    /// default already spent — the person's rights back with nobody's grant. So the two halves are
    /// one record change: either both land or neither does, and a caller that fails here retries
    /// the whole act.
    ///
    /// A right a person withdrew stays on file, because its presence is what stops the default
    /// re-creating it; a *withdrawal of trust* removes the rows, which is what lets a return issue
    /// the default again — the plan's one exception.
    ///
    /// The latest withdrawal's moment is kept, so a repeated one records the later moment and
    /// changes nothing else. A record that is gone, or that has no pairing moment, is refused
    /// rather than given the flag.
    pub(crate) fn withdraw_trust(&mut self, at: Timestamp) -> Result<(), RecordError> {
        self.change(Absent::Refuse("withdrawal"), |record, _| {
            let last = record.last_withdrawn_at.map_or(at, |old| old.max(at));
            if record.withdrawn_at.is_some()
                && record.rights.is_empty()
                && record.defaults.is_empty()
                && record.last_withdrawn_at == Some(last)
            {
                return Ok(Change::Nothing);
            }
            record.withdrawn_at = Some(record.withdrawn_at.unwrap_or(at));
            record.last_withdrawn_at = Some(last);
            record.rights.clear();
            record.defaults.clear();
            Ok(kept(record))
        })
        .map(drop)
    }

    /// Restore this machine's trust in `peer`: the same key, no new comparison.
    ///
    /// Nothing else is restored here. The rights layer issues the default again for the pair the
    /// machine is bound to, and writes the return down.
    pub(crate) fn restore_trust(&mut self) -> Result<(), RecordError> {
        self.change(Absent::Skip, |record, _| {
            if record.withdrawn_at.is_none() {
                return Ok(Change::Nothing);
            }
            record.withdrawn_at = None;
            Ok(kept(record))
        })
        .map(drop)
    }

    /// A person's reset on this machine: forget the failures and any unfinished attempt.
    ///
    /// It does not un-pair, a peer this machine remembers nothing about is left absent rather than
    /// given an empty record, and a record whose only facts were the failures and the attempt is
    /// removed rather than rewritten empty. The act a product calls is
    /// [`crate::peer::Rights::clear_attempt_lock`], which writes the clearing down first;
    /// this is the unaudited half of it, and it is not public for that reason.
    pub(crate) fn clear(&mut self) -> Result<(), RecordError> {
        self.change(Absent::Skip, |record, _| {
            if record.failures == 0 && record.attempt.is_none() {
                return Ok(Change::Nothing);
            }
            record.failures = 0;
            record.attempt = None;
            Ok(kept(record))
        })
        .map(drop)
    }
}

/// What a mutation wants done with the record it read.
enum Change {
    /// Publish the record.
    Write,
    /// Remove the file and the map entry: the record holds nothing worth keeping.
    Remove,
    /// Nothing changed, so nothing is written.
    Nothing,
}

/// What a write makes of a record file that is not there.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Absent {
    /// An empty record the write fills: a pairing, a failure, an attempt, an address fact.
    Create,
    /// Nothing: an ending, a claim, a clear, a restore, the start-up prune, an ended attempt. A
    /// missing file is left missing and `None` is answered.
    Skip,
    /// A refusal: the write files a field only a pair holds, and the string names it — a right, a
    /// default, a binding, a withdrawal. A record that is gone, or that has no pairing moment, is
    /// refused.
    Refuse(&'static str),
}

/// Remove the record when it now holds nothing, publish it otherwise.
fn kept(record: &PeerRecord) -> Change {
    if record.is_empty() {
        Change::Remove
    } else {
        Change::Write
    }
}

/// Whether `right` is a row `at` ends that nothing has ended yet: the one spelling of the rule an
/// ending's audit row and the stamp it announces both decide by.
fn ends_now(right: &Right, at: Timestamp) -> bool {
    right.ended_at().is_none() && matches!(right.standing(at), Standing::Ended(_))
}

/// Drop the attempt `record` holds, removing the record when that was all it had.
fn drop_attempt(record: &mut PeerRecord) -> Change {
    if record.attempt.take().is_none() {
        return Change::Nothing;
    }
    kept(record)
}

impl PeerPolicy for RecordStore {
    /// The handshake asks the record on disk, not this process's copy of it.
    fn trusts(&self, peer: &Fingerprint) -> bool {
        self.trusted(peer)
    }
}

/// Why a record could not be read, written, or believed.
#[derive(Debug)]
#[non_exhaustive]
pub enum RecordError {
    /// The storage root does not exist, or is not a directory. `RecordStore::open` is where
    /// this is decided, and it never creates the root: a mistyped root fails loudly there instead
    /// of opening as a machine which knows nobody. A root that disappears after the store is open
    /// is not this — see `RecordStore::reread`.
    RootMissing { path: PathBuf },
    /// The operating system could not read the file. Distinct from
    /// [`Self::Malformed`]: the bytes were not seen at all.
    Unreadable { path: PathBuf, source: io::Error },
    /// The storage root, or the `peers/` directory inside it, is not there at this instant — a
    /// mount that went away, a directory another process is recreating. This is a fault of the
    /// moment, not a statement about any peer, and it is retried: the peer is not unpaired just
    /// because the directory holding its record could not be reached.
    Gone { path: PathBuf },
    /// Another writer — the second process a self-update leaves on the root, a second store in
    /// this one, or another task of this store — holds the records this instant, so `peer`'s was
    /// not written. The lock is one file for the directory, so the writer may be publishing
    /// another peer's record. It is a fault of the moment and [`Self::deferrable`] says so: a
    /// person's act, the ceremony and the default a pair comes into being with answer it only
    /// after trying the lock for a bounded time, and every other write at once.
    Busy { peer: Fingerprint },
    /// The record is reachable by an account the rule does not allow. Distinct
    /// from every other cause: this is a refusal to trust the file, not an absence
    /// and not a parse failure.
    Insecure { path: PathBuf, reason: Insecurity },
    /// The file is there and its bytes are not a record this build can read.
    Malformed {
        path: PathBuf,
        reason: RecordMalformed,
    },
    /// The record could not be written, or the `peers/` directory could not be
    /// made or read.
    Io { path: PathBuf, source: io::Error },
    /// The record would be larger than `MAX_RECORD_BYTES`, so it was not written. The
    /// file on disk is left as it was.
    TooLarge { path: PathBuf, bytes: u64 },
    /// An attempt that has not expired is already recorded for this peer.
    AttemptInProgress {
        peer: Fingerprint,
        expires_at: Timestamp,
    },
    /// The pair is closed: the rule is `PeerRecord::is_closed`'s.
    Closed { peer: Fingerprint },
    /// The other side's connection fact cannot be read, in the fact's own words. The peer's bytes
    /// are the fault, not this machine's record, so the refusal names the peer and answers
    /// [`FactError::person_can_help`] for what is wrong with them.
    Claim {
        peer: Fingerprint,
        reason: FactError,
    },
    /// The connection level this machine holds could not be written: a fact field is
    /// longer than a record field can name. A value this machine produced, so it is
    /// not [`Self::Malformed`], which is about a file that is there and cannot be read.
    Binding { detail: String },
    /// The pair's trust was withdrawn while the act that would write a right or a default was
    /// between its read and the records' lock, so the record was not written: the withdrawal
    /// removes every right and default in its own publish, and the two cannot stand together. What
    /// the act's entry, written before it, then stands for is the audit log's *Why written before*.
    TrustWithdrawn { peer: Fingerprint },
    /// The record the act would write a field only a pair holds into is gone, or has no pairing
    /// moment: the pairing was removed and the record the runner left in its place is a stranger's.
    /// `fact` names what was refused, and it was not written; what the act's entry, written before
    /// it, then stands for is the audit log's *Why written before*.
    Unpaired {
        peer: Fingerprint,
        /// The fact that was refused: a right, a default, a binding or a withdrawal.
        fact: &'static str,
    },
}

/// What is wrong with a file that is not a record.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordMalformed {
    /// The file is empty: a write that never landed.
    Empty,
    /// The file is larger than `MAX_RECORD_BYTES`.
    TooLarge { bytes: u64 },
    /// The file does not open with the record magic.
    Magic,
    /// The version byte is not the one this build writes. A record of another version is refused,
    /// naming the file and both versions, and never rewritten.
    Version { found: u8 },
    /// A known field has the wrong shape or length.
    Field { tag: u8, detail: String },
    /// A known field appears twice.
    Duplicate { tag: u8 },
    /// There is no name field, so the record names no peer.
    NoName,
    /// The record says it is a pair — it holds a pairing moment, a binding or a claim — but
    /// carries no public key: the name on file has to be provably the digest of the key the
    /// comparison attested.
    NoPublicKey,
    /// The name field is not the name the file is filed under.
    NameMismatch {
        named: Fingerprint,
        found: Fingerprint,
    },
    /// The file name is not a record name.
    Name { name: String },
}

impl RecordError {
    /// Whether this is a fault of the moment that another attempt may pass, rather than a
    /// decision a person must look at.
    ///
    /// This is the crate's one rule about what a retry may outlast, and a caller with a retry
    /// loop asks it rather than classifying faults itself; the connection manager and the peer
    /// services do. A fault of the moment is the operating system refusing a path this layer
    /// touches, or another writer holding the file: [`Self::Gone`] — the `peers/` directory inside
    /// the root is not there this instant; [`Self::Unreadable`] and [`Self::Io`] — the bytes could
    /// not be read or written; and [`Self::Busy`] — another writer, the second process a
    /// self-update leaves on the root, holds the records. A mount, a lock and a killed process all
    /// pass, and one attempt more costs one read.
    ///
    /// [`Self::RootMissing`] is deliberately not here: it is `RecordStore::open`'s refusal of a
    /// root that is not a directory, and a caller that retried it would retry a mistyped root for
    /// ever. It fails loudly, once, and a root that goes away under a store that is already open is
    /// [`Self::Gone`].
    ///
    /// Everything else is a decision: a file reachable by another account, bytes this build
    /// cannot read, one over the cap ([`Self::TooLarge`]), and the states a pair can be in —
    /// [`Self::Closed`], [`Self::AttemptInProgress`], [`Self::TrustWithdrawn`],
    /// [`Self::Unpaired`], [`Self::Claim`], [`Self::Binding`]. No attempt changes them, so a
    /// retry only repeats the refusal. An access list the platform refused to read is the one
    /// [`Self::Insecure`] that is a fault of the moment: the rule has no finding, and reading it
    /// again may have one.
    #[must_use]
    pub fn deferrable(&self) -> bool {
        match self {
            Self::Gone { .. } | Self::Unreadable { .. } | Self::Io { .. } | Self::Busy { .. } => {
                true
            }
            Self::Insecure { reason, .. } => !reason.person_can_help(),
            Self::RootMissing { .. }
            | Self::Malformed { .. }
            | Self::TooLarge { .. }
            | Self::AttemptInProgress { .. }
            | Self::Closed { .. }
            | Self::TrustWithdrawn { .. }
            | Self::Unpaired { .. }
            | Self::Claim { .. }
            | Self::Binding { .. } => false,
        }
    }
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootMissing { path } => write!(
                f,
                "{}: the storage root does not exist or is not a directory; it is never created",
                path.display()
            ),
            Self::Unreadable { path, source } => {
                write!(
                    f,
                    "{}: the peer record cannot be read: {source}",
                    path.display()
                )
            }
            Self::Gone { path } => write!(
                f,
                "{}: the records directory is not there at this instant; this is a fault of the \
                 moment, not a statement about any peer, and it is retried",
                path.display()
            ),
            Self::Busy { peer } => write!(
                f,
                "{peer}'s record was not written: another writer holds this machine's records at \
                 this instant, and the call is worth making again"
            ),
            Self::Insecure { path, reason } => {
                write!(f, "{} {}: {reason}", path.display(), reason.fault())?;
                match reason.remedy(path) {
                    Some(command) => write!(f, "; {command}"),
                    None => Ok(()),
                }
            }
            Self::Malformed { path, reason } => {
                write!(f, "{} is not a peer record: {reason}", path.display())
            }
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::TooLarge { path, bytes } => write!(
                f,
                "{}: the record would be {bytes} bytes, more than {MAX_RECORD_BYTES}; it was not written",
                path.display()
            ),
            Self::AttemptInProgress { peer, expires_at } => write!(
                f,
                "an unfinished acquaintance with {peer} is recorded until {expires_at}"
            ),
            Self::Closed { peer } => write!(
                f,
                "the pair with {peer} is closed on this machine until a person clears it"
            ),
            Self::Claim { peer, reason } => write!(
                f,
                "the connection fact {peer} sent cannot be read: {reason}"
            ),
            Self::Binding { detail } => write!(
                f,
                "the connection level this machine holds cannot be written: {detail}"
            ),
            Self::TrustWithdrawn { peer } => write!(
                f,
                "the pair with {peer} had its trust withdrawn while this write was in flight, so \
                 the record was not written; a right or a default cannot stand beside a withdrawal"
            ),
            Self::Unpaired { peer, fact } => write!(
                f,
                "the record for {peer} is gone or has no pairing moment, so the {fact} was not \
                 written"
            ),
        }
    }
}

impl std::error::Error for RecordError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unreadable { source, .. } | Self::Io { source, .. } => Some(source),
            Self::Claim { reason, .. } => Some(reason),
            Self::RootMissing { .. }
            | Self::Gone { .. }
            | Self::Busy { .. }
            | Self::Insecure { .. }
            | Self::Malformed { .. }
            | Self::TooLarge { .. }
            | Self::AttemptInProgress { .. }
            | Self::Closed { .. }
            | Self::TrustWithdrawn { .. }
            | Self::Unpaired { .. }
            | Self::Binding { .. } => None,
        }
    }
}

impl fmt::Display for RecordMalformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("the file is empty"),
            Self::TooLarge { bytes } => {
                write!(
                    f,
                    "the file holds {bytes} bytes, more than {MAX_RECORD_BYTES}"
                )
            }
            Self::Magic => f.write_str("the file does not open with the record magic"),
            Self::Version { found } => {
                write!(
                    f,
                    "the version byte is {found}; this build writes {VERSION}"
                )
            }
            Self::Field { tag, detail } => write!(f, "field {tag:#04x} {detail}"),
            Self::Duplicate { tag } => write!(f, "field {tag:#04x} appears twice"),
            Self::NoName => f.write_str("the record carries no name"),
            Self::NoPublicKey => {
                f.write_str("the record says it is a pair but carries no public key")
            }
            Self::NameMismatch { named, found } => {
                write!(f, "the file is named for {named} but holds {found}")
            }
            Self::Name { name } => {
                write!(
                    f,
                    "`{name}` is not a record name: 64 lowercase hex characters"
                )
            }
        }
    }
}

/// Read every record in `dir`.
fn load(dir: &Path) -> Result<BTreeMap<PeerId, PeerRecord>, RecordError> {
    let mut records = BTreeMap::new();
    for key in list(dir)? {
        // A record that vanished between the listing and the read is not a
        // malformed one: another process published or removed it.
        if let Some(record) = read_file(&store::path_in(dir, &key, RECORD_EXTENSION), &key)? {
            records.insert(key, record);
        }
    }
    Ok(records)
}

/// Every peer a record file in `dir` names, without reading the records, in key order.
fn list(dir: &Path) -> Result<Vec<PeerId>, RecordError> {
    let mut peers = Vec::new();
    let entries = fs::read_dir(dir).map_err(|source| RecordError::Io {
        path: dir.to_owned(),
        source,
    })?;
    for entry in entries {
        let path = entry
            .map_err(|source| RecordError::Io {
                path: dir.to_owned(),
                source,
            })?
            .path();
        if path
            .extension()
            .is_none_or(|extension| extension != RECORD_EXTENSION)
        {
            continue;
        }
        let name = path
            .file_stem()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let key = hex::decode(&name).and_then(|bytes| {
            <[u8; FINGERPRINT_LEN]>::try_from(bytes.as_slice())
                .ok()
                .map(Fingerprint::from_digest)
        });
        let Some(key) = key else {
            return Err(RecordError::Malformed {
                path,
                reason: RecordMalformed::Name { name },
            });
        };
        peers.push(key);
    }
    // Key order, not the directory's: a product's peer list must not reorder between two reads.
    peers.sort_unstable();
    Ok(peers)
}

/// A per-peer file fault, in the record's words.
fn faulted(fault: Fault) -> RecordError {
    match fault {
        Fault::RootMissing(path) => RecordError::RootMissing { path },
        Fault::Io { path, source } => RecordError::Io { path, source },
        Fault::Insecure { path, reason } => RecordError::Insecure { path, reason },
        Fault::Busy(peer) => RecordError::Busy { peer },
    }
}

/// Read one record, or `None` when nothing is at `path`.
fn read_file(path: &Path, expected: &PeerId) -> Result<Option<PeerRecord>, RecordError> {
    let file = match private::open_private(path) {
        Ok(Some(file)) => file,
        Ok(None) => return Ok(None),
        Err(private::PrivateFileError::Insecure(reason)) => {
            return Err(RecordError::Insecure {
                path: path.to_owned(),
                reason,
            });
        }
        Err(private::PrivateFileError::Io(source)) => {
            return Err(RecordError::Unreadable {
                path: path.to_owned(),
                source,
            });
        }
    };
    let (bytes, length) = private::read_capped(file, MAX_RECORD_BYTES + 1).map_err(|source| {
        RecordError::Unreadable {
            path: path.to_owned(),
            source,
        }
    })?;
    if let Some(length) = length
        && length > MAX_RECORD_BYTES
    {
        return Err(RecordError::Malformed {
            path: path.to_owned(),
            reason: RecordMalformed::TooLarge { bytes: length },
        });
    }
    if bytes.is_empty() {
        return Err(RecordError::Malformed {
            path: path.to_owned(),
            reason: RecordMalformed::Empty,
        });
    }
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(RecordError::Malformed {
            path: path.to_owned(),
            reason: RecordMalformed::TooLarge {
                bytes: bytes.len() as u64,
            },
        });
    }
    decode(&bytes, expected)
        .map(Some)
        .map_err(|reason| RecordError::Malformed {
            path: path.to_owned(),
            reason,
        })
}

/// Publish `record` atomically: a private temporary file beside the destination,
/// flushed, and published by one rename.
fn publish(dir: &Path, record: &PeerRecord) -> Result<(), RecordError> {
    let path = store::path_in(dir, &record.name, RECORD_EXTENSION);
    let bytes = encode(record, &path)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(RecordError::TooLarge {
            path,
            bytes: bytes.len() as u64,
        });
    }
    let mut temp = private::private_temp(&path, ".peer.").map_err(|error| match error {
        private::PrivateFileError::Io(source) => RecordError::Io {
            path: path.clone(),
            source,
        },
        private::PrivateFileError::Insecure(reason) => RecordError::Insecure {
            path: path.clone(),
            reason,
        },
    })?;
    temp.write_all(&bytes).map_err(|source| RecordError::Io {
        path: path.clone(),
        source,
    })?;
    temp.as_file()
        .sync_all()
        .map_err(|source| RecordError::Io {
            path: path.clone(),
            source,
        })?;
    temp.persist(&path).map_err(|error| RecordError::Io {
        path: path.clone(),
        source: error.error,
    })?;
    Ok(())
}

/// Append a record's address fields: the list, the moment of every address it lists, and the
/// disproved addresses.
fn encode_addresses(
    bytes: &mut Vec<u8>,
    record: &PeerRecord,
    path: &Path,
) -> Result<(), RecordError> {
    if !record.addresses.is_empty() {
        let mut body = Vec::with_capacity(1 + record.addresses.len() * 27);
        body.push(
            u8::try_from(record.addresses.len())
                .expect("an address list is capped at MAX_REMEMBERED_ADDRESSES, which fits a byte"),
        );
        for address in &record.addresses {
            address::encode(&mut body, Some(*address));
        }
        field(bytes, tag::ADDRESSES, &body, path)?;
        // Every listed address has a moment, and the tag is written whenever the list is: this
        // build never writes an address without its age, and a reader refuses a record that does.
        let known: Vec<(SocketAddr, Timestamp)> = record
            .addresses
            .iter()
            .map(|address| (*address, record.moment_of(*address)))
            .collect();
        let mut body = Vec::with_capacity(1 + known.len() * 35);
        body.push(
            u8::try_from(known.len())
                .expect("a moment list is capped at MAX_REMEMBERED_ADDRESSES, which fits a byte"),
        );
        for (address, at) in &known {
            address::encode(&mut body, Some(*address));
            body.extend_from_slice(&at.unix_seconds().to_be_bytes());
        }
        field(bytes, tag::ADDRESS_MOMENTS, &body, path)?;
    }
    if !record.disproved.is_empty() {
        let mut body = Vec::with_capacity(1 + record.disproved.len() * 27);
        body.push(
            u8::try_from(record.disproved.len()).expect(
                "a disproved list is capped at MAX_REMEMBERED_ADDRESSES, which fits a byte",
            ),
        );
        for address in &record.disproved {
            address::encode(&mut body, Some(*address));
        }
        field(bytes, tag::DISPROVED, &body, path)?;
    }
    Ok(())
}

/// The record's bytes, or the refusal a body too large for the field length would
/// be. [`publish`] reports that as [`RecordError::TooLarge`] and writes nothing.
fn encode(record: &PeerRecord, path: &Path) -> Result<Vec<u8>, RecordError> {
    let mut bytes = Vec::with_capacity(128);
    bytes.extend_from_slice(MAGIC);
    bytes.push(VERSION);
    field(&mut bytes, tag::NAME, record.name.as_bytes(), path)?;
    if let Some(public) = &record.public {
        field(&mut bytes, tag::PUBLIC_KEY, public.as_bytes(), path)?;
    }
    if let Some(at) = record.paired_at {
        field(
            &mut bytes,
            tag::PAIRED_AT,
            &at.unix_seconds().to_be_bytes(),
            path,
        )?;
    }
    encode_addresses(&mut bytes, record, path)?;
    field(&mut bytes, tag::FAILURES, &[record.failures], path)?;
    if let Some(attempt) = record.attempt {
        let mut body = Vec::with_capacity(12);
        body.extend_from_slice(&attempt.expires_at.unix_seconds().to_be_bytes());
        body.extend_from_slice(
            &u32::try_from(attempt.lifetime.as_secs())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        field(&mut bytes, tag::ATTEMPT, &body, path)?;
    }
    if let Some(at) = record.withdrawn_at {
        field(
            &mut bytes,
            tag::WITHDRAWN,
            &at.unix_seconds().to_be_bytes(),
            path,
        )?;
    }
    if let Some(at) = record.last_withdrawn_at {
        field(
            &mut bytes,
            tag::LAST_WITHDRAWN,
            &at.unix_seconds().to_be_bytes(),
            path,
        )?;
    }
    if let Some(binding) = &record.binding {
        let body = binding
            .encode_body()
            .map_err(|detail| RecordError::Binding { detail })?;
        field(&mut bytes, tag::BINDING, &body, path)?;
    }
    if let Some(claim) = &record.claim {
        field(&mut bytes, tag::CLAIM, claim, path)?;
    }
    for (assistant, at) in &record.defaults {
        let mut body = Vec::with_capacity(12);
        match assistant {
            Some(assistant) => assistant.encode_into(&mut body),
            // A label is never empty, so a zero length is the marker for "this peer, while this
            // machine has bound nothing".
            None => body.extend_from_slice(&[0, 0]),
        }
        body.extend_from_slice(&at.unix_seconds().to_be_bytes());
        field(&mut bytes, tag::DEFAULT, &body, path)?;
    }
    for right in &record.rights {
        field(&mut bytes, tag::RIGHT, &right.encode_body(), path)?;
    }
    Ok(bytes)
}

/// Append one `[tag][len u16 big-endian][body]` field.
///
/// A body over `u16::MAX` has no length it could write, and writing a truncated
/// length would produce a file this build cannot read back; it is refused instead.
fn field(bytes: &mut Vec<u8>, tag: u8, body: &[u8], path: &Path) -> Result<(), RecordError> {
    tlv::put(bytes, tag, body).map_err(|_| RecordError::TooLarge {
        path: path.to_owned(),
        bytes: bytes.len() as u64 + 3 + body.len() as u64,
    })
}

/// Read a record from its bytes. The version must be exactly [`VERSION`]; any other is refused,
/// as is a field tag this build does not know.
fn decode(bytes: &[u8], expected: &PeerId) -> Result<PeerRecord, RecordMalformed> {
    let rest = bytes.strip_prefix(MAGIC).ok_or(RecordMalformed::Magic)?;
    let (&version, rest) = rest.split_first().ok_or(RecordMalformed::Magic)?;
    if version != VERSION {
        return Err(RecordMalformed::Version { found: version });
    }
    let mut record = PeerRecord::empty(*expected);
    let mut seen = tlv::Seen::default();
    // The address list is composed after the whole field list is read, so the order its tags
    // arrive in cannot change the answer.
    let mut listed: Vec<SocketAddr> = Vec::new();
    for field in tlv::Fields::new(rest) {
        let (tag, body) = field.map_err(|error| malformed(error.tag, error.detail))?;
        // Only `DEFAULT` and `RIGHT` are lists; every other known tag is written at most once, so
        // a second one is a shape this build never writes. (An unknown tag never reaches a second
        // occurrence: the match below refuses its first.)
        if !matches!(tag, tag::DEFAULT | tag::RIGHT) && !seen.first(tag) {
            return Err(RecordMalformed::Duplicate { tag });
        }
        match tag {
            tag::NAME => {
                let key: [u8; FINGERPRINT_LEN] = body
                    .try_into()
                    .map_err(|_| malformed(tag, "is not a 32-byte name"))?;
                record.name = Fingerprint::from_digest(key);
            }
            tag::PUBLIC_KEY => {
                record.public = Some(
                    PublicKey::from_spki(body)
                        .ok_or_else(|| malformed(tag, "is not an ML-DSA-44 public key"))?,
                );
            }
            tag::PAIRED_AT => {
                record.paired_at = Some(Timestamp::from_unix_seconds(read_u64(tag, body)?));
            }
            tag::ADDRESSES => {
                listed = read_addresses(tag, body)?;
            }
            tag::ADDRESS_MOMENTS => {
                record.learned = read_address_moments(tag, body)?;
            }
            tag::DISPROVED => {
                record.disproved = read_addresses(tag, body)?;
            }
            tag::FAILURES => {
                let [failures] = body else {
                    return Err(malformed(tag, "is not one byte"));
                };
                record.failures = *failures;
            }
            tag::ATTEMPT => {
                record.attempt = Some(read_attempt(tag, body)?);
            }
            tag::WITHDRAWN => {
                record.withdrawn_at = Some(Timestamp::from_unix_seconds(read_u64(tag, body)?));
            }
            tag::LAST_WITHDRAWN => {
                record.last_withdrawn_at = Some(Timestamp::from_unix_seconds(read_u64(tag, body)?));
            }
            tag::BINDING => {
                record.binding =
                    Some(Binding::decode_body(body).map_err(|detail| malformed(tag, detail))?);
            }
            tag::CLAIM => {
                Fact::decode_stored(body).map_err(|detail| malformed(tag, detail))?;
                record.claim = Some(body.to_vec());
            }
            tag::DEFAULT => read_default(&mut record, tag, body)?,
            tag::RIGHT => read_right(&mut record, tag, body)?,
            _ => return Err(malformed(tag, "is not a field this build reads")),
        }
    }
    compose(record, &seen, expected, listed)
}

/// Finish a decoded record: the name it must carry, the key that must answer to it, and the
/// address list.
fn compose(
    mut record: PeerRecord,
    seen: &tlv::Seen,
    expected: &PeerId,
    listed: Vec<SocketAddr>,
) -> Result<PeerRecord, RecordMalformed> {
    if !seen.has(tag::NAME) {
        return Err(RecordMalformed::NoName);
    }
    if record.name != *expected {
        return Err(RecordMalformed::NameMismatch {
            named: *expected,
            found: record.name,
        });
    }
    // A key on file is the peer's only if its digest is the name the record is filed under:
    // one record, one name, one key, and no way to write a record that claims two.
    if let Some(public) = &record.public
        && public.fingerprint() != record.name
    {
        return Err(malformed(
            tag::PUBLIC_KEY,
            "is not the key its digest names",
        ));
    }
    // A record that says it is a pair must carry the key the comparison attested: the name is the
    // key's digest, and one with no key on file is a name nothing answers to.
    if record.public.is_none() && (record.paired_at.is_some() || record.pair().is_some()) {
        return Err(RecordMalformed::NoPublicKey);
    }
    if record.stranger_disagrees() {
        return Err(malformed(
            tag::PAIRED_AT,
            "is missing beside a field only a pair holds",
        ));
    }
    if record.withdrawal_disagrees() {
        return Err(malformed(
            tag::WITHDRAWN,
            "stands without a last moment at least as late, or beside a right or a default",
        ));
    }
    // Every record this build writes carries the failure count, so a record without it is not one
    // this build wrote.
    if !seen.has(tag::FAILURES) {
        return Err(malformed(tag::FAILURES, "is missing"));
    }
    record.addresses = listed;
    // Every listed address has its moment beside it: this build writes one for each, so a record
    // that lists an address without one is not this build's.
    if record
        .addresses
        .iter()
        .any(|address| !record.learned.contains_key(address))
    {
        return Err(malformed(
            tag::ADDRESS_MOMENTS,
            "does not name every listed address",
        ));
    }
    // A moment belongs to an address the record lists: this build never writes an age for an
    // address it has stopped holding.
    if record
        .learned
        .keys()
        .any(|address| !record.addresses.contains(address))
    {
        return Err(malformed(
            tag::ADDRESS_MOMENTS,
            "names an address the record does not list",
        ));
    }
    // The two lists are disjoint: an address that answered with another machine's key or another
    // build is not offered to a dial again, and a record that lists one in both is not this
    // build's.
    if record
        .addresses
        .iter()
        .any(|address| record.disproved.contains(address))
    {
        return Err(malformed(
            tag::DISPROVED,
            "names an address the record still lists",
        ));
    }
    Ok(record)
}

/// Read one address-list field: a count and that many addresses.
///
/// Shared by [`ADDRESSES`] and [`DISPROVED`], which say the same thing in the same shape. A
/// count of zero, a count past `MAX_REMEMBERED_ADDRESSES`, an address that does not decode,
/// a repeated address and a byte after the last one are this field being malformed: a list that
/// does not read exactly is not a list this build may trust. A repeat is refused because both
/// lists are written through [`address::distinct`], so this build never writes one.
fn read_addresses(tag: u8, body: &[u8]) -> Result<Vec<SocketAddr>, RecordMalformed> {
    let (&count, mut rest) = body
        .split_first()
        .ok_or_else(|| malformed(tag, "has no count"))?;
    let count = usize::from(count);
    if count == 0 || count > MAX_REMEMBERED_ADDRESSES {
        return Err(malformed(
            tag,
            format!("names {count} addresses, not one to {MAX_REMEMBERED_ADDRESSES}"),
        ));
    }
    let mut addresses = Vec::with_capacity(count);
    for _ in 0..count {
        let (candidate, after) = address::decode(rest)
            .ok_or_else(|| malformed(tag, "has an address that does not read"))?;
        addresses.push(candidate.ok_or_else(|| malformed(tag, "has a missing address"))?);
        rest = after;
    }
    if !rest.is_empty() {
        return Err(malformed(tag, "has a byte after its last address"));
    }
    let mut unique = BTreeSet::new();
    for address in &addresses {
        if !unique.insert(*address) {
            return Err(malformed(tag, "repeats an address"));
        }
    }
    Ok(addresses)
}

/// Read one `ADDRESS_MOMENTS` field: a count, then an address and its moment per entry.
///
/// A count of zero, a count past `MAX_REMEMBERED_ADDRESSES`, an address that does not decode,
/// a missing or extra moment, a repeated address and a byte after the last entry are all this
/// field being malformed: a list that does not read exactly is not a list this build may trust.
fn read_address_moments(
    tag: u8,
    body: &[u8],
) -> Result<BTreeMap<SocketAddr, Timestamp>, RecordMalformed> {
    let (&count, mut rest) = body
        .split_first()
        .ok_or_else(|| malformed(tag, "has no count"))?;
    let count = usize::from(count);
    if count == 0 || count > MAX_REMEMBERED_ADDRESSES {
        return Err(malformed(
            tag,
            format!("names {count} addresses, not one to {MAX_REMEMBERED_ADDRESSES}"),
        ));
    }
    let mut moments = BTreeMap::new();
    for _ in 0..count {
        let (candidate, after) = address::decode(rest)
            .ok_or_else(|| malformed(tag, "has an address that does not read"))?;
        let address = candidate.ok_or_else(|| malformed(tag, "has a missing address"))?;
        let (seconds, after) = after
            .split_first_chunk::<8>()
            .ok_or_else(|| malformed(tag, "has an address without its moment"))?;
        let moment = Timestamp::from_unix_seconds(u64::from_be_bytes(*seconds));
        if moments.insert(address, moment).is_some() {
            return Err(malformed(tag, "repeats an address"));
        }
        rest = after;
    }
    if !rest.is_empty() {
        return Err(malformed(tag, "has a byte after its last entry"));
    }
    Ok(moments)
}

/// A malformed record field, naming the tag it was found under.
fn malformed(tag: u8, detail: impl Into<String>) -> RecordMalformed {
    RecordMalformed::Field {
        tag,
        detail: detail.into(),
    }
}

/// Read one `ATTEMPT` field: a moment and the lifetime it was made with.
fn read_attempt(tag: u8, body: &[u8]) -> Result<Attempt, RecordMalformed> {
    let not_twelve = || malformed(tag, "is not twelve bytes");
    let (expires, rest) = body.split_first_chunk::<8>().ok_or_else(not_twelve)?;
    let (lifetime, rest) = rest.split_first_chunk::<4>().ok_or_else(not_twelve)?;
    if !rest.is_empty() {
        return Err(not_twelve());
    }
    Ok(Attempt {
        expires_at: Timestamp::from_unix_seconds(u64::from_be_bytes(*expires)),
        lifetime: Duration::from_secs(u64::from(u32::from_be_bytes(*lifetime))),
    })
}

/// Read one `DEFAULT` field: the pair the default acted for and the moment it did.
///
/// A body that starts with a zero length is this peer while this machine has bound nothing: a
/// label is never empty, so the two shapes cannot be confused.
fn read_default(record: &mut PeerRecord, tag: u8, body: &[u8]) -> Result<(), RecordMalformed> {
    let (assistant, rest) = if body.starts_with(&[0, 0]) {
        (None, &body[2..])
    } else {
        let (assistant, rest) =
            Label::decode_from(body).map_err(|detail| malformed(tag, detail))?;
        (Some(assistant), rest)
    };
    let seconds: [u8; 8] = rest
        .try_into()
        .map_err(|_| malformed(tag, "does not end in a moment"))?;
    if record
        .defaults
        .iter()
        .any(|(stored, _)| *stored == assistant)
    {
        let which = assistant.as_ref().map_or_else(
            || "this peer with no binding".to_owned(),
            |assistant| format!("the pair with `{assistant}`"),
        );
        return Err(malformed(tag, format!("repeats {which}")));
    }
    record.defaults.push((
        assistant,
        Timestamp::from_unix_seconds(u64::from_be_bytes(seconds)),
    ));
    Ok(())
}

/// Read one `RIGHT` field.
fn read_right(record: &mut PeerRecord, tag: u8, body: &[u8]) -> Result<(), RecordMalformed> {
    let right = Right::decode_body(body).map_err(|detail| malformed(tag, detail))?;
    if record.rights.iter().any(|stored| {
        stored.assistant() == right.assistant() && stored.capability() == right.capability()
    }) {
        return Err(malformed(
            tag,
            format!(
                "repeats `{}` for `{}`",
                right.capability(),
                right.assistant()
            ),
        ));
    }
    record.rights.push(right);
    Ok(())
}

fn read_u64(tag: u8, body: &[u8]) -> Result<u64, RecordMalformed> {
    let bytes: [u8; 8] = body
        .try_into()
        .map_err(|_| malformed(tag, "is not eight bytes"))?;
    Ok(u64::from_be_bytes(bytes))
}

impl RecordError {
    /// Whether a person's act can change this: the one question every failure answers the same
    /// way.
    ///
    /// A fault [`Self::deferrable`] calls the moment's is the machine's to retry, and this machine's
    /// own binding value and a root the host mistyped are no person's to repair either. A claim is
    /// answered by what is wrong with the bytes the peer sent — a fact of another version is a
    /// person's to mend by running the build that wrote it, as any other version fault is — and
    /// everything else is a person's: a record another account can reach, bytes this build cannot
    /// read, one over the cap, a locked attempt and a closed pair are cleared or repaired on the
    /// machine the person runs.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Insecure { reason, .. } => reason.person_can_help(),
            Self::Claim { reason, .. } => reason.person_can_help(),
            Self::Binding { .. } | Self::RootMissing { .. } => false,
            other => !other.deferrable(),
        }
    }
}

impl RecordMalformed {
    /// Whether a person's act can change this: the one question every failure answers the same way.
    ///
    /// Every fault of a record's bytes is a person's, whichever it is: the file is this machine's own
    /// state about one peer, so it is cleared or repaired on the machine the person runs. The other
    /// stored formats answer the same way for the same reason, and their docs point here.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        true
    }
}

impl LimitsError {
    /// Whether a person's act can change this: the one question every failure answers the same way.
    ///
    /// The limits are the host's configuration, so no person's act changes them.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        false
    }
}
