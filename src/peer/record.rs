//! The durable peer record: one file per peer under the storage root.
//! `mahbot-peer-record`, the version placeholder byte, then `[tag][len u16 big-endian][body]`.
//! Tags: `0x01` name (32-byte digest, the file's 64-hex name), `0x02` pairing moment, `0x03`
//! failures, `0x04` attempt (8 expiry, 4 lifetime), `0x05` withdrawal, `0x06` binding, `0x07`
//! claim, `0x08` retired, `0x09` right, `0x0a` last withdrawal, `0x0b` addresses,
//! `0x0c` moments, `0x0d` disproved, `0x0e` composite public key (whose own first byte is
//! `PUBLIC_KEY_TAG` `0x01`), `0x0f` rendezvous ratchet (200 bytes: chain state, step, four previous
//! handles, previous blob key). A publish flushes the file before the rename, then `peers/` after it
//! and, when the temporary was staged in the configured temporary directory, that directory too; a
//! removal flushes `peers/` too.

// The rig reads and writes records directly; a default build reaches them through the layers.
#![cfg_attr(not(feature = "internals"), allow(dead_code))]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockWriteGuard};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::address;
use crate::durable;
use crate::identity::access::Insecurity;
use crate::identity::{FINGERPRINT_LEN, Fingerprint, PeerId, PublicKey};
use crate::peer::access::{
    Binding, Claim, Fact, FactError, Label, Pair, Right, RightName, Standing,
};
use crate::peer::rendezvous::{PairRendezvous, Ratchet, SECRET_LEN};
use crate::peer::store::{self, Fault, LOCK_ATTEMPTS, Lock, Locking, ONE_ATTEMPT};
use crate::peer::tlv;
use crate::private::{self, Staging};
use crate::retry::{Retry, io_retry};
use crate::tls::PeerPolicy;

const PEERS_DIR: &str = "peers";

/// A file in `peers/` without it is ignored as a record; a leftover `.peer.` temporary in `peers/`
/// or the configured temporary directory is swept when the store opens.
const RECORD_EXTENSION: &str = "record";

const MAGIC: &[u8] = b"mahbot-peer-record";

/// Version one: the placeholder byte the record carries, written and never read.
const VERSION: u8 = 1;

/// A permanent format bound: a reader refuses a count above it; more addresses need a new
/// format.
pub const MAX_REMEMBERED_ADDRESSES: usize = 4;

// The count is one byte on the wire, so the bound must fit one.
const _: () = assert!(MAX_REMEMBERED_ADDRESSES <= u8::MAX as usize);

/// A bound on a rare, short-lived state; a fact that does not fit is dropped.
pub const MAX_HELD_PEERS: usize = 16;

/// How many unrecorded peers keep an in-memory failure count or attempt: enough for a person's
/// ceremonies, small enough that a stranger cannot grow memory without bound.
const MAX_PENDING_PEERS: usize = 64;

/// Both directions are held: a fact the file does not carry yet must still decide what this
/// machine dials, and a newer held fact must win when the write lands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AddressFact {
    address: SocketAddr,
    at: Timestamp,
    /// A completed handshake or a successful pairing proved the address when this is set.
    proved: bool,
}

/// The record ceiling: 10 MiB, room for a machine bound to very many labels: a pair holds at most
/// 64 rights of names up to 64 bytes, about 13 KiB of right rows. A write that would cross it is
/// refused as too large. A hostile file is not read into memory.
pub const MAX_RECORD_BYTES: u64 = 10 * 1024 * 1024;

mod tag {
    pub const NAME: u8 = 0x01;
    pub const PAIRED_AT: u8 = 0x02;
    pub const FAILURES: u8 = 0x03;
    pub const ATTEMPT: u8 = 0x04;
    pub const WITHDRAWN: u8 = 0x05;
    pub const BINDING: u8 = 0x06;
    pub const CLAIM: u8 = 0x07;
    pub const RIGHT: u8 = 0x09;
    /// The moment of the fresh withdrawal that withdrew trust; kept after a return.
    pub const LAST_WITHDRAWN: u8 = 0x0a;
    pub const ADDRESSES: u8 = 0x0b;
    pub const ADDRESS_MOMENTS: u8 = 0x0c;
    pub const DISPROVED: u8 = 0x0d;
    pub const PUBLIC_KEY: u8 = 0x0e;
    pub const RENDEZVOUS: u8 = 0x0f;
}

/// The longest duration the crate turns into a wait: ten years. A right's term, an attempt's
/// lifetime and a displayed remaining wait are all bounded by it, so adding any of them to an
/// instant cannot overflow a timer.
pub const MAX_DURATION: Duration = Duration::from_hours(87_600);

const _: () = assert!(
    MAX_DURATION.as_secs() <= u32::MAX as u64,
    "an attempt lifetime must fit the record's four-byte field"
);

/// Whole seconds since the Unix epoch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(u64);

impl Timestamp {
    #[must_use]
    pub const fn from_unix_seconds(seconds: u64) -> Self {
        Self(seconds)
    }

    #[must_use]
    pub const fn unix_seconds(self) -> u64 {
        self.0
    }

    #[must_use]
    pub fn plus(self, after: Duration) -> Self {
        Self(self.0.saturating_add(after.as_secs()))
    }

    /// The wait is capped at ten years, so no stored expiry can panic a timer.
    #[must_use]
    pub(crate) fn remaining(self, now: Self) -> Duration {
        Duration::from_secs(self.0.saturating_sub(now.0).min(MAX_DURATION.as_secs()))
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Refused when `max_failures` is zero, the lifetime is under `MIN_ATTEMPT_LIFETIME`, or it is
/// over ten years.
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
    #[must_use]
    pub const fn max_failures(self) -> u8 {
        self.max_failures
    }

    #[must_use]
    pub const fn with_max_failures(mut self, max_failures: u8) -> Self {
        self.max_failures = max_failures;
        self
    }

    #[must_use]
    pub const fn attempt_lifetime(self) -> Duration {
        self.attempt_lifetime
    }

    #[must_use]
    pub const fn with_attempt_lifetime(mut self, attempt_lifetime: Duration) -> Self {
        self.attempt_lifetime = attempt_lifetime;
        self
    }
}

/// Below one second an attempt expires before a person can finish comparing the strings.
pub const MIN_ATTEMPT_LIFETIME: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LimitsError {
    NoFailures,
    AttemptLifetime { attempt_lifetime: Duration },
    AttemptLifetimeTooLong { attempt_lifetime: Duration },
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
            Self::AttemptLifetimeTooLong { attempt_lifetime } => write!(
                f,
                "the attempt lifetime {attempt_lifetime:?} is longer than the crate can wait"
            ),
        }
    }
}

impl std::error::Error for LimitsError {}

impl Limits {
    pub(crate) fn validate(self) -> Result<(), LimitsError> {
        if self.max_failures == 0 {
            return Err(LimitsError::NoFailures);
        }
        if self.attempt_lifetime < MIN_ATTEMPT_LIFETIME {
            return Err(LimitsError::AttemptLifetime {
                attempt_lifetime: self.attempt_lifetime,
            });
        }
        if self.attempt_lifetime > MAX_DURATION {
            return Err(LimitsError::AttemptLifetimeTooLong {
                attempt_lifetime: self.attempt_lifetime,
            });
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub expires_at: Timestamp,
    /// The lifetime it was made with, so a reader sees the value the expiry was computed from.
    /// Encoded as whole seconds, so a fractional lifetime is truncated.
    pub lifetime: Duration,
}

impl Attempt {
    /// A stored expiry out of the crate's wait range reads as never reached: the record is not
    /// malformed and the attempt does not panic a wait.
    fn expired(self, now: Timestamp) -> bool {
        now >= self.expires_at
    }
}

/// A ceremony's hold on an attempt record. [`RecordStore::end_attempt`] clears the attempt only
/// while this hold is still the one that wrote it, so an abandoned ceremony cannot clear a later
/// ceremony's attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttemptClaim {
    attempt: Attempt,
    owner: u64,
}

impl AttemptClaim {
    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.attempt.expires_at
    }

    #[must_use]
    pub const fn lifetime(&self) -> Duration {
        self.attempt.lifetime
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Untrusted {
    Withdrawn(PeerId),
    Closed(PeerId),
    NotPaired(PeerId),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRecord {
    name: PeerId,
    public: Option<PublicKey>,
    paired_at: Option<Timestamp>,
    /// Newest first. An address in `disproved` is never here, and a record that lists one in
    /// both is refused where it is read.
    addresses: Vec<SocketAddr>,
    /// One moment for every listed address and none for any other; a record that disagrees is
    /// refused where it is read.
    learned: BTreeMap<SocketAddr, Timestamp>,
    /// Newest first, never offered to a dial.
    disproved: Vec<SocketAddr>,
    failures: u8,
    attempt: Option<Attempt>,
    /// The rights the peer held are removed by the same act; the binding is kept, so a return
    /// needs no new comparison.
    withdrawn_at: Option<Timestamp>,
    /// The moment of the fresh withdrawal that withdrew trust; a repeat while withdrawn leaves it
    /// alone, so action marks recorded after the first withdrawal are not forgotten. Kept after a
    /// return: the action layer forgets anything recorded before this moment.
    last_withdrawn_at: Option<Timestamp>,
    binding: Option<Binding>,
    claim: Option<Vec<u8>>,
    rights: Vec<Right>,
    /// The pair's rendezvous chain state; present exactly when the record is paired.
    ratchet: Option<Ratchet>,
}

impl PeerRecord {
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
            rights: Vec::new(),
            ratchet: None,
        }
    }

    #[must_use]
    pub const fn fingerprint(&self) -> Fingerprint {
        self.name
    }

    /// A record an address fact created for a stranger has none; a key on file is checked
    /// against the name on every read.
    #[must_use]
    pub fn public_key(&self) -> Option<&PublicKey> {
        self.public.as_ref()
    }

    #[must_use]
    pub const fn paired_at(&self) -> Option<Timestamp> {
        self.paired_at
    }

    #[must_use]
    pub const fn is_paired(&self) -> bool {
        self.paired_at.is_some()
    }

    #[must_use]
    pub fn ratchet(&self) -> Option<&Ratchet> {
        self.ratchet.as_ref()
    }

    #[must_use]
    pub fn last_address(&self) -> Option<SocketAddr> {
        self.addresses.first().copied()
    }

    /// Written by the source address of an accepted connection the tie-break kept, the address a
    /// dial completed at when that dial is the connection the pair kept, or the address a
    /// successful pairing carried for the peer. A hint that turns out wrong leaves like any other
    /// address: a handshake there that proves another key disproves it.
    #[must_use]
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// `None` means the address is not remembered, not that its age is unknown: every listed
    /// address has a moment.
    #[must_use]
    pub fn learned_at(&self, address: SocketAddr) -> Option<Timestamp> {
        self.learned.get(&address).copied()
    }

    pub(crate) fn moment_of(&self, address: SocketAddr) -> Timestamp {
        self.learned_at(address).expect(
            "every remembered address has a moment: `prove` writes one and the reader refuses \
             without",
        )
    }

    /// Out of the address list, so no dial reads them again; a fresh statement from the beacon,
    /// the caller or the peer is tried once more.
    #[must_use]
    pub fn disproved(&self) -> &[SocketAddr] {
        &self.disproved
    }

    /// Only `apply` calls this, so a disproof is never applied without its moment being weighed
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

    /// Only `apply` calls this, and it has already refused a fact strictly older than a proof on
    /// file.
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

    /// A strictly newer stored proof outranks the incoming fact whatever order the two facts arrive
    /// in; two facts of one whole second are neither newer, so the one written last wins.
    fn stored_is_newer(&self, address: SocketAddr, at: Timestamp) -> bool {
        self.learned
            .get(&address)
            .is_some_and(|proved| *proved > at)
    }

    /// A disproof carries no moment, so a proof always brings a disproved address back.
    fn apply(&mut self, fact: AddressFact) -> bool {
        if self.stored_is_newer(fact.address, fact.at) {
            return false;
        }
        if fact.proved {
            self.prove(fact.address, fact.at)
        } else {
            self.disprove(fact.address)
        }
    }

    /// Facts are applied oldest first, so each prepended to the record's lists leaves them newest
    /// first. `held` is newest-arrival-first (see `hold`), so reversing it before the stable sort
    /// makes the later arrival of one whole second apply last and end at the front.
    fn absorb(&mut self, stated: Option<AddressFact>, held: &[AddressFact]) -> bool {
        let mut facts: Vec<AddressFact> = held.iter().rev().copied().collect();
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
        facts.sort_by_key(|fact| fact.at);
        let mut changed = false;
        for fact in facts {
            if self.apply(fact) {
                changed = true;
            }
        }
        changed
    }

    #[must_use]
    pub const fn failures(&self) -> u8 {
        self.failures
    }

    #[must_use]
    pub const fn attempt(&self) -> Option<Attempt> {
        self.attempt
    }

    #[must_use]
    pub const fn is_withdrawn(&self) -> bool {
        self.withdrawn_at.is_some()
    }

    #[must_use]
    pub const fn last_withdrawn_at(&self) -> Option<Timestamp> {
        self.last_withdrawn_at
    }

    #[must_use]
    pub const fn binding(&self) -> Option<&Binding> {
        self.binding.as_ref()
    }

    #[must_use]
    pub fn claim(&self) -> Option<Claim> {
        let bytes = self.claim.as_deref()?;
        let fact = Fact::decode(bytes).expect(
            "a claim is decoded before it is stored: the record's read refuses bytes that are not \
             a fact, naming the path, and record_claim refuses them naming the peer",
        );
        Some(fact.claim(self.name))
    }

    #[must_use]
    pub fn pair(&self) -> Option<Pair> {
        self.binding()
            .map(|binding| Pair::of_binding(self.name, binding))
            .or_else(|| self.claim().map(|claim| Pair::of_claim(&claim)))
    }

    #[must_use]
    pub fn rights(&self) -> &[Right] {
        &self.rights
    }

    pub fn rights_of(&self, pair: &Pair) -> impl Iterator<Item = &Right> {
        self.rights
            .iter()
            .filter(move |right| right.label() == pair.label())
    }

    #[must_use]
    pub fn right(&self, pair: &Pair, right: &RightName) -> Option<&Right> {
        self.rights
            .iter()
            .find(|stored| stored.label() == pair.label() && stored.name() == right)
    }

    #[must_use]
    pub(crate) fn ends(&self, pair: &Pair, right: &RightName, at: Timestamp) -> bool {
        self.right(pair, right)
            .is_some_and(|right| ends_now(right, at))
    }

    /// The binding is this machine's own fact; writing the same one changes nothing.
    pub(crate) fn set_binding(&mut self, binding: Binding) -> Change {
        if self.binding.as_ref() == Some(&binding) {
            return Change::Nothing;
        }
        self.binding = Some(binding);
        Change::Write
    }

    /// One row per pair and right name: a grant, a widening and a restore all write the one row.
    pub(crate) fn store_right(&mut self, right: Right) -> Change {
        match self
            .rights
            .iter_mut()
            .find(|stored| stored.label() == right.label() && stored.name() == right.name())
        {
            Some(stored) if *stored == right => Change::Nothing,
            Some(stored) => {
                *stored = right;
                Change::Write
            }
            None => {
                self.rights.push(right);
                Change::Write
            }
        }
    }

    #[must_use]
    pub fn trusted(&self, limits: &Limits) -> bool {
        self.untrusted(limits).is_none()
    }

    /// `max_failures` failed comparisons close the pair; only a person's clear opens it again, a
    /// restart does not.
    #[must_use]
    pub const fn is_closed(&self, limits: &Limits) -> bool {
        self.failures >= limits.max_failures
    }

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

    /// A claim needs no clause of its own: a record with a claim and no key is `NoPublicKey`'s.
    fn stranger_disagrees(&self) -> bool {
        self.paired_at.is_none()
            && (self.public.is_some()
                || self.binding.is_some()
                || !self.rights.is_empty()
                || self.withdrawn_at.is_some()
                || self.last_withdrawn_at.is_some())
    }

    /// This build writes a withdrawal with a last moment at least as late and removes every right
    /// in the same publish.
    fn withdrawal_disagrees(&self) -> bool {
        self.withdrawn_at.is_some_and(|withdrawn| {
            self.last_withdrawn_at.is_none_or(|last| last < withdrawn) || !self.rights.is_empty()
        })
    }

    fn is_empty(&self) -> bool {
        self.paired_at.is_none()
            && self.addresses.is_empty()
            && self.failures == 0
            && self.attempt.is_none()
            && self.withdrawn_at.is_none()
            && self.binding.is_none()
            && self.claim.is_none()
            && self.rights.is_empty()
    }
}

/// Cheap to clone: every clone shares one map and one directory. The map is a cache of the
/// files; a caller that must see another process's write calls `reread`.
#[derive(Clone)]
pub struct RecordStore {
    inner: Arc<Inner>,
}

struct Inner {
    dir: PathBuf,
    limits: Limits,
    /// The write guard is also the writer lock: a mutation holds it across the change and the
    /// publish, after the re-read.
    records: RwLock<BTreeMap<PeerId, PeerRecord>>,
    /// One fact per address, the newest this machine knows; `hold` keeps them and `reread` folds
    /// them in.
    unpublished: Mutex<BTreeMap<PeerId, Vec<AddressFact>>>,
    /// Failures and attempts for a key this machine holds no record file with: a stranger's
    /// rejection counts against it without writing a file, and the map is bounded.
    pending: Mutex<BTreeMap<PeerId, Pending>>,
    next_pending: AtomicU64,
    /// The ceremony in this process that owns each peer's attempt; a claim from an older ceremony
    /// clears nothing.
    attempt_owners: Mutex<BTreeMap<PeerId, AttemptClaim>>,
    next_attempt: AtomicU64,
    /// One change signal per peer, shared by every layer's `Rights` over this store.
    changes: Arc<crate::peer::held::Changes>,
    /// Leftover temporaries the open could not remove; the machine reports them as startup trouble.
    sweep_failures: Mutex<Vec<private::SweepFailure>>,
    /// Where this store stages its temporaries.
    staging: Staging,
}

#[derive(Clone, Copy, Debug, Default)]
struct Pending {
    failures: u8,
    attempt: Option<Attempt>,
    order: u64,
}

fn bound_pending(pending: &mut BTreeMap<PeerId, Pending>, peer: &PeerId) {
    if !pending.contains_key(peer) && pending.len() >= MAX_PENDING_PEERS {
        let oldest = pending
            .iter()
            .min_by_key(|(_, entry)| entry.order)
            .map(|(peer, _)| *peer);
        if let Some(oldest) = oldest {
            pending.remove(&oldest);
        }
    }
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
    /// The root must exist and is never created: a mistyped or deleted root fails loudly rather
    /// than opening as a machine which knows nobody. A damaged record file is isolated: the store
    /// opens over every record it can read and reports the rest where they are read.
    pub fn open(root: &Path, limits: Limits) -> Result<Self, RecordError> {
        Self::open_staged(root, limits, &Staging::sibling())
    }

    /// The same open, sweeping and publishing through `staging`.
    pub(crate) fn open_staged(
        root: &Path,
        limits: Limits,
        staging: &Staging,
    ) -> Result<Self, RecordError> {
        if !root.is_dir() {
            return Err(RecordError::RootMissing {
                path: root.to_owned(),
            });
        }
        let dir = Self::dir_in(root);
        private::create_private_dir(&dir).map_err(|error| file_fault(&dir, error))?;
        let sweep_failures = sweep_temps(&dir, staging);
        let records = load(&dir)?;
        Ok(Self {
            inner: Arc::new(Inner {
                dir,
                limits,
                records: RwLock::new(records),
                unpublished: Mutex::new(BTreeMap::new()),
                pending: Mutex::new(BTreeMap::new()),
                next_pending: AtomicU64::new(1),
                attempt_owners: Mutex::new(BTreeMap::new()),
                next_attempt: AtomicU64::new(1),
                changes: Arc::new(crate::peer::held::Changes::default()),
                sweep_failures: Mutex::new(sweep_failures),
                staging: staging.clone(),
            }),
        })
    }

    pub(crate) fn changes(&self) -> Arc<crate::peer::held::Changes> {
        Arc::clone(&self.inner.changes)
    }

    pub(crate) fn take_sweep_failures(&self) -> Vec<private::SweepFailure> {
        std::mem::take(
            &mut *self
                .inner
                .sweep_failures
                .lock()
                .expect("the sweep failures are not poisoned"),
        )
    }

    /// Only an expired attempt goes, and each file is re-read so an attempt another process
    /// started is kept. A record left holding nothing is removed, so `peers/` cannot grow one
    /// file per invented identity; a held address fact keeps it, since a failed write delays the
    /// file, never the fact.
    pub fn prune_expired(&self, now: Timestamp) -> Result<(), RecordError> {
        self.pending().retain(|_, entry| {
            if entry.attempt.is_some_and(|attempt| attempt.expired(now)) {
                entry.attempt = None;
            }
            entry.failures > 0 || entry.attempt.is_some()
        });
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
        self.owners().retain(|_, claim| !claim.attempt.expired(now));
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    #[must_use]
    pub fn limits(&self) -> Limits {
        self.inner.limits
    }

    #[must_use]
    pub fn get(&self, peer: &PeerId) -> Option<PeerRecord> {
        self.records().get(peer).cloned()
    }

    /// A caller that reads each record on its own cannot be blinded by the first record it cannot
    /// parse, and a badly named record file is reported beside the peers rather than hiding them.
    pub(crate) fn listing(&self) -> Result<Listing, RecordError> {
        list(&self.inner.dir)
    }

    pub(crate) fn listed(&self) -> Result<Vec<PeerId>, RecordError> {
        self.listing().map(|listing| listing.peers)
    }

    #[must_use]
    pub fn is_paired(&self, peer: &PeerId) -> bool {
        self.records().get(peer).is_some_and(PeerRecord::is_paired)
    }

    #[must_use]
    pub(crate) fn binding(&self, peer: &PeerId) -> Option<Binding> {
        self.records()
            .get(peer)
            .and_then(|record| record.binding().cloned())
    }

    #[must_use]
    pub fn is_closed(&self, peer: &PeerId) -> bool {
        // The record map is read first and its guard released before the pending lock: the lock
        // order is map then pending, never the reverse.
        {
            let records = self.records();
            if let Some(record) = records.get(peer) {
                return record.is_closed(&self.inner.limits);
            }
        }
        self.pending()
            .get(peer)
            .is_some_and(|pending| pending.failures >= self.inner.limits.max_failures)
    }

    /// Clear an unrecorded key's pending state. The caller holds the record lock across the check
    /// and the removal, so a concurrent failure or pairing for that key cannot land in between;
    /// the pending map itself is never held across disk I/O. Returns false when the key has
    /// nothing pending.
    pub(crate) fn clear_pending(&self, peer: &PeerId) -> bool {
        let attempt = {
            let pending = self.pending();
            match pending.get(peer) {
                Some(entry) if entry.failures > 0 || entry.attempt.is_some() => entry.attempt,
                _ => return false,
            }
        };
        self.pending().remove(peer);
        if let Some(attempt) = attempt {
            self.disown_attempt(peer, attempt);
        }
        true
    }

    /// The state of a key with no record file: `Closed` once its in-memory failure count reached
    /// the limit, `NotPaired` otherwise.
    pub(crate) fn absent(&self, peer: &PeerId) -> Untrusted {
        if self.is_closed(peer) {
            Untrusted::Closed(*peer)
        } else {
            Untrusted::NotPaired(*peer)
        }
    }

    /// The verdict for a record already read: `None` when it vouches for the pair; a missing
    /// record is `NotPaired` unless the in-memory failure count closed that key, in which case it
    /// is `Closed` as it would be with a file.
    pub(crate) fn verdict(&self, peer: &PeerId, record: Option<PeerRecord>) -> Option<Untrusted> {
        match record {
            Some(record) => record.untrusted(&self.inner.limits),
            None => Some(self.absent(peer)),
        }
    }

    /// Read from the record on disk: a withdrawal written through any handle refuses the next
    /// handshake. A record that cannot be read is not trusted.
    pub(crate) fn trusted(&self, peer: &PeerId) -> bool {
        self.reread(peer)
            .ok()
            .flatten()
            .is_some_and(|record| record.trusted(&self.inner.limits))
    }

    /// A second store over one root calls this to see what the other wrote; nothing in this crate
    /// calls it behind a caller's back.
    pub fn reload(&self) -> Result<(), RecordError> {
        let records = load(&self.inner.dir)?;
        let mut map = self.write_map();
        // A record the reload did not find is gone, and a held fact about it has no file left to be
        // published into.
        self.unpublished_map()
            .retain(|peer, _| records.contains_key(peer));
        *map = records;
        Ok(())
    }

    /// The peer is the key's own digest. A completed pairing replaces the moment and the
    /// rendezvous chain together: both sides anchor the same step on the opening moment and start
    /// from the same secret derived from the transcript.
    pub fn record_pairing(
        &self,
        key: &PublicKey,
        at: Timestamp,
        secret: &[u8; SECRET_LEN],
    ) -> Result<(), RecordError> {
        self.record_pairing_with(key, at, secret, |_, _| Ok(()))
    }

    /// As `record_pairing`, with `extra` applied to the same record in the same publish: a refusal
    /// from `extra` leaves nothing written, so a pairing and a binding commit together or not at
    /// all.
    pub(crate) fn record_pairing_with<E>(
        &self,
        key: &PublicKey,
        at: Timestamp,
        secret: &[u8; SECRET_LEN],
        extra: impl FnOnce(&mut PeerRecord, Timestamp) -> Result<(), E>,
    ) -> Result<(), E>
    where
        E: From<RecordError>,
    {
        let peer = key.fingerprint();
        let mut locked = self.locked(&peer, Locking::Bounded).map_err(E::from)?;
        let (carried, pending_attempt) = {
            let pending = self.pending();
            pending
                .get(&peer)
                .map_or((0, None), |pending| (pending.failures, pending.attempt))
        };
        let mut cleared = None;
        locked
            .change(Absent::Create, |record, limits| {
                if record.is_closed(limits) || carried >= limits.max_failures {
                    return Err(E::from(RecordError::Closed { peer }));
                }
                record.paired_at = Some(at);
                record.public = Some(key.clone());
                record.ratchet = Some(Ratchet::new(secret));
                cleared = record.attempt;
                record.attempt = None;
                record.failures = record.failures.max(carried);
                extra(record, at)?;
                Ok(Change::Write)
            })
            .map(drop)?;
        self.pending().remove(&peer);
        if let Some(attempt) = cleared.or(pending_attempt) {
            self.disown_attempt(&peer, attempt);
        }
        Ok(())
    }

    /// The peer's rendezvous handles and key blob keys around `now`. The step is anchored at the
    /// pairing moment and never rewinds: a clock that steps back keeps the stored high-water step.
    /// The record is reread so a removed or re-paired record is seen at once: each call takes the
    /// record-map write lock to read it, which a presence registration round spends once per
    /// paired peer before any catch-up reads again. The catch-up is hashed outside the record lock
    /// and adopted only while the stored chain is still the snapshot, so a concurrent pairing
    /// that resets the chain cannot be advanced with a stale step.
    pub fn rendezvous(
        &self,
        peer: &PeerId,
        me: &Fingerprint,
        now: Timestamp,
    ) -> Result<Option<PairRendezvous>, RecordError> {
        enum Outcome {
            Paired(Ratchet),
            Conflict,
        }
        loop {
            let Some(record) = self.reread(peer)? else {
                return Ok(None);
            };
            let (Some(anchor), Some(ratchet)) = (record.paired_at(), record.ratchet()) else {
                return Ok(None);
            };
            let clock_step = |anchor: Timestamp| {
                now.unix_seconds().saturating_sub(anchor.unix_seconds())
                    / crate::beacon::HANDLE_EPOCH_SECS
            };
            let target = clock_step(anchor);
            if target <= ratchet.step() {
                return Ok(Some(ratchet.rendezvous(me, peer)));
            }
            // Hash the catch-up outside the record lock so an advance does not stall other peers'
            // writes; the update adopts it only while the stored chain is still the snapshot.
            let mut advanced = ratchet.clone();
            advanced.advance(target, me, peer);
            if advanced == *ratchet {
                return Ok(Some(ratchet.rendezvous(me, peer)));
            }
            let mut next = Some(advanced);
            let mut outcome = None;
            let saved = self.update_existing(peer, Locking::Bounded, |record, _| {
                let (Some(anchor), Some(current)) = (record.paired_at(), record.ratchet.as_mut())
                else {
                    return Ok(Change::Nothing);
                };
                if clock_step(anchor) <= current.step() {
                    outcome = Some(Outcome::Paired(current.clone()));
                    return Ok(Change::Nothing);
                }
                if *current != *ratchet {
                    outcome = Some(Outcome::Conflict);
                    return Ok(Change::Nothing);
                }
                let Some(advanced) = next.take() else {
                    return Ok(Change::Nothing);
                };
                *current = advanced.clone();
                outcome = Some(Outcome::Paired(advanced));
                Ok(Change::Write)
            });
            match saved {
                Ok(Some(_)) if matches!(outcome.as_ref(), Some(Outcome::Conflict)) => {}
                Ok(Some(record)) => {
                    return Ok(record.ratchet().map(|ratchet| ratchet.rendezvous(me, peer)));
                }
                Ok(None) => return Ok(None),
                // A transient write fault must not fail a dial: the state the update read or
                // adopted still gives the current, previous and next handles for the window.
                Err(error) if error.deferrable() => match outcome {
                    Some(Outcome::Conflict) => {}
                    Some(Outcome::Paired(state)) => {
                        return Ok(Some(state.rendezvous(me, peer)));
                    }
                    None => return Err(error),
                },
                Err(error) => return Err(error),
            }
        }
    }

    /// Every peer this store holds a paired record for.
    #[must_use]
    pub(crate) fn paired_ids(&self) -> Vec<PeerId> {
        self.records()
            .iter()
            .filter(|(_, record)| record.is_paired())
            .map(|(peer, _)| *peer)
            .collect()
    }

    /// An address that arrived only as a hint from the network and did not complete is never
    /// written; the address a successful pairing carried for the peer is written and is disproved
    /// like any other if it turns out wrong. A handshake at the address already at the head still
    /// writes when its moment is newer, because that moment is what tells a stale address from a
    /// fresh one.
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

    /// Tried once and never waited on, because a dial must not stall behind another process's
    /// publish. Nothing else about the pair changes: an address only saves a beacon trip.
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

    /// A rejection counts against the key in memory even when this machine holds no record file
    /// with it: a stranger's refusal writes no file, and a completed ceremony is what creates one.
    pub fn record_failure(&self, peer: &PeerId) -> Result<(), RecordError> {
        let mut locked = self.locked(peer, Locking::Bounded)?;
        let mut cleared = None;
        let updated = locked.change(Absent::Skip, |record, limits| {
            cleared = record.attempt;
            record.failures = record.failures.saturating_add(1).min(limits.max_failures);
            record.attempt = None;
            Ok(Change::Write)
        })?;
        if updated.is_none() {
            let max = self.inner.limits.max_failures;
            let order = self.inner.next_pending.fetch_add(1, Ordering::Relaxed);
            let mut pending = self.pending();
            bound_pending(&mut pending, peer);
            let entry = pending.entry(*peer).or_default();
            cleared = cleared.or(entry.attempt);
            entry.failures = entry.failures.saturating_add(1).min(max);
            entry.attempt = None;
            entry.order = order;
        }
        if let Some(attempt) = cleared {
            self.disown_attempt(peer, attempt);
        }
        Ok(())
    }

    /// The refusal is still answered because the file does not have the fact yet. A disproof about
    /// a peer with no record writes nothing when the store holds nothing for that peer.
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

    /// The two locks are never taken in opposite orders: this one only while the record map's
    /// guard is held.
    fn unpublished_map(&self) -> std::sync::MutexGuard<'_, BTreeMap<PeerId, Vec<AddressFact>>> {
        self.inner
            .unpublished
            .lock()
            .expect("the unpublished address facts are not poisoned")
    }

    fn unpublished(&self, peer: &PeerId) -> Vec<AddressFact> {
        self.unpublished_map()
            .get(peer)
            .cloned()
            .unwrap_or_default()
    }

    /// A fact is kept unless `MAX_HELD_PEERS` other peers are held; of two facts about one address
    /// the strictly newer moment wins, and of one moment the one that arrives later. The
    /// record map's guard is taken first, so a publishing write cannot snapshot a fact a newer
    /// one has replaced.
    fn hold(&self, peer: &PeerId, fact: AddressFact) {
        let _records = self.records();
        let mut unpublished = self.unpublished_map();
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

    fn settle(&self, peer: &PeerId, written: &[AddressFact]) {
        let mut unpublished = self.unpublished_map();
        if let Some(held) = unpublished.get_mut(peer) {
            held.retain(|entry| !written.contains(entry));
            if held.is_empty() {
                unpublished.remove(peer);
            }
        }
    }

    fn discard(&self, peer: &PeerId) {
        self.unpublished_map().remove(peer);
    }

    /// A record that vanished from a `peers/` directory still there is absent; a directory not
    /// there at this instant is `Gone`, a fault of the moment, never a statement that the peer
    /// is unpaired. A held fact is part of the answer: a failed write delays the file, never
    /// the fact.
    pub fn reread(&self, peer: &PeerId) -> Result<Option<PeerRecord>, RecordError> {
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
            if !self.inner.dir.is_dir() {
                return Err(RecordError::Gone {
                    path: self.inner.dir.clone(),
                });
            }
            map.remove(peer);
            self.discard(peer);
            return Ok(None);
        };
        record.absorb(None, &unpublished);
        map.insert(*peer, record.clone());
        Ok(Some(record))
    }

    /// The bytes are decoded and re-encoded, so a claim on file is always the fact this build
    /// writes. A fact older than the one kept is ignored, and an empty body is kept with
    /// nothing written.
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

    /// Refused while the pair is closed and while an unexpired attempt is recorded; an expired
    /// one is replaced. An unrecorded key's attempt is kept in memory and writes no file.
    pub fn begin_attempt(
        &self,
        peer: &PeerId,
        now: Timestamp,
    ) -> Result<AttemptClaim, RecordError> {
        self.attempt(peer, now, |existing, now| match existing {
            Some(live) if !live.expired(now) => Err(RecordError::AttemptInProgress {
                peer: *peer,
                retry_after: live.expires_at.remaining(now),
            }),
            _ => Ok(()),
        })
    }

    /// This machine's own attempt yields to the other machine's opening flight, and the attempt
    /// is restarted, not ended and begun.
    pub fn restart_attempt(
        &self,
        peer: &PeerId,
        now: Timestamp,
    ) -> Result<AttemptClaim, RecordError> {
        self.attempt(peer, now, |_, _| Ok(()))
    }

    fn owners(&self) -> std::sync::MutexGuard<'_, BTreeMap<PeerId, AttemptClaim>> {
        self.inner
            .attempt_owners
            .lock()
            .expect("the attempt owners are not poisoned")
    }

    /// Drops the owner of an attempt that was cleared; a newer ceremony's claim is left alone.
    /// Callers hold the record lock, so no later attempt can claim the peer in between.
    pub(crate) fn disown_attempt(&self, peer: &PeerId, cleared: Attempt) {
        let mut owners = self.owners();
        if owners
            .get(peer)
            .is_some_and(|claim| claim.attempt == cleared)
        {
            owners.remove(peer);
        }
    }

    fn attempt<G>(
        &self,
        peer: &PeerId,
        now: Timestamp,
        guard: G,
    ) -> Result<AttemptClaim, RecordError>
    where
        G: Fn(Option<Attempt>, Timestamp) -> Result<(), RecordError>,
    {
        let lifetime = self.inner.limits.attempt_lifetime;
        let attempt = Attempt {
            expires_at: now.plus(lifetime),
            lifetime,
        };
        let claim = AttemptClaim {
            attempt,
            owner: self.inner.next_attempt.fetch_add(1, Ordering::Relaxed),
        };
        let mut locked = self.locked(peer, Locking::Bounded)?;
        let updated = locked.change(Absent::Skip, |record, limits| {
            if record.is_closed(limits) {
                return Err(RecordError::Closed { peer: *peer });
            }
            guard(record.attempt, now)?;
            record.attempt = Some(attempt);
            Ok(Change::Write)
        })?;
        if updated.is_none() {
            let order = self.inner.next_pending.fetch_add(1, Ordering::Relaxed);
            let mut pending = self.pending();
            let existing = pending.get(peer).copied().unwrap_or_default();
            if existing.failures >= self.inner.limits.max_failures {
                return Err(RecordError::Closed { peer: *peer });
            }
            guard(existing.attempt, now)?;
            bound_pending(&mut pending, peer);
            let entry = pending.entry(*peer).or_default();
            entry.attempt = Some(attempt);
            entry.order = order;
        }
        self.owners().insert(*peer, claim);
        Ok(claim)
    }

    /// Clears an attempt only while `claim` still owns it, so a ceremony that was abandoned cannot
    /// clear a later ceremony's attempt. An attempt that ended without a decided outcome counts
    /// against nobody and must not block a retry; a record left holding nothing but the attempt is
    /// removed, unless an address fact is held for it.
    pub fn end_attempt(&self, peer: &PeerId, claim: AttemptClaim) -> Result<(), RecordError> {
        if self.owners().get(peer) != Some(&claim) {
            return Ok(());
        }
        let mut locked = self.locked(peer, Locking::Bounded)?;
        // A later ceremony may have claimed the peer while this one waited for the file lock.
        if self.owners().get(peer) != Some(&claim) {
            return Ok(());
        }
        let updated = locked.change(Absent::Skip, |record, _| {
            if record.attempt != Some(claim.attempt) {
                return Ok(Change::Nothing);
            }
            Ok(drop_attempt(record))
        })?;
        if updated.is_none() {
            let mut pending = self.pending();
            if let Some(entry) = pending.get_mut(peer)
                && entry.attempt == Some(claim.attempt)
            {
                entry.attempt = None;
                if entry.failures == 0 {
                    pending.remove(peer);
                }
            }
        }
        let mut owners = self.owners();
        if owners.get(peer) == Some(&claim) {
            owners.remove(peer);
        }
        Ok(())
    }

    #[must_use]
    pub(crate) fn dir_in(root: &Path) -> PathBuf {
        root.join(PEERS_DIR)
    }

    /// How many peer record files under `root` carry bytes, for the missing-key probe.
    pub(crate) fn state_in(root: &Path) -> io::Result<usize> {
        store::state_in(&Self::dir_in(root), RECORD_EXTENSION, 0, |_| false)
    }

    #[must_use]
    pub(crate) fn path_for(root: &Path, peer: &PeerId) -> PathBuf {
        store::path_in(&Self::dir_in(root), peer, RECORD_EXTENSION)
    }

    /// One file for the directory, not one per peer; `paths::record_lock` is the public spelling.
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

    fn pending(&self) -> std::sync::MutexGuard<'_, BTreeMap<PeerId, Pending>> {
        self.inner
            .pending
            .lock()
            .expect("the pending state is not poisoned")
    }

    /// Re-reading the file is what keeps a writer from overwriting a pairing another process
    /// completed: `change` only ever sees the record the file holds now.
    fn update_existing<F>(
        &self,
        peer: &PeerId,
        locking: Locking,
        change: F,
    ) -> Result<Option<PeerRecord>, RecordError>
    where
        F: FnOnce(&mut PeerRecord, &Limits) -> Result<Change, RecordError>,
    {
        self.locked(peer, locking)?.change(Absent::Skip, change)
    }

    /// The directory's lock file is taken first and the in-process write guard second, so a
    /// reader of any peer's record never waits for a caller's entry. Nothing that holds the
    /// write guard ever tries the lock.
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

/// A person's act is written in three steps: the lock, the entry, the record. Taking the lock
/// first is what makes the entry safe to write. Only the file lock is held here; the write
/// guard is taken inside `commit`.
pub(crate) struct Locked<'a> {
    store: &'a RecordStore,
    peer: PeerId,
    _lock: store::Lock,
}

impl Locked<'_> {
    fn change<E, F>(&mut self, absent: Absent, change: F) -> Result<Option<PeerRecord>, E>
    where
        E: From<RecordError>,
        F: FnOnce(&mut PeerRecord, &Limits) -> Result<Change, E>,
    {
        self.commit(absent, None, change)
    }

    fn commit<E, F>(
        &mut self,
        absent: Absent,
        fact: Option<AddressFact>,
        change: F,
    ) -> Result<Option<PeerRecord>, E>
    where
        E: From<RecordError>,
        F: FnOnce(&mut PeerRecord, &Limits) -> Result<Change, E>,
    {
        let peer = self.peer;
        let dir = &self.store.inner.dir;
        let found =
            read_file(&store::path_in(dir, &peer, RECORD_EXTENSION), &peer).map_err(E::from)?;
        // The write guard is taken before the held facts are read, so a fact learned in flight
        // either enters the set before this snapshot or waits until this record is
        // published.
        let mut map = self.store.write_map();
        let (mut record, from_file) = if let Some(record) = found {
            map.insert(peer, record.clone());
            (record, true)
        } else {
            map.remove(&peer);
            // A missing file discards its held facts unless this write creates it: `Create` keeps
            // them to be published with the new record.
            if absent != Absent::Create {
                self.store.discard(&peer);
            }
            if absent == Absent::Skip {
                return Ok(None);
            }
            (PeerRecord::empty(peer), false)
        };
        if let Absent::Refuse(fact) = absent
            && !record.is_paired()
        {
            return Err(E::from(RecordError::Unpaired { peer, fact }));
        }
        let unpublished = self.store.unpublished(&peer);
        let outcome = change(&mut record, &self.store.inner.limits)?;
        // A write that would publish a right beside the flag lost the race with a withdrawal
        // another process published, and is refused rather than written. Addresses are
        // all the absorb below changes, so this asks the record that would be written.
        if record.withdrawal_disagrees() {
            return Err(E::from(RecordError::TrustWithdrawn { peer }));
        }
        // Held facts and the stated fact are folded in before emptiness decides removal, so a
        // failed write delays the file, never the fact: a held address fact keeps an otherwise
        // empty unpaired record alive through `clear`, `prune_expired` and `end_attempt`, and the
        // record is removed only when it is still empty after absorbing them.
        let carried = record.absorb(fact, &unpublished);
        if record.is_empty() {
            return self.remove(&mut map).map_err(E::from);
        }
        // A held fact is carried by any write, even one that changes nothing else.
        if matches!(outcome, Change::Write) || carried || !unpublished.is_empty() {
            publish(dir, &record, &self.store.inner.staging).map_err(E::from)?;
            map.insert(peer, record.clone());
            self.store.settle(&peer, &unpublished);
            return Ok(Some(record));
        }
        if from_file {
            return Ok(Some(record));
        }
        Ok(None)
    }

    fn remove(
        &self,
        map: &mut BTreeMap<PeerId, PeerRecord>,
    ) -> Result<Option<PeerRecord>, RecordError> {
        let path = store::path_in(&self.store.inner.dir, &self.peer, RECORD_EXTENSION);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(source) => return Err(RecordError::Io { path, source }),
        }
        // A file another process already removed is flushed too, so the absence is durable before
        // this call reports the record gone.
        durable::sync_parent(&path).map_err(|source| RecordError::Io {
            path: path.clone(),
            source,
        })?;
        map.remove(&self.peer);
        self.store.discard(&self.peer);
        Ok(None)
    }

    /// One row per pair and right name: a grant, a widening and a restore all write the one row.
    pub(crate) fn put_right(&mut self, right: Right) -> Result<(), RecordError> {
        self.change(Absent::Refuse("right"), |record, _| {
            Ok(record.store_right(right))
        })
        .map(drop)
    }

    /// The record as it stands under this lock; a caller that changes it compares against this
    /// snapshot, so a write another process made before the lock was taken is not missed.
    pub(crate) fn current(&self) -> Result<Option<PeerRecord>, RecordError> {
        read_file(
            &store::path_in(&self.store.inner.dir, &self.peer, RECORD_EXTENSION),
            &self.peer,
        )
    }

    /// The old pair's rights stay on file: nothing is inherited and nothing is unmade.
    pub(crate) fn set_binding(&mut self, binding: Binding) -> Result<(), RecordError> {
        self.change(Absent::Refuse("binding"), |record, _| {
            Ok(record.set_binding(binding))
        })
        .map(drop)
    }

    /// A right that is absent, or whose ending is already recorded, changes nothing; `false` is a
    /// row another writer re-granted since the question was asked.
    pub(crate) fn mark_ended(
        &mut self,
        pair: &Pair,
        right: &RightName,
        at: Timestamp,
    ) -> Result<bool, RecordError> {
        let mut marked = false;
        self.change(Absent::Skip, |record, _| {
            let Some(stored) = record
                .rights
                .iter_mut()
                .find(|stored| stored.label() == pair.label() && stored.name() == right)
            else {
                return Ok(Change::Nothing);
            };
            if !ends_now(stored, at) {
                return Ok(Change::Nothing);
            }
            *stored = stored.clone().ended(at);
            marked = true;
            Ok(Change::Write)
        })?;
        Ok(marked)
    }

    /// One publish is what makes the withdrawal one act: the flag without the removal would be a
    /// withdrawal whose rights still stand. A repeat while already withdrawn changes nothing.
    pub(crate) fn withdraw_trust(&mut self, at: Timestamp) -> Result<(), RecordError> {
        self.change(Absent::Refuse("withdrawal"), |record, _| {
            if record.withdrawn_at.is_some() {
                return Ok(Change::Nothing);
            }
            record.withdrawn_at = Some(at);
            record.last_withdrawn_at = Some(record.last_withdrawn_at.map_or(at, |old| old.max(at)));
            record.rights.clear();
            Ok(Change::Write)
        })
        .map(drop)
    }

    pub(crate) fn restore_trust(&mut self) -> Result<(), RecordError> {
        self.change(Absent::Skip, |record, _| {
            if record.withdrawn_at.is_none() {
                return Ok(Change::Nothing);
            }
            record.withdrawn_at = None;
            Ok(Change::Write)
        })
        .map(drop)
    }

    /// It does not un-pair, and a record whose only facts were the failures and the attempt is
    /// removed rather than rewritten empty, unless an address fact is held for it.
    pub(crate) fn clear(&mut self) -> Result<Cleared, RecordError> {
        let mut cleared = Cleared::Nothing;
        self.change(Absent::Skip, |record, _| {
            if record.failures == 0 && record.attempt.is_none() {
                return Ok(Change::Nothing);
            }
            cleared = Cleared::Wrote(record.attempt.take());
            record.failures = 0;
            Ok(Change::Write)
        })?;
        Ok(cleared)
    }
}

/// What clearing a record's failures and attempt did.
pub(crate) enum Cleared {
    /// Nothing was there to clear.
    Nothing,
    /// The failures were cleared, with the attempt when there was one.
    Wrote(Option<Attempt>),
}

pub(crate) enum Change {
    Write,
    Nothing,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Absent {
    Create,
    /// Nothing: a missing file is left missing and `None` is answered.
    Skip,
    /// A refusal: the write files a field only a pair holds, and the string names it.
    Refuse(&'static str),
}

/// The one spelling of the rule an ending's event and the stamp it announces both decide by.
fn ends_now(right: &Right, at: Timestamp) -> bool {
    right.ended_at().is_none() && matches!(right.standing(at), Standing::Ended(_))
}

fn drop_attempt(record: &mut PeerRecord) -> Change {
    if record.attempt.take().is_none() {
        return Change::Nothing;
    }
    Change::Write
}

impl PeerPolicy for RecordStore {
    /// The handshake asks the record on disk, not this process's copy of it.
    fn trusts(&self, peer: &Fingerprint) -> bool {
        self.trusted(peer)
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum RecordError {
    RootMissing {
        path: PathBuf,
    },
    Unreadable {
        path: PathBuf,
        source: io::Error,
    },
    Gone {
        path: PathBuf,
    },
    /// The lock is one file for the directory, so the writer may be publishing another peer's
    /// record. A busy file: a retry may pass it and a person can also help.
    Busy {
        peer: Fingerprint,
    },
    Insecure {
        path: PathBuf,
        reason: Insecurity,
    },
    Malformed {
        path: PathBuf,
        reason: RecordMalformed,
    },
    Io {
        path: PathBuf,
        source: io::Error,
    },
    TooLarge {
        path: PathBuf,
        bytes: u64,
    },
    AttemptInProgress {
        peer: Fingerprint,
        retry_after: Duration,
    },
    Closed {
        peer: Fingerprint,
    },
    /// The peer's bytes are the fault, not this machine's record, so the refusal names the peer.
    Claim {
        peer: Fingerprint,
        reason: FactError,
    },
    Binding {
        detail: String,
    },
    /// The withdrawal removes every right in its own publish, and the two cannot stand
    /// together.
    TrustWithdrawn {
        peer: Fingerprint,
    },
    /// The pairing was removed and the record the runner left in its place is a stranger's;
    /// `fact` names what was refused.
    Unpaired {
        peer: Fingerprint,
        fact: &'static str,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordMalformed {
    Empty,
    TooLarge {
        bytes: u64,
    },
    Magic,
    Field {
        tag: u8,
        detail: String,
    },
    Duplicate {
        tag: u8,
    },
    NoName,
    /// The name on file has to be provably the digest of the key the comparison attested.
    NoPublicKey,
    NameMismatch {
        named: Fingerprint,
        found: Fingerprint,
    },
    Name {
        name: String,
    },
}

impl RecordError {
    /// Whether this is a fault of one peer's record file rather than a fault of the directory or
    /// the moment: such a file is isolated and reported for that file alone. A write that would
    /// exceed the record cap is not a file fault.
    #[must_use]
    pub(crate) const fn is_file_fault(&self) -> bool {
        matches!(
            self,
            Self::Malformed { .. } | Self::Unreadable { .. } | Self::Insecure { .. }
        )
    }

    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::RootMissing { .. }
            | Self::Malformed { .. }
            | Self::TooLarge { .. }
            | Self::Closed { .. }
            | Self::Claim { .. }
            | Self::Binding { .. }
            | Self::TrustWithdrawn { .. }
            | Self::Unpaired { .. } => Retry::Never,
            Self::Unreadable { source, .. } | Self::Io { source, .. } => io_retry(source),
            Self::Gone { .. } | Self::Busy { .. } => Retry::Now,
            Self::Insecure { reason, .. } => reason.retry(),
            Self::AttemptInProgress { retry_after, .. } => Retry::After(*retry_after),
        }
    }

    /// The crate's internal rule for retry loops: a fault another attempt may pass, including one
    /// a person may clear while the loop waits. A product asks `retry` for whether trying again
    /// with nobody changing anything may succeed. `RootMissing` is deliberately not here: a loop
    /// that retried it would retry a mistyped root for ever.
    #[must_use]
    pub(crate) fn deferrable(&self) -> bool {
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
                    "{}: the peer record cannot be read: {source}; the repair, if it persists, is \
                     making the file readable by this account or deleting this file",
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
            Self::Insecure { path, reason } => reason.write_file_finding(f, path),
            Self::Malformed { path, reason } => {
                write!(
                    f,
                    "{} is not a peer record: {reason}; the repair is deleting this file",
                    path.display()
                )
            }
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::TooLarge { path, bytes } => write!(
                f,
                "{}: the record would be {bytes} bytes, more than {MAX_RECORD_BYTES}; it was not written",
                path.display()
            ),
            Self::AttemptInProgress {
                peer, retry_after, ..
            } => write!(
                f,
                "an unfinished acquaintance with {peer} is recorded; it clears after {retry_after:?}"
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
                 the record was not written; a right cannot stand beside a withdrawal"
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

/// A record fault reduced to the classification the layers above the record store answer: its
/// words, whether a person can help, the shortest retry, and which fault it is. Shared by the
/// refusal and dial decisions so a record fault keeps its retryability wherever it surfaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RecordTrouble {
    pub(crate) detail: String,
    pub(crate) retry: Retry,
    pub(crate) person_can_help: bool,
    pub(crate) kind: RecordTroubleKind,
}

impl RecordTrouble {
    pub(crate) fn of(error: &RecordError) -> Self {
        let retry = error.retry();
        let kind = match error {
            RecordError::TrustWithdrawn { .. } => RecordTroubleKind::TrustWithdrawn,
            RecordError::Unpaired { .. } => RecordTroubleKind::NotPaired,
            RecordError::Insecure { .. }
            | RecordError::Malformed { .. }
            | RecordError::Unreadable { .. }
                if retry == Retry::Never =>
            {
                RecordTroubleKind::Unusable
            }
            _ => RecordTroubleKind::Other,
        };
        Self {
            detail: error.to_string(),
            retry,
            person_can_help: error.person_can_help(),
            kind,
        }
    }

    /// Whether the fault is a person's to repair or never clears by itself, rather than a fault of
    /// the moment that a later attempt passes.
    pub(crate) fn needs_repair(&self) -> bool {
        self.person_can_help || self.retry == Retry::Never
    }
}

/// How a [`RecordTrouble`] becomes a refusal or a connection failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecordTroubleKind {
    Other,
    Unusable,
    TrustWithdrawn,
    NotPaired,
}

pub(crate) struct Listing {
    pub(crate) peers: Vec<PeerId>,
    /// `.record` files whose name is not a peer id, reported without hiding the valid peers.
    pub(crate) malformed: Vec<RecordError>,
}

/// One damaged record is isolated to that file: the store opens over every
/// record it can read and leaves the rest to be reported where they are read.
fn load(dir: &Path) -> Result<BTreeMap<PeerId, PeerRecord>, RecordError> {
    let mut records = BTreeMap::new();
    for key in list(dir)?.peers {
        if let Ok(Some(record)) = read_file(&store::path_in(dir, &key, RECORD_EXTENSION), &key) {
            records.insert(key, record);
        }
    }
    Ok(records)
}

fn list(dir: &Path) -> Result<Listing, RecordError> {
    let io_fault = |source| RecordError::Io {
        path: dir.to_owned(),
        source,
    };
    let mut peers = Vec::new();
    let mut malformed = Vec::new();
    let entries = fs::read_dir(dir).map_err(io_fault)?;
    for entry in entries {
        let path = entry.map_err(io_fault)?.path();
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
        match Fingerprint::from_hex(&name) {
            Some(key) => peers.push(key),
            None => malformed.push((path, name)),
        }
    }
    // Key order, not the directory's: a product's peer list must not reorder between two reads.
    peers.sort_unstable();
    malformed.sort_by(|a, b| a.0.cmp(&b.0));
    let malformed = malformed
        .into_iter()
        .map(|(path, name)| RecordError::Malformed {
            path,
            reason: RecordMalformed::Name { name },
        })
        .collect();
    Ok(Listing { peers, malformed })
}

fn faulted(fault: Fault) -> RecordError {
    match fault {
        Fault::RootMissing(path) => RecordError::RootMissing { path },
        Fault::Io { path, source } => RecordError::Io { path, source },
        Fault::Insecure { path, reason } => RecordError::Insecure { path, reason },
        Fault::Busy(peer) => RecordError::Busy { peer },
    }
}

fn read_file(path: &Path, expected: &PeerId) -> Result<Option<PeerRecord>, RecordError> {
    let unreadable = |source| RecordError::Unreadable {
        path: path.to_owned(),
        source,
    };
    let malformed_record = |reason| RecordError::Malformed {
        path: path.to_owned(),
        reason,
    };
    let file = match private::open_private(path) {
        Ok(Some(file)) => file,
        Ok(None) => return Ok(None),
        Err(private::PrivateFileError::Insecure(reason)) => {
            return Err(RecordError::Insecure {
                path: path.to_owned(),
                reason,
            });
        }
        Err(private::PrivateFileError::Io(source)) => return Err(unreadable(source)),
    };
    let (bytes, length) = private::read_capped(file, MAX_RECORD_BYTES + 1).map_err(unreadable)?;
    let bytes = Zeroizing::new(bytes);
    if let Some(length) = length
        && length > MAX_RECORD_BYTES
    {
        return Err(malformed_record(RecordMalformed::TooLarge {
            bytes: length,
        }));
    }
    if bytes.is_empty() {
        return Err(malformed_record(RecordMalformed::Empty));
    }
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(malformed_record(RecordMalformed::TooLarge {
            bytes: bytes.len() as u64,
        }));
    }
    decode(&bytes, expected).map(Some).map_err(malformed_record)
}

/// Sweep the directory's leftover temporaries under the one lock that guards every record write;
/// a busy lock means another live instance is writing, so nothing is removed. A configured
/// temporary directory is swept too.
fn sweep_temps(dir: &Path, staging: &Staging) -> Vec<private::SweepFailure> {
    let mut candidates = Vec::new();
    let mut failures = Vec::new();
    for scan in staging.sweep_dirs(dir) {
        match staging.candidates_in(scan, dir, ".peer.") {
            Ok(found) => candidates.extend(found),
            Err(source) => failures.push(private::SweepFailure::scan(scan, &source)),
        }
    }
    if candidates.is_empty() {
        return failures;
    }
    let lock_path = store::shared_lock_in(dir);
    match Lock::take(&lock_path, ONE_ATTEMPT) {
        Ok(Some(_lock)) => {
            failures.extend(private::remove_all(candidates));
            failures
        }
        Ok(None) => failures,
        Err(fault) => {
            failures.push(private::SweepFailure::other(
                format!(
                    "the leftover record temporary file(s) in {} could not be swept: {fault}",
                    dir.display()
                ),
                fault.retry(),
                fault.person_can_help(),
            ));
            failures
        }
    }
}

/// A private temporary file, flushed, published by one rename; staged beside the destination or in
/// the configured temporary directory, with both directories flushed.
fn publish(dir: &Path, record: &PeerRecord, staging: &Staging) -> Result<(), RecordError> {
    let path = store::path_in(dir, &record.name, RECORD_EXTENSION);
    let bytes = encode(record, &path)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(RecordError::TooLarge {
            path,
            bytes: bytes.len() as u64,
        });
    }
    staging
        .replace_private(&path, ".peer.", &bytes[..])
        .map_err(|error| file_fault(&path, error))
}

fn file_fault(path: &Path, error: private::PrivateFileError) -> RecordError {
    match error {
        private::PrivateFileError::Io(source) => RecordError::Io {
            path: path.to_owned(),
            source,
        },
        private::PrivateFileError::Insecure(reason) => RecordError::Insecure {
            path: path.to_owned(),
            reason,
        },
    }
}

/// The address list, the moment of every address it lists, and the disproved addresses.
fn encode_addresses(
    bytes: &mut Vec<u8>,
    record: &PeerRecord,
    path: &Path,
) -> Result<(), RecordError> {
    if !record.addresses.is_empty() {
        let mut body = Vec::with_capacity(1 + record.addresses.len() * 27);
        push_count(&mut body, record.addresses.len());
        for address in &record.addresses {
            address::encode(&mut body, Some(*address));
        }
        field(bytes, tag::ADDRESSES, &body, path)?;
        let mut body = Vec::with_capacity(1 + record.addresses.len() * 35);
        push_count(&mut body, record.addresses.len());
        for address in &record.addresses {
            address::encode(&mut body, Some(*address));
            body.extend_from_slice(&record.moment_of(*address).unix_seconds().to_be_bytes());
        }
        field(bytes, tag::ADDRESS_MOMENTS, &body, path)?;
    }
    if !record.disproved.is_empty() {
        let mut body = Vec::with_capacity(1 + record.disproved.len() * 27);
        push_count(&mut body, record.disproved.len());
        for address in &record.disproved {
            address::encode(&mut body, Some(*address));
        }
        field(bytes, tag::DISPROVED, &body, path)?;
    }
    Ok(())
}

fn push_count(body: &mut Vec<u8>, count: usize) {
    body.push(
        u8::try_from(count)
            .expect("an address list is capped at MAX_REMEMBERED_ADDRESSES, which fits a byte"),
    );
}

/// The record's bytes; a body too large for the field length is `RecordError::TooLarge`.
fn encode(record: &PeerRecord, path: &Path) -> Result<Zeroizing<Vec<u8>>, RecordError> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(128));
    bytes.extend_from_slice(MAGIC);
    bytes.push(VERSION);
    field(&mut bytes, tag::NAME, record.name.as_bytes(), path)?;
    if let Some(public) = &record.public {
        field(&mut bytes, tag::PUBLIC_KEY, public.as_bytes(), path)?;
    }
    if let Some(ratchet) = &record.ratchet {
        field(
            &mut bytes,
            tag::RENDEZVOUS,
            &ratchet.encode_body()[..],
            path,
        )?;
    }
    field_moment(&mut bytes, tag::PAIRED_AT, record.paired_at, path)?;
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
    field_moment(&mut bytes, tag::WITHDRAWN, record.withdrawn_at, path)?;
    field_moment(
        &mut bytes,
        tag::LAST_WITHDRAWN,
        record.last_withdrawn_at,
        path,
    )?;
    if let Some(binding) = &record.binding {
        let body = binding
            .encode_body()
            .map_err(|detail| RecordError::Binding { detail })?;
        field(&mut bytes, tag::BINDING, &body, path)?;
    }
    if let Some(claim) = &record.claim {
        field(&mut bytes, tag::CLAIM, claim, path)?;
    }
    for right in &record.rights {
        field(&mut bytes, tag::RIGHT, &right.encode_body(), path)?;
    }
    Ok(bytes)
}

/// A body over `u16::MAX` has no length it could write, and a truncated length would produce a
/// file this build cannot read back.
fn field(bytes: &mut Vec<u8>, tag: u8, body: &[u8], path: &Path) -> Result<(), RecordError> {
    tlv::put(bytes, tag, body).map_err(|_| RecordError::TooLarge {
        path: path.to_owned(),
        bytes: bytes.len() as u64 + 3 + body.len() as u64,
    })
}

fn field_moment(
    bytes: &mut Vec<u8>,
    tag: u8,
    at: Option<Timestamp>,
    path: &Path,
) -> Result<(), RecordError> {
    match at {
        Some(at) => field(bytes, tag, &at.unix_seconds().to_be_bytes(), path),
        None => Ok(()),
    }
}

/// An unknown field tag is refused; the placeholder byte is skipped without being read.
fn decode(bytes: &[u8], expected: &PeerId) -> Result<PeerRecord, RecordMalformed> {
    let rest = bytes.strip_prefix(MAGIC).ok_or(RecordMalformed::Magic)?;
    let (_, rest) = rest.split_first().ok_or(RecordMalformed::Magic)?;
    let mut record = PeerRecord::empty(*expected);
    let mut seen = tlv::Seen::default();
    let mut listed: Vec<SocketAddr> = Vec::new();
    let mut seen_rights = BTreeSet::new();
    for field in tlv::Fields::new(rest) {
        let (tag, body) = field.map_err(|error| malformed(error.tag, error.detail))?;
        // Only `RIGHT` is a list; every other known tag is written at most once.
        if !matches!(tag, tag::RIGHT) && !seen.first(tag) {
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
                record.public =
                    Some(PublicKey::from_bytes(body).ok_or_else(|| {
                        malformed(tag, "is not this build's composite public key")
                    })?);
            }
            tag::RENDEZVOUS => {
                record.ratchet =
                    Some(Ratchet::decode_body(body).map_err(|detail| malformed(tag, detail))?);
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
                record.failures =
                    tlv::one_byte(body).ok_or_else(|| malformed(tag, "is not one byte"))?;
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
            tag::RIGHT => read_right(&mut record, tag, body, &mut seen_rights)?,
            _ => return Err(malformed(tag, "is not a field this build reads")),
        }
    }
    compose(record, &seen, expected, listed)
}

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
    // A key on file is the peer's only if its digest is the name the record is filed under.
    if let Some(public) = &record.public
        && public.fingerprint() != record.name
    {
        return Err(malformed(
            tag::PUBLIC_KEY,
            "is not the key its digest names",
        ));
    }
    // A record that says it is a pair must carry the key the comparison attested.
    if record.public.is_none() && (record.paired_at.is_some() || record.pair().is_some()) {
        return Err(RecordMalformed::NoPublicKey);
    }
    // A pair carries its rendezvous chain: a record without one is not this build's.
    if record.paired_at.is_some() != record.ratchet.is_some() {
        return Err(malformed(
            tag::RENDEZVOUS,
            "stands without a pairing moment, or a pairing stands without it",
        ));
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
            "stands without a last moment at least as late, or beside a right",
        ));
    }
    // Every record this build writes carries the failure count.
    if !seen.has(tag::FAILURES) {
        return Err(malformed(tag::FAILURES, "is missing"));
    }
    record.addresses = listed;
    // Every listed address has its moment beside it.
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
    // A moment belongs to an address the record lists.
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
    // The two lists are disjoint: an address that answered with another key is not offered to a
    // dial again.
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

/// A count and that many addresses, shared by `ADDRESSES` and `DISPROVED`. A list that does not
/// read exactly — a zero count, a count past the bound, a repeated address, a byte after
/// the last — is this field being malformed.
fn read_addresses(tag: u8, body: &[u8]) -> Result<Vec<SocketAddr>, RecordMalformed> {
    let (count, mut rest) = read_count(tag, body)?;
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

/// A count, then an address and its moment per entry; a list that does not read exactly is
/// malformed.
fn read_address_moments(
    tag: u8,
    body: &[u8],
) -> Result<BTreeMap<SocketAddr, Timestamp>, RecordMalformed> {
    let (count, mut rest) = read_count(tag, body)?;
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

fn read_count(tag: u8, body: &[u8]) -> Result<(usize, &[u8]), RecordMalformed> {
    let (&count, rest) = body
        .split_first()
        .ok_or_else(|| malformed(tag, "has no count"))?;
    let count = usize::from(count);
    if count == 0 || count > MAX_REMEMBERED_ADDRESSES {
        return Err(malformed(
            tag,
            format!("names {count} addresses, not one to {MAX_REMEMBERED_ADDRESSES}"),
        ));
    }
    Ok((count, rest))
}

fn malformed(tag: u8, detail: impl Into<String>) -> RecordMalformed {
    RecordMalformed::Field {
        tag,
        detail: detail.into(),
    }
}

fn read_attempt(tag: u8, body: &[u8]) -> Result<Attempt, RecordMalformed> {
    let not_twelve = || malformed(tag, "is not twelve bytes");
    let (expires, rest) = body.split_first_chunk::<8>().ok_or_else(not_twelve)?;
    let (lifetime, rest) = rest.split_first_chunk::<4>().ok_or_else(not_twelve)?;
    if !rest.is_empty() {
        return Err(not_twelve());
    }
    // A lifetime written before the bound existed reads as the longest the crate waits.
    Ok(Attempt {
        expires_at: Timestamp::from_unix_seconds(u64::from_be_bytes(*expires)),
        lifetime: Duration::from_secs(u64::from(u32::from_be_bytes(*lifetime))).min(MAX_DURATION),
    })
}

fn read_right(
    record: &mut PeerRecord,
    tag: u8,
    body: &[u8],
    seen: &mut BTreeSet<(Label, RightName)>,
) -> Result<(), RecordMalformed> {
    let right = Right::decode_body(body).map_err(|detail| malformed(tag, detail))?;
    if !seen.insert((right.label().clone(), right.name().clone())) {
        return Err(malformed(
            tag,
            format!("repeats `{}` for `{}`", right.name(), right.label()),
        ));
    }
    record.rights.push(right);
    Ok(())
}

fn read_u64(tag: u8, body: &[u8]) -> Result<u64, RecordMalformed> {
    tlv::u64_of(tag, body).map_err(|error| malformed(error.tag, error.detail))
}

impl RecordError {
    /// A record file the OS refused to read is a person's even when a retry may pass it; a busy
    /// file answers both questions yes. This machine's own binding value and a root the host
    /// mistyped are no person's to repair.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Insecure { reason, .. } => reason.person_can_help(),
            Self::Claim { reason, .. } => reason.person_can_help(),
            Self::Binding { .. } | Self::RootMissing { .. } | Self::Gone { .. } => false,
            Self::Unreadable { .. }
            | Self::Busy { .. }
            | Self::Malformed { .. }
            | Self::TooLarge { .. }
            | Self::AttemptInProgress { .. }
            | Self::Closed { .. }
            | Self::TrustWithdrawn { .. }
            | Self::Unpaired { .. } => true,
            Self::Io { .. } => matches!(self.retry(), Retry::Never),
        }
    }
}

impl RecordMalformed {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        Retry::Never
    }

    /// Every fault of a record's bytes is a person's: the file is this machine's own state about
    /// one peer, cleared or repaired on the machine the person runs.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        true
    }
}

impl LimitsError {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        Retry::Never
    }

    /// The limits are the host's configuration, so no person's act changes them.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        false
    }
}
