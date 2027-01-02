//! The durable peer record: one storage value per peer under the key `keys::peer` names.
//! `mahbot-peer-record`, the version placeholder byte, then `[tag][len u16 big-endian][body]`.
//! Tags: `0x01` name (32-byte digest, the record key's peer token), `0x02` pairing moment, `0x03`
//! failures, `0x04` attempt (8 expiry, 4 lifetime), `0x05` withdrawal, `0x06` binding, `0x07`
//! claim, `0x08` retired, `0x09` right, `0x0a` last withdrawal, `0x0b` addresses,
//! `0x0c` moments, `0x0d` disproved, `0x0e` composite public key (whose own first byte is
//! `PUBLIC_KEY_TAG` `0x01`), `0x0f` rendezvous ratchet (200 bytes: chain state, step, four previous
//! handles, previous blob key). Reads, writes and deletions go through the machine's `Storage`,
//! which owns their durability.

// The rig reads and writes records directly; a default build reaches them through the layers.
#![cfg_attr(not(feature = "internals"), allow(dead_code))]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockWriteGuard};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::address;
use crate::identity::{FINGERPRINT_LEN, Fingerprint, PeerId, PublicKey};
use crate::peer::access::{
    Binding, Claim, Fact, FactError, Label, Pair, Right, RightName, Standing,
};
use crate::peer::forget::{Epoch, ForgetToken, Forgotten};
use crate::peer::keys;
use crate::peer::rendezvous::{PairRendezvous, Ratchet, SECRET_LEN};
use crate::peer::storage::{Storage, StorageError, StorageGuard};
use crate::peer::store::Locking;
use crate::peer::tlv;
use crate::retry::Retry;
use crate::tls::PeerPolicy;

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

/// Both directions are held: a fact the record does not carry yet must still decide what this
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
/// refused as too large. A hostile record value is not read into memory.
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

    /// A record an address fact created for a stranger has none; a stored key is checked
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
    /// against the stored proof.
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

    /// Only `apply` calls this, and it has already refused a fact strictly older than a stored
    /// proof.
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
             a fact, naming the record key, and record_claim refuses them naming the peer",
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
    /// in the same write.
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

/// Cheap to clone: every clone shares one map and one storage. The map is a cache of the
/// records; a caller that must see another writer's change calls `reread`.
#[derive(Clone)]
pub struct RecordStore {
    inner: Arc<Inner>,
}

struct Inner {
    storage: Arc<dyn Storage>,
    limits: Limits,
    /// The write guard caches the records; a mutation takes `writer` around the re-read, change
    /// and write, and the map guard inside that.
    records: RwLock<BTreeMap<PeerId, PeerRecord>>,
    /// Serializes this store's mutations in process, replacing the old directory lock: a
    /// mutation holds it from the re-read to the write and the cache update.
    writer: Mutex<()>,
    /// One fact per address, the newest this machine knows; `hold` keeps them and `reread` folds
    /// them in.
    unpublished: Mutex<BTreeMap<PeerId, Vec<AddressFact>>>,
    /// Failures and attempts for a key this machine holds no record with: a stranger's rejection
    /// counts against it without writing a record, and the map is bounded.
    pending: Mutex<BTreeMap<PeerId, Pending>>,
    next_pending: AtomicU64,
    /// The ceremony in this process that owns each peer's attempt; a claim from an older ceremony
    /// clears nothing.
    attempt_owners: Mutex<BTreeMap<PeerId, AttemptClaim>>,
    next_attempt: AtomicU64,
    /// One change signal per peer, shared by every layer's `Rights` over this store.
    changes: Arc<crate::peer::held::Changes>,
    /// The forgetting markers, shared by every handle over this store.
    forgetting: Arc<Forgotten>,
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
            .field("limits", &self.inner.limits)
            .field("records", &self.records())
            .finish()
    }
}

impl RecordStore {
    /// Opens a store over `storage`. A damaged record is isolated: the store opens over every
    /// record it can read and reports the rest where they are read.
    pub fn open(storage: Arc<dyn Storage>, limits: Limits) -> Result<Self, RecordError> {
        let records = load(storage.as_ref())?;
        let forgetting = Arc::new(Forgotten::new());
        Ok(Self {
            inner: Arc::new(Inner {
                storage,
                limits,
                records: RwLock::new(records),
                writer: Mutex::new(()),
                unpublished: Mutex::new(BTreeMap::new()),
                pending: Mutex::new(BTreeMap::new()),
                next_pending: AtomicU64::new(1),
                attempt_owners: Mutex::new(BTreeMap::new()),
                next_attempt: AtomicU64::new(1),
                changes: Arc::new(crate::peer::held::Changes::default()),
                forgetting,
            }),
        })
    }

    pub(crate) fn changes(&self) -> Arc<crate::peer::held::Changes> {
        Arc::clone(&self.inner.changes)
    }

    /// Capture `peer`'s current epoch before work that may race a forget.
    #[must_use]
    pub fn epoch(&self, peer: &PeerId) -> Epoch {
        self.inner.forgetting.capture(peer)
    }

    /// Begin one forget of `peer`; the returned token holds the pair's gate until it drops.
    pub(crate) fn begin_forget(&self, peer: &PeerId) -> ForgetToken {
        self.inner.forgetting.begin(peer)
    }

    /// Only an expired attempt goes, and each record is re-read so an attempt another writer
    /// started is kept. A record left holding nothing is removed, so the store cannot grow one
    /// record per invented identity; a held address fact keeps it, since a failed write delays
    /// the record, never the fact.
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

    /// Whether the storage holds a record for `peer`, readable or damaged, without decoding it.
    /// A store that cannot answer is treated as holding one rather than as the peer being absent.
    pub(crate) fn present(&self, peer: &PeerId) -> bool {
        let cached = self.records().contains_key(peer);
        if cached {
            return true;
        }
        match self.inner.storage.read(&keys::peer(peer)) {
            Ok(None) => false,
            Ok(Some(_)) | Err(_) => true,
        }
    }

    /// The peer is the key's own digest. A completed pairing replaces the moment and the
    /// rendezvous chain together; called directly it applies no extra change.
    pub fn record_pairing(
        &self,
        key: &PublicKey,
        at: Timestamp,
        secret: &[u8; SECRET_LEN],
        epoch: &Epoch,
    ) -> Result<(), RecordError> {
        self.record_pairing_with(key, at, secret, epoch, |_, _| Ok(()))
    }

    /// A caller that reads each record on its own cannot be blinded by the first record it cannot
    /// parse; a record key that is not a peer id is reported with the unknown keys instead.
    pub(crate) fn listed(&self) -> Result<Vec<PeerId>, RecordError> {
        list(self.inner.storage.as_ref())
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
    /// the pending map itself is never held across storage I/O. Returns false when the key has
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

    /// The state of a key with no record: `Closed` once its in-memory failure count reached the
    /// limit, `NotPaired` otherwise.
    pub(crate) fn absent(&self, peer: &PeerId) -> Untrusted {
        if self.is_closed(peer) {
            Untrusted::Closed(*peer)
        } else {
            Untrusted::NotPaired(*peer)
        }
    }

    /// The verdict for a record already read: `None` when it vouches for the pair; a missing
    /// record is `NotPaired` unless the in-memory failure count closed that key, in which case it
    /// is `Closed` as it would be with a record.
    pub(crate) fn verdict(&self, peer: &PeerId, record: Option<PeerRecord>) -> Option<Untrusted> {
        match record {
            Some(record) => record.untrusted(&self.inner.limits),
            None => Some(self.absent(peer)),
        }
    }

    /// Read from the storage: a withdrawal written through any handle refuses the next handshake.
    /// A record that cannot be read is not trusted.
    pub(crate) fn trusted(&self, peer: &PeerId) -> bool {
        self.reread(peer)
            .ok()
            .flatten()
            .is_some_and(|record| record.trusted(&self.inner.limits))
    }

    /// A second store over one storage calls this to see what the other wrote; nothing in this
    /// crate calls it behind a caller's back.
    pub fn reload(&self) -> Result<(), RecordError> {
        let records = load(self.inner.storage.as_ref())?;
        let mut map = self.write_map();
        // A record the reload did not find is gone, and a held fact about it has no record left to
        // be written into.
        self.unpublished_map()
            .retain(|peer, _| records.contains_key(peer));
        *map = records;
        Ok(())
    }

    /// Erase the peer's record and every in-memory record-store trace of it. The raw bytes are
    /// deleted without decoding, so a damaged record is erased like any other; answers whether
    /// anything existed.
    pub(crate) fn erase_peer(&self, peer: &PeerId) -> Result<bool, RecordError> {
        let _locked = self.locked(peer, Locking::Bounded)?;
        let key = keys::peer(peer);
        let storage = self.inner.storage.as_ref();
        let existed = storage
            .read(&key)
            .map_err(|source| RecordError::Store {
                key: key.clone(),
                source,
            })?
            .is_some();
        if existed {
            storage.delete(&key).map_err(|source| RecordError::Store {
                key: key.clone(),
                source,
            })?;
        }
        let mut found = existed;
        {
            let mut map = self.write_map();
            if map.remove(peer).is_some() {
                found = true;
            }
            if self.unpublished_map().remove(peer).is_some() {
                found = true;
            }
        }
        if self.pending().remove(peer).is_some() {
            found = true;
        }
        if self.owners().remove(peer).is_some() {
            found = true;
        }
        if self.inner.changes.forget(peer) {
            found = true;
        }
        Ok(found)
    }

    /// The peer is the key's own digest. A completed pairing replaces the moment and the
    /// rendezvous chain together: both sides anchor the same step on the opening moment and start
    /// from the same secret derived from the transcript. `extra` is applied to the same record in
    /// the same write: a refusal from `extra` leaves nothing written, so a pairing and a binding
    /// commit together or not at all. A pairing started before a forget (its captured `epoch` is
    /// stale) is refused and writes nothing.
    pub(crate) fn record_pairing_with<E>(
        &self,
        key: &PublicKey,
        at: Timestamp,
        secret: &[u8; SECRET_LEN],
        epoch: &Epoch,
        extra: impl FnOnce(&mut PeerRecord, Timestamp) -> Result<(), E>,
    ) -> Result<(), E>
    where
        E: From<RecordError>,
    {
        let peer = key.fingerprint();
        let mut locked = self.locked(&peer, Locking::Bounded).map_err(E::from)?;
        if epoch.stale() {
            return Err(E::from(RecordError::Unpaired {
                peer,
                fact: "pairing",
            }));
        }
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
    /// fresh one. Refused when the peer was forgotten after `epoch`.
    pub fn record_address(
        &self,
        address: SocketAddr,
        at: Timestamp,
        epoch: &Epoch,
    ) -> Result<(), RecordError> {
        self.write_fact(
            AddressFact {
                address,
                at,
                proved: true,
            },
            epoch,
        )
    }

    /// Tried once and never waited on, because a dial must not stall behind another write to this
    /// store. Nothing else about the pair changes: an address only saves a beacon trip. Refused
    /// when the peer was forgotten after `epoch`.
    pub fn forget_address(
        &self,
        address: SocketAddr,
        at: Timestamp,
        epoch: &Epoch,
    ) -> Result<(), RecordError> {
        self.write_fact(
            AddressFact {
                address,
                at,
                proved: false,
            },
            epoch,
        )
    }

    /// A rejection counts against the key in memory even when this machine holds no record
    /// with it: a stranger's refusal writes no record, and a completed ceremony is what creates
    /// one. Refused when the peer was forgotten after `epoch`.
    pub fn record_failure(&self, epoch: &Epoch) -> Result<(), RecordError> {
        let peer = epoch.peer();
        let mut locked = self.locked(peer, Locking::Bounded)?;
        if epoch.stale() {
            return Err(RecordError::Unpaired {
                peer: *peer,
                fact: "pairing",
            });
        }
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

    /// The refusal is still answered because the record does not have the fact yet. A disproof
    /// about a peer with no record writes nothing when the store holds nothing for that peer.
    fn write_fact(&self, fact: AddressFact, epoch: &Epoch) -> Result<(), RecordError> {
        let peer = epoch.peer();
        let written = self.locked(peer, Locking::Try).and_then(|mut locked| {
            if epoch.stale() {
                return Err(RecordError::Unpaired {
                    peer: *peer,
                    fact: "address",
                });
            }
            locked.commit(Absent::Create, Some(fact), |_, _| Ok(Change::Nothing))
        });
        match written {
            Ok(_) => Ok(()),
            Err(error) => {
                self.hold(fact, epoch);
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
    /// record map's guard is taken first, so a writing update cannot snapshot a fact a newer
    /// one has replaced.
    fn hold(&self, fact: AddressFact, epoch: &Epoch) {
        let peer = epoch.peer();
        let _records = self.records();
        if epoch.stale() {
            return;
        }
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

    /// A record that vanished from the storage is absent; a store failure is a fault of the
    /// moment, never a statement that the peer is unpaired. A held fact is part of the answer: a
    /// failed write delays the record, never the fact.
    pub fn reread(&self, peer: &PeerId) -> Result<Option<PeerRecord>, RecordError> {
        let mut map = self.write_map();
        let unpublished = self.unpublished(peer);
        let key = keys::peer(peer);
        let mut record = match read_record(self.inner.storage.as_ref(), &key, peer) {
            Ok(Some(record)) => record,
            Ok(None) => {
                map.remove(peer);
                self.discard(peer);
                return Ok(None);
            }
            Err(error) => {
                if error.is_damage() {
                    map.remove(peer);
                }
                return Err(error);
            }
        };
        record.absorb(None, &unpublished);
        map.insert(*peer, record.clone());
        Ok(Some(record))
    }

    /// The bytes are decoded and re-encoded, so a stored claim is always the fact this build
    /// writes. A fact older than the one kept is ignored, and an empty body is kept with
    /// nothing written. Refused when the peer was forgotten after `epoch`.
    pub fn record_claim(&self, fact: &[u8], epoch: &Epoch) -> Result<(), RecordError> {
        let peer = epoch.peer();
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
            if epoch.stale() {
                return Err(RecordError::Unpaired {
                    peer: *peer,
                    fact: "claim",
                });
            }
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
    /// one is replaced. An unrecorded key's attempt is kept in memory and writes no record.
    /// Refused when the peer was forgotten after `epoch`.
    pub fn begin_attempt(
        &self,
        now: Timestamp,
        epoch: &Epoch,
    ) -> Result<AttemptClaim, RecordError> {
        let peer = epoch.peer();
        self.attempt(now, epoch, |existing, now| match existing {
            Some(live) if !live.expired(now) => Err(RecordError::AttemptInProgress {
                peer: *peer,
                retry_after: live.expires_at.remaining(now),
            }),
            _ => Ok(()),
        })
    }

    /// This machine's own attempt yields to the other machine's opening flight, and the attempt
    /// is restarted, not ended and begun. Refused when the peer was forgotten after `epoch`.
    pub fn restart_attempt(
        &self,
        now: Timestamp,
        epoch: &Epoch,
    ) -> Result<AttemptClaim, RecordError> {
        self.attempt(now, epoch, |_, _| Ok(()))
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
        now: Timestamp,
        epoch: &Epoch,
        guard: G,
    ) -> Result<AttemptClaim, RecordError>
    where
        G: Fn(Option<Attempt>, Timestamp) -> Result<(), RecordError>,
    {
        let peer = epoch.peer();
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
        if epoch.stale() {
            return Err(RecordError::Unpaired {
                peer: *peer,
                fact: "pairing",
            });
        }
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
        // A later ceremony may have claimed the peer while this one waited for the writer.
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

    /// Re-reading the record from storage is what keeps a writer from overwriting a pairing
    /// another process completed: `change` only ever sees the record the store holds now.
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

    /// The in-process writer is taken first and the in-process map guard second, so a reader of
    /// any peer's record never waits for a caller's entry. Nothing that holds the map guard ever
    /// tries the writer.
    pub(crate) fn locked(
        &self,
        peer: &PeerId,
        locking: Locking,
    ) -> Result<Locked<'_>, RecordError> {
        let guard = match locking {
            Locking::Bounded => self
                .inner
                .writer
                .lock()
                .expect("the record writer is not poisoned"),
            Locking::Try => self
                .inner
                .writer
                .try_lock()
                .map_err(|_| RecordError::Busy { peer: *peer })?,
        };
        let section = self
            .inner
            .storage
            .exclusive()
            .map_err(|source| RecordError::Store {
                key: keys::peer(peer),
                source,
            })?;
        Ok(Locked {
            store: self,
            peer: *peer,
            _lock: guard,
            _section: section,
        })
    }
}

/// A person's act is written in three steps: the lock, the entry, the record. Taking the lock
/// first is what makes the entry safe to write. Only the in-process writer is held here; the map
/// guard is taken inside `commit`.
pub(crate) struct Locked<'a> {
    store: &'a RecordStore,
    peer: PeerId,
    _lock: MutexGuard<'a, ()>,
    _section: StorageGuard,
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
        let key = keys::peer(&peer);
        let storage = self.store.inner.storage.as_ref();
        let found = read_record(storage, &key, &peer).map_err(E::from)?;
        // The map guard is taken before the held facts are read, so a fact learned in flight
        // either enters the set before this snapshot or waits until this record is
        // written.
        let mut map = self.store.write_map();
        let (mut record, from_storage) = if let Some(record) = found {
            map.insert(peer, record.clone());
            (record, true)
        } else {
            map.remove(&peer);
            // A missing record discards its held facts unless this write creates it: `Create`
            // keeps them to be written with the new record.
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
        // A write that would write a right beside the flag lost the race with a withdrawal
        // another writer stored, and is refused rather than written. Addresses are
        // all the absorb below changes, so this asks the record that would be written.
        if record.withdrawal_disagrees() {
            return Err(E::from(RecordError::TrustWithdrawn { peer }));
        }
        // Held facts and the stated fact are folded in before emptiness decides removal, so a
        // failed write delays the record, never the fact: a held address fact keeps an otherwise
        // empty unpaired record alive through `clear`, `prune_expired` and `end_attempt`, and the
        // record is removed only when it is still empty after absorbing them.
        let carried = record.absorb(fact, &unpublished);
        if record.is_empty() {
            return self.remove(&mut map).map_err(E::from);
        }
        // A held fact is carried by any write, even one that changes nothing else.
        if matches!(outcome, Change::Write) || carried || !unpublished.is_empty() {
            write_record(storage, &key, &record).map_err(E::from)?;
            map.insert(peer, record.clone());
            self.store.settle(&peer, &unpublished);
            return Ok(Some(record));
        }
        if from_storage {
            return Ok(Some(record));
        }
        Ok(None)
    }

    fn remove(
        &self,
        map: &mut BTreeMap<PeerId, PeerRecord>,
    ) -> Result<Option<PeerRecord>, RecordError> {
        let key = keys::peer(&self.peer);
        delete_record(self.store.inner.storage.as_ref(), &key)?;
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
    /// snapshot, so a write another writer made before the lock was taken is not missed.
    pub(crate) fn current(&self) -> Result<Option<PeerRecord>, RecordError> {
        let key = keys::peer(&self.peer);
        read_record(self.store.inner.storage.as_ref(), &key, &self.peer)
    }

    /// The old pair's rights stay stored: nothing is inherited and nothing is unmade.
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

    /// One write is what makes the withdrawal one act: the flag without the removal would be a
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
    /// Nothing: a missing record is left missing and `None` is answered.
    Skip,
    /// A refusal: the write records a field only a pair holds, and the string names it.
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
    /// The handshake asks the storage, not this process's copy of the record.
    fn trusts(&self, peer: &Fingerprint) -> bool {
        self.trusted(peer)
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum RecordError {
    /// The storage could not complete the operation on this record; the source's `retry` and
    /// `person_can_help` answer apply.
    Store {
        key: String,
        source: StorageError,
    },
    /// The storage could not list records; the source's `retry` and `person_can_help` answer apply.
    Listing {
        source: StorageError,
    },
    /// Another write to this machine's records is in progress at this instant: a retry may pass
    /// it and a person can also help.
    Busy {
        peer: Fingerprint,
    },
    /// The stored value under `key` is not a record this build reads; the repair is deleting
    /// that record.
    Malformed {
        key: String,
        reason: RecordMalformed,
    },
    /// The encoded record under `key` would cross `MAX_RECORD_BYTES` and was not written.
    TooLarge {
        key: String,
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
    /// The withdrawal removes every right in its own write, and the two cannot stand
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
    /// The stored name has to be provably the digest of the key the comparison attested.
    NoPublicKey,
    NameMismatch {
        named: Fingerprint,
        found: Fingerprint,
    },
}

impl RecordError {
    /// Whether this is a fault of one peer's stored record rather than a fault of the storage or
    /// the moment: such a record is isolated and reported for that record alone. A write that
    /// would exceed the record cap is not a record fault.
    #[must_use]
    pub(crate) const fn is_damage(&self) -> bool {
        matches!(self, Self::Malformed { .. })
    }

    /// The record key a storage or record fault names, when it names one.
    fn key(&self) -> Option<&str> {
        match self {
            Self::Store { key, .. } | Self::Malformed { key, .. } | Self::TooLarge { key, .. } => {
                Some(key)
            }
            _ => None,
        }
    }

    /// The peer the record key names, when it names one.
    pub(crate) fn peer(&self) -> Option<Fingerprint> {
        self.key().and_then(crate::peer::keys::peer_of)
    }

    /// The storage failure behind this record error, when one raised it.
    pub(crate) fn storage_source(&self) -> Option<&StorageError> {
        match self {
            Self::Store { source, .. } | Self::Listing { source } => Some(source),
            _ => None,
        }
    }

    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::Store { source, .. } | Self::Listing { source } => source.retry(),
            Self::Malformed { .. }
            | Self::TooLarge { .. }
            | Self::Closed { .. }
            | Self::Claim { .. }
            | Self::Binding { .. }
            | Self::TrustWithdrawn { .. }
            | Self::Unpaired { .. } => Retry::Never,
            Self::Busy { .. } => Retry::Now,
            Self::AttemptInProgress { retry_after, .. } => Retry::After(*retry_after),
        }
    }

    /// The crate's internal rule for retry loops: a fault another attempt may pass, including one
    /// a person may clear while the loop waits. A product asks `retry` for whether trying again
    /// with nobody changing anything may succeed.
    #[must_use]
    pub(crate) fn deferrable(&self) -> bool {
        match self {
            Self::Store { .. } | Self::Listing { .. } | Self::Busy { .. } => true,
            Self::Malformed { .. }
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
            Self::Store { key, source } => {
                write!(f, "`{key}`: the record store failed: {source}")
            }
            Self::Listing { source } => {
                write!(f, "the record store could not be listed: {source}")
            }
            Self::Busy { peer } => write!(
                f,
                "{peer}'s record was not written: another write to this machine's records is in \
                 progress at this instant, and the call is worth making again"
            ),
            Self::Malformed { key, reason } => {
                write!(
                    f,
                    "`{key}` is not a peer record: {reason}; the repair is deleting the record \
                     `{key}` to clear it"
                )
            }
            Self::TooLarge { key, bytes } => write!(
                f,
                "`{key}`: the record would be {bytes} bytes, more than {MAX_RECORD_BYTES}; it was \
                 not written"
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
            Self::Store { source, .. } | Self::Listing { source } => Some(source),
            Self::Claim { reason, .. } => Some(reason),
            Self::Busy { .. }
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
            Self::Empty => f.write_str("the record value is empty"),
            Self::TooLarge { bytes } => {
                write!(
                    f,
                    "the record value holds {bytes} bytes, more than {MAX_RECORD_BYTES}"
                )
            }
            Self::Magic => f.write_str("the record does not open with the record magic"),
            Self::Field { tag, detail } => write!(f, "field {tag:#04x} {detail}"),
            Self::Duplicate { tag } => write!(f, "field {tag:#04x} appears twice"),
            Self::NoName => f.write_str("the record carries no name"),
            Self::NoPublicKey => {
                f.write_str("the record says it is a pair but carries no public key")
            }
            Self::NameMismatch { named, found } => {
                write!(f, "the record key is for {named} but holds {found}")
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
            RecordError::Malformed { .. } => RecordTroubleKind::Unusable,
            _ => RecordTroubleKind::Other,
        };
        // A storage failure names the storage's own message, worded the same as a storage finding
        // so the same storage condition deduplicates across surfaces.
        let detail = match error.storage_source() {
            Some(source) => source.to_string(),
            None => error.to_string(),
        };
        Self {
            detail,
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

/// One damaged record is isolated to that key: the store opens over every record it can read and
/// leaves the rest to be reported where they are read.
fn load(storage: &dyn Storage) -> Result<BTreeMap<PeerId, PeerRecord>, RecordError> {
    let mut records = BTreeMap::new();
    for peer in list(storage)? {
        let key = keys::peer(&peer);
        if let Ok(Some(record)) = read_record(storage, &key, &peer) {
            records.insert(peer, record);
        }
    }
    Ok(records)
}

fn list(storage: &dyn Storage) -> Result<Vec<PeerId>, RecordError> {
    let prefix = keys::peer_prefix();
    let mut peers = Vec::new();
    let keys = storage
        .list(prefix)
        .map_err(|source| RecordError::Listing { source })?;
    for key in keys {
        if let Some(peer) = keys::parse_peer(&key) {
            peers.push(peer);
        }
    }
    // Key order, not the store's: a product's peer list must not reorder between two reads.
    peers.sort_unstable();
    Ok(peers)
}

fn read_record(
    storage: &dyn Storage,
    key: &str,
    expected: &PeerId,
) -> Result<Option<PeerRecord>, RecordError> {
    let Some(bytes) = storage.read(key).map_err(|source| RecordError::Store {
        key: key.to_owned(),
        source,
    })?
    else {
        return Ok(None);
    };
    let bytes = Zeroizing::new(bytes);
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(RecordError::Malformed {
            key: key.to_owned(),
            reason: RecordMalformed::TooLarge {
                bytes: bytes.len() as u64,
            },
        });
    }
    if bytes.is_empty() {
        return Err(RecordError::Malformed {
            key: key.to_owned(),
            reason: RecordMalformed::Empty,
        });
    }
    decode(&bytes, expected)
        .map(Some)
        .map_err(|reason| RecordError::Malformed {
            key: key.to_owned(),
            reason,
        })
}

fn write_record(storage: &dyn Storage, key: &str, record: &PeerRecord) -> Result<(), RecordError> {
    let bytes = encode(record, key)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(RecordError::TooLarge {
            key: key.to_owned(),
            bytes: bytes.len() as u64,
        });
    }
    storage
        .write(key, &bytes[..])
        .map_err(|source| RecordError::Store {
            key: key.to_owned(),
            source,
        })
}

fn delete_record(storage: &dyn Storage, key: &str) -> Result<(), RecordError> {
    storage.delete(key).map_err(|source| RecordError::Store {
        key: key.to_owned(),
        source,
    })
}

/// The address list, the moment of every address it lists, and the disproved addresses.
fn encode_addresses(
    bytes: &mut Vec<u8>,
    record: &PeerRecord,
    key: &str,
) -> Result<(), RecordError> {
    if !record.addresses.is_empty() {
        let mut body = Vec::with_capacity(1 + record.addresses.len() * 27);
        push_count(&mut body, record.addresses.len());
        for address in &record.addresses {
            address::encode(&mut body, Some(*address));
        }
        field(bytes, tag::ADDRESSES, &body, key)?;
        let mut body = Vec::with_capacity(1 + record.addresses.len() * 35);
        push_count(&mut body, record.addresses.len());
        for address in &record.addresses {
            address::encode(&mut body, Some(*address));
            body.extend_from_slice(&record.moment_of(*address).unix_seconds().to_be_bytes());
        }
        field(bytes, tag::ADDRESS_MOMENTS, &body, key)?;
    }
    if !record.disproved.is_empty() {
        let mut body = Vec::with_capacity(1 + record.disproved.len() * 27);
        push_count(&mut body, record.disproved.len());
        for address in &record.disproved {
            address::encode(&mut body, Some(*address));
        }
        field(bytes, tag::DISPROVED, &body, key)?;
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
fn encode(record: &PeerRecord, key: &str) -> Result<Zeroizing<Vec<u8>>, RecordError> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(128));
    bytes.extend_from_slice(MAGIC);
    bytes.push(VERSION);
    field(&mut bytes, tag::NAME, record.name.as_bytes(), key)?;
    if let Some(public) = &record.public {
        field(&mut bytes, tag::PUBLIC_KEY, public.as_bytes(), key)?;
    }
    if let Some(ratchet) = &record.ratchet {
        field(&mut bytes, tag::RENDEZVOUS, &ratchet.encode_body()[..], key)?;
    }
    field_moment(&mut bytes, tag::PAIRED_AT, record.paired_at, key)?;
    encode_addresses(&mut bytes, record, key)?;
    field(&mut bytes, tag::FAILURES, &[record.failures], key)?;
    if let Some(attempt) = record.attempt {
        let mut body = Vec::with_capacity(12);
        body.extend_from_slice(&attempt.expires_at.unix_seconds().to_be_bytes());
        body.extend_from_slice(
            &u32::try_from(attempt.lifetime.as_secs())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        field(&mut bytes, tag::ATTEMPT, &body, key)?;
    }
    field_moment(&mut bytes, tag::WITHDRAWN, record.withdrawn_at, key)?;
    field_moment(
        &mut bytes,
        tag::LAST_WITHDRAWN,
        record.last_withdrawn_at,
        key,
    )?;
    if let Some(binding) = &record.binding {
        let body = binding
            .encode_body()
            .map_err(|detail| RecordError::Binding { detail })?;
        field(&mut bytes, tag::BINDING, &body, key)?;
    }
    if let Some(claim) = &record.claim {
        field(&mut bytes, tag::CLAIM, claim, key)?;
    }
    for right in &record.rights {
        field(&mut bytes, tag::RIGHT, &right.encode_body(), key)?;
    }
    Ok(bytes)
}

/// A body over `u16::MAX` has no length it could write, and a truncated length would produce a
/// record this build cannot read back.
fn field(bytes: &mut Vec<u8>, tag: u8, body: &[u8], key: &str) -> Result<(), RecordError> {
    tlv::put(bytes, tag, body).map_err(|_| RecordError::TooLarge {
        key: key.to_owned(),
        bytes: bytes.len() as u64 + 3 + body.len() as u64,
    })
}

fn field_moment(
    bytes: &mut Vec<u8>,
    tag: u8,
    at: Option<Timestamp>,
    key: &str,
) -> Result<(), RecordError> {
    match at {
        Some(at) => field(bytes, tag, &at.unix_seconds().to_be_bytes(), key),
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
    // A stored key is the peer's only if its digest is the name the record is filed under.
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
    /// A damaged record and a busy writer are a person's; a store failure is the host's or the
    /// machine's, not a person's repair. This machine's own binding value is no person's to fix.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Store { source, .. } | Self::Listing { source } => source.person_can_help(),
            Self::Claim { reason, .. } => reason.person_can_help(),
            Self::Binding { .. } => false,
            Self::Busy { .. }
            | Self::Malformed { .. }
            | Self::TooLarge { .. }
            | Self::AttemptInProgress { .. }
            | Self::Closed { .. }
            | Self::TrustWithdrawn { .. }
            | Self::Unpaired { .. } => true,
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

    /// Every fault of a record's bytes is a person's: the record is this machine's own state
    /// about one peer, cleared or repaired on the machine the person runs.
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
