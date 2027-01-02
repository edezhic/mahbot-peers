//! The durable messages: one record per queued message, one metadata record per peer and
//! sixty-four taken-identifier buckets per peer, all under the keys in [`crate::peer::keys`].
//!
//! A queued message's key is `message/<peer>/q/<count>-<composed>-<queued>-<id>` and its value is
//! the magic `mahbot-peer-queued`, the version placeholder byte (written one, never read), a state
//! byte, a reason byte and the product's reference as UTF-8 text, bounded by
//! [`MAX_REFERENCE_BYTES`]. A queued message is pending until it is decided, when the record holds
//! its terminal outcome reason and no further attempt may offer it; a damaged queued record is
//! skipped (its key remembered so the offer path does not reread it), never offered and never
//! rewritten, losing only that message. The key carries the envelope's identifier, count and
//! moments, so a queue's order, depth, pending count and duplicate check read keys only. Queue
//! occupancy is key-only: a damaged queued record still occupies its slot, counts toward
//! [`MAX_QUEUE`] and appears in pending and waiting until it is deleted or dropped by its
//! identifier.
//!
//! One metadata record per peer, `message/<peer>/meta`, is the magic `mahbot-peer-meta`, the
//! version placeholder byte (written one, never read), then `next_count` and `last_count` as eight
//! big-endian bytes each. Its absence means a next count of one and a last count of zero; the next
//! count is persisted so a dropped message never reuses a count, and the last count is the
//! receiver's high-water mark. A damaged metadata record refuses the peer with
//! [`MessageError::Malformed`] naming its key.
//!
//! Taken identifiers are split into sixty-four buckets by `id[0] & 0x3f`, each keyed
//! `message/<peer>/t/<bucket>` and holding the magic `mahbot-peer-taken`, the version placeholder
//! byte, an entry count in four big-endian bytes and then that many `[id 16][moment 8]` entries.
//! A missing bucket is empty; a damaged bucket, or a family whose loaded count crosses
//! [`MAX_TAKEN`], blocks taking for the peer, names its record key and is never rewritten. The
//! library keeps at most [`MAX_TAKEN`] identifiers, newest by `(at, id)`, and lets one go once
//! `at.plus(TAKEN_RETENTION)` has passed; a sweep drops expired identifiers, while an over-cap
//! family stays damage and is refused rather than trimmed. A take validates all of a peer's taken
//! buckets before any attachment moves and trims them when it records the identifier, so damage
//! blocks taking before anything is delivered or changed. A mutating operation waits for another
//! operation on the same peer and holds the storage's exclusive section; a delivery callback runs
//! with no library lock held.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::identity::PeerId;
use crate::peer::forget::Epoch;
use crate::peer::keys;
use crate::peer::messages::{
    Delivered, Delivery, Envelope, EnvelopeId, FramingFault, Gap, MAX_QUEUE, MAX_REFERENCE_BYTES,
    MAX_TAKEN, MessageError, MessageMalformed, MessageOutcomeKind, MessageOutcomeReason,
    TAKEN_RETENTION, Waiting,
};
use crate::peer::record::Timestamp;
use crate::peer::refusal::Refusal;
use crate::peer::storage::{MAX_RECORD_VALUE_BYTES, Storage, StorageError};
use crate::peer::store::{self, Change, Damage, Fault, PeerLocks, PeerScope, ScanCache};
use crate::retry::Retry;

const META_MAGIC: &[u8] = b"mahbot-peer-meta";
const TAKEN_MAGIC: &[u8] = b"mahbot-peer-taken";
const QUEUE_MAGIC: &[u8] = b"mahbot-peer-queued";

/// Version one: the placeholder byte each record header carries, written and never read.
const VERSION: u8 = 1;

const COUNT_BYTES: usize = 4;
const MOMENT_BYTES: usize = 8;
const META_LEN: usize = META_MAGIC.len() + 1 + 2 * MOMENT_BYTES;
const TAKEN_HEADER_LEN: usize = TAKEN_MAGIC.len() + 1 + COUNT_BYTES;
const TAKEN_ENTRY_BYTES: usize = store::ID_ENTRY_BYTES;

/// The fixed bytes before a queued record's reference: magic, version, state and reason.
const QUEUE_HEADER_LEN: usize = QUEUE_MAGIC.len() + 3;
/// The most bytes one queued record may take.
const QUEUE_RECORD_MAX: usize = QUEUE_HEADER_LEN + MAX_REFERENCE_BYTES;
const QUEUE_PENDING: u8 = 0;
const QUEUE_REFUSED: u8 = 1;
const QUEUE_DROPPED: u8 = 2;

/// How many queued records one head lookup may read before yielding to the next offer round; a
/// record holds only a reference, so the count bounds the bytes too. A damaged key is remembered
/// in the scan cache so the next round skips it.
const HEAD_RECORD_BUDGET: usize = 64;

// A full taken bucket fits one storage value.
const _: () = assert!(
    TAKEN_HEADER_LEN + MAX_TAKEN * TAKEN_ENTRY_BYTES <= MAX_RECORD_VALUE_BYTES,
    "a full taken bucket fits one storage value"
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Recorded {
    Accepted,
    AlreadyTaken,
    Refused,
    Forgotten,
}

/// What recording one taken identifier did.
pub(crate) enum RecordedMark {
    Stored { already: bool },
    Forgotten,
}

/// One valid queued message: its envelope, the product's reference and the terminal decision when
/// one is stored.
#[derive(Debug)]
pub struct Queued {
    pub envelope: Envelope,
    pub reference: String,
    pub decision: Option<MessageOutcomeReason>,
}

/// What enqueuing one message did.
pub(crate) enum Enqueue {
    Enqueued(Envelope),
    /// The minted identifier collided with one already queued for the peer.
    Duplicate,
}

/// One queued record's decoded value: the product's reference and the terminal decision when one
/// is stored.
struct StoredQueue {
    reference: String,
    decision: Option<MessageOutcomeReason>,
}

/// One queued record as a queue sweep reads it: the product's reference when the record was
/// readable, and `None` for a damaged record whose key still names its envelope.
pub(crate) struct QueueReading {
    pub envelope: Envelope,
    pub reference: Option<String>,
    pub decision: Option<MessageOutcomeReason>,
}

/// The receiver's place in one message's handover: claimed before any attachment moves, so a
/// second concurrent offer of the same identifier gets nothing.
pub(crate) enum Begin {
    Claimed(Claim),
    AlreadyTaken,
    Busy,
    Forgotten,
}

/// One claimed in-flight message, given back when dropped.
pub(crate) struct Claim {
    inflight: Arc<Mutex<BTreeSet<(PeerId, EnvelopeId, u64)>>>,
    key: (PeerId, EnvelopeId, u64),
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.key);
    }
}

/// One queued message's record key, split into the fields it carries.
struct QueueKey {
    key: String,
    count: u64,
    composed_at: u64,
    queued_at: u64,
    id: [u8; 16],
}

impl QueueKey {
    fn envelope(&self) -> Envelope {
        Envelope {
            id: EnvelopeId::from_bytes(self.id),
            count: self.count,
            composed_at: Timestamp::from_unix_seconds(self.composed_at),
        }
    }

    fn id(&self) -> EnvelopeId {
        EnvelopeId::from_bytes(self.id)
    }
}

/// One peer's queue metadata: the next count to assign and the receiver's high-water count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Meta {
    next_count: u64,
    last_count: u64,
}

impl Default for Meta {
    fn default() -> Self {
        Self {
            next_count: 1,
            last_count: 0,
        }
    }
}

/// One remembered identifier with the moment it was taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    id: EnvelopeId,
    at: Timestamp,
}

/// One peer's taken buckets as storage held them.
#[derive(Default)]
struct LoadedTaken {
    buckets: BTreeMap<u8, Vec<Entry>>,
}

/// What a message-family state scan needs from one record: a valid taken bucket names its peer
/// and entry count for the family cap; other records contribute nothing.
type MessageCheck = Option<(PeerId, usize)>;

/// A message-family record's checked failure, carrying whether its bytes were malformed so the
/// offer path can skip a malformed document without hiding a record behind a store failure.
#[derive(Clone, Debug)]
struct MessageDamage {
    damage: Damage,
    malformed: bool,
}

impl MessageDamage {
    fn of(error: &MessageError) -> Self {
        Self {
            damage: store::error_damage(error),
            malformed: matches!(error, MessageError::Malformed { .. }),
        }
    }
}

pub(crate) struct MessageStore {
    storage: Arc<dyn Storage>,
    /// The messages being handed over right now in this process; a second offer gets nothing.
    inflight: Arc<Mutex<BTreeSet<(PeerId, EnvelopeId, u64)>>>,
    next_claim: AtomicU64,
    /// The peers whose queue a mutating operation holds this instant; a second operation waits for
    /// the first.
    locks: PeerLocks,
    /// Validation marks for every message-family record; the offer path reads the same marks so a
    /// damaged queued value is skipped without a second cache remembering it.
    damage: ScanCache<MessageCheck, MessageDamage>,
}

impl fmt::Debug for MessageStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageStore").finish_non_exhaustive()
    }
}

impl MessageStore {
    /// Open the message layer over `storage`; nothing is created and no path is kept.
    pub(crate) fn open(storage: Arc<dyn Storage>) -> Self {
        Self {
            locks: PeerLocks::new(Arc::clone(&storage)),
            storage,
            inflight: Arc::new(Mutex::new(BTreeSet::new())),
            next_claim: AtomicU64::new(1),
            damage: ScanCache::new(),
        }
    }

    fn lock(&self, peer: &PeerId) -> Result<PeerScope<'_>, MessageError> {
        self.locks
            .lock(peer)
            .map_err(|source| MessageError::store(&keys::message_peer_prefix(peer), source))
    }

    pub(crate) fn enqueue(
        &self,
        id: EnvelopeId,
        at: Timestamp,
        reference: &str,
        epoch: &Epoch,
    ) -> Result<Enqueue, MessageError> {
        let peer = epoch.peer();
        let _held = self.lock(peer)?;
        if epoch.stale() {
            return Err(MessageError::Refused(Refusal::NotPaired));
        }
        let queued = self.queue_keys(peer)?;
        if queued.iter().any(|entry| entry.id == *id.as_bytes()) {
            return Ok(Enqueue::Duplicate);
        }
        if queued.len() >= MAX_QUEUE {
            return Err(MessageError::Full {
                peer: *peer,
                limit: MAX_QUEUE,
            });
        }
        let meta = self.read_meta(peer)?;
        let highest = queued.iter().map(|entry| entry.count).max().unwrap_or(0);
        let count = meta.next_count.max(highest.saturating_add(1)).max(1);
        let body = encode_queue(reference, None);
        let seconds = at.unix_seconds();
        let key = keys::message_queue(peer, count, seconds, seconds, id.as_bytes());
        self.write(&key, &body)?;
        let next = Meta {
            next_count: count.saturating_add(1).max(1),
            last_count: meta.last_count,
        };
        let meta_key = keys::message_meta(peer);
        if let Err(error) = self.write(&meta_key, &encode_meta(next)) {
            if let Err(rollback) = self.delete(&key) {
                return Err(MessageError::Store {
                    key,
                    source: StorageError::new(format!(
                        "the message metadata write failed ({error}) and rolling the queued \
                         message back failed: {rollback}"
                    )),
                });
            }
            return Err(error);
        }
        Ok(Enqueue::Enqueued(Envelope {
            id,
            count,
            composed_at: at,
        }))
    }

    pub(crate) fn depth(&self, peer: &PeerId) -> Result<usize, MessageError> {
        Ok(self.queue_keys(peer)?.len())
    }

    pub(crate) fn pending(&self, peer: &PeerId) -> Result<Vec<Envelope>, MessageError> {
        Ok(self
            .queue_keys(peer)?
            .iter()
            .map(QueueKey::envelope)
            .collect())
    }

    pub(crate) fn taken(&self, peer: &PeerId) -> Result<Vec<EnvelopeId>, MessageError> {
        let loaded = self.load_taken(peer)?;
        let mut entries: Vec<Entry> = loaded.buckets.into_values().flatten().collect();
        entries.sort_by_key(|entry| (entry.at, entry.id));
        Ok(entries.into_iter().map(|entry| entry.id).collect())
    }

    pub(crate) fn waiting(
        &self,
        peer: &PeerId,
        now: Timestamp,
    ) -> Result<Vec<Waiting>, MessageError> {
        Ok(self
            .queue_keys(peer)?
            .iter()
            .map(|entry| Waiting {
                envelope: entry.envelope(),
                waited: waited(Timestamp::from_unix_seconds(entry.queued_at), now),
            })
            .collect())
    }

    /// The next queued message whose record decodes, pending or already decided; a damaged value
    /// is skipped, leaving it untouched in storage and continuing with the next key.
    pub(crate) fn head(&self, peer: &PeerId) -> Result<Option<Queued>, MessageError> {
        let Some((entry, stored)) = self.first_valid(peer)? else {
            return Ok(None);
        };
        Ok(Some(Queued {
            envelope: entry.envelope(),
            reference: stored.reference,
            decision: stored.decision,
        }))
    }

    /// Whether any queued record of `peer` carries `id`, read from the queue keys alone.
    pub(crate) fn has_queued_id(
        &self,
        peer: &PeerId,
        id: EnvelopeId,
    ) -> Result<bool, MessageError> {
        Ok(self
            .queue_keys(peer)?
            .iter()
            .any(|entry| entry.id == *id.as_bytes()))
    }

    fn first_valid(&self, peer: &PeerId) -> Result<Option<(QueueKey, StoredQueue)>, MessageError> {
        let mut visited = 0usize;
        for entry in self.queue_keys(peer)? {
            // A queued value whose bytes are malformed is skipped; a cached store failure is not a
            // fault of the record and does not hide the queued message from the next round.
            if let Some(Err(fault)) = self.damage.cached(&entry.key)
                && fault.malformed
            {
                continue;
            }
            let epoch = self.damage.epoch();
            let Some(body) = self.read(&entry.key)? else {
                continue;
            };
            visited += 1;
            match decode_queue(&entry.key, &body) {
                Ok(stored) => {
                    self.damage.publish(&entry.key, Ok(None), epoch);
                    return Ok(Some((entry, stored)));
                }
                Err(error) => {
                    self.damage
                        .publish(&entry.key, Err(MessageDamage::of(&error)), epoch);
                }
            }
            if visited >= HEAD_RECORD_BUDGET {
                break;
            }
        }
        Ok(None)
    }

    pub(crate) fn remove(&self, id: &EnvelopeId, epoch: &Epoch) -> Result<(), MessageError> {
        self.remove_matching(id, None, epoch).map(|_| ())
    }

    /// Remove the queued message `id` only when it still carries `count`, answering whether one was
    /// removed: a record with the same identifier and a newer count is kept.
    pub(crate) fn remove_offered(
        &self,
        id: &EnvelopeId,
        count: u64,
        epoch: &Epoch,
    ) -> Result<bool, MessageError> {
        self.remove_matching(id, Some(count), epoch)
    }

    fn remove_matching(
        &self,
        id: &EnvelopeId,
        count: Option<u64>,
        epoch: &Epoch,
    ) -> Result<bool, MessageError> {
        let peer = epoch.peer();
        let _held = self.lock(peer)?;
        if epoch.stale() {
            return Ok(false);
        }
        let Some(entry) = self.queue_keys(peer)?.into_iter().find(|entry| {
            entry.id == *id.as_bytes() && count.is_none_or(|expected| entry.count == expected)
        }) else {
            return Ok(false);
        };
        self.delete(&entry.key)?;
        Ok(true)
    }

    /// Claim one offered message before any attachment moves, answering `AlreadyTaken` for a
    /// remembered identifier and `Busy` when another offer of it is in flight.
    pub(crate) fn begin(&self, id: EnvelopeId, epoch: &Epoch) -> Result<Begin, MessageError> {
        let sender = epoch.peer();
        let _held = self.lock(sender)?;
        if epoch.stale() {
            return Ok(Begin::Forgotten);
        }
        // A damaged metadata or taken record blocks taking for this peer before any attachment
        // moves; the taken scan validates every bucket once, and a take records after delivery.
        let _meta = self.read_meta(sender)?;
        // Only a remembered identifier suppresses a message; the count never decides it.
        if self.taken_contains(sender, &id)? {
            return Ok(Begin::AlreadyTaken);
        }
        let Some(claim) = self.claim(sender, id) else {
            return Ok(Begin::Busy);
        };
        Ok(Begin::Claimed(claim))
    }

    /// Take one offered message: hand it to `deliver`, then remember it if the caller kept it. A
    /// product refusal is reported as [`Recorded::Refused`]; the caller emits its refusal event and
    /// then calls [`MessageStore::raise_count`] before answering. The delivery runs with no library
    /// lock held, so a slow caller delays that peer's later messages only. The caller keeps its
    /// claim alive through the refusal record and the answer, so a concurrent offer of the same
    /// identifier cannot claim it in between.
    pub(crate) fn accept(
        &self,
        envelope: Envelope,
        delivered: Delivered,
        now: Timestamp,
        epoch: &Epoch,
        deliver: impl FnOnce(Delivery) -> super::Acceptance,
    ) -> Result<Recorded, MessageError> {
        let sender = epoch.peer();
        let id = envelope.id();
        let count = envelope.count();
        let gap = {
            let _held = self.lock(sender)?;
            if epoch.stale() {
                return Ok(Recorded::Forgotten);
            }
            let meta = self.read_meta(sender)?;
            // A count that jumped forward names what is missing; one already used is a rewind.
            if count > meta.last_count.saturating_add(1) {
                Some(Gap::Missing {
                    count: count - meta.last_count - 1,
                })
            } else if count > meta.last_count {
                None
            } else {
                Some(Gap::Rewound)
            }
        };
        let delivery = Delivery {
            sender: *sender,
            envelope,
            text: delivered.text,
            attachments: delivered.attachments,
            metadata: delivered.metadata,
            gap,
        };
        // A forget that overtook this take refuses to call the product at all.
        let Some(answer) = epoch.call(|| deliver(delivery)) else {
            return Ok(Recorded::Forgotten);
        };
        match answer {
            super::Acceptance::Taken => match self.record(id, count, now, epoch)? {
                RecordedMark::Stored { already: true } => Ok(Recorded::AlreadyTaken),
                RecordedMark::Stored { already: false } => Ok(Recorded::Accepted),
                RecordedMark::Forgotten => Ok(Recorded::Forgotten),
            },
            super::Acceptance::Refused => Ok(Recorded::Refused),
        }
    }

    /// Raise the receiver's high-water count to `count` when it is ahead of the stored one, under
    /// this peer's lock: the count of a message the product refused, or of an already-taken retry
    /// whose earlier attempt wrote the taken set but crashed before raising the mark.
    pub(crate) fn raise_count(&self, count: u64, epoch: &Epoch) -> Result<(), MessageError> {
        let sender = epoch.peer();
        let _held = self.lock(sender)?;
        if epoch.stale() {
            return Ok(());
        }
        let meta = self.read_meta(sender)?;
        self.raise_last_count(sender, meta, count)
    }

    /// Record `count` as the receiver's high-water mark when it is ahead of the stored one.
    fn raise_last_count(
        &self,
        sender: &PeerId,
        meta: Meta,
        count: u64,
    ) -> Result<(), MessageError> {
        if count <= meta.last_count {
            return Ok(());
        }
        let next = Meta {
            next_count: meta.next_count,
            last_count: count,
        };
        let key = keys::message_meta(sender);
        self.write(&key, &encode_meta(next))
    }

    /// Record one identifier as taken, and raise the high-water count with the count it carried.
    /// Answers `true` when the identifier was already remembered: its taken rows stay unchanged,
    /// while a still-lower high-water count is raised. A take reads the taken family once to
    /// validate it and keeps only its own bucket's entries; at the cap it removes the one oldest
    /// entry, and only an expiry or a clock that moved backwards loads the whole family for a
    /// general trim.
    pub(crate) fn record(
        &self,
        id: EnvelopeId,
        count: u64,
        now: Timestamp,
        epoch: &Epoch,
    ) -> Result<RecordedMark, MessageError> {
        let sender = epoch.peer();
        let _held = self.lock(sender)?;
        if epoch.stale() {
            return Ok(RecordedMark::Forgotten);
        }
        let meta = self.read_meta(sender)?;
        let bucket = keys::bucket(id.as_bytes());
        let mut total = 0usize;
        let mut contains = false;
        let mut expired = false;
        let mut oldest: Option<(u8, Entry)> = None;
        let mut target_entries = Vec::new();
        self.each_taken_bucket(sender, |key, found_bucket, entries| {
            count_taken(key, &mut total, entries.len())?;
            if let Some(first) = entries.first().copied() {
                if first.at.plus(TAKEN_RETENTION) <= now {
                    expired = true;
                }
                if oldest.is_none_or(|(_, best)| (first.at, first.id) < (best.at, best.id)) {
                    oldest = Some((found_bucket, first));
                }
            }
            if found_bucket == bucket {
                contains = entries.iter().any(|entry| entry.id == id);
                target_entries = entries;
            }
            Ok(())
        })?;
        if contains {
            // A retry of a take whose previous attempt wrote the taken set but crashed before
            // raising the high-water mark still records the mark.
            self.raise_last_count(sender, meta, count)?;
            return Ok(RecordedMark::Stored { already: true });
        }
        let target = keys::message_taken(sender, bucket);
        let fast_cap = !expired
            && total >= MAX_TAKEN
            && oldest.is_some_and(|(_, entry)| (entry.at, entry.id) < (now, id));
        if expired || (total >= MAX_TAKEN && !fast_cap) {
            let mut loaded = self.load_taken(sender)?;
            let inserted = Entry { id, at: now };
            {
                let entries = loaded.buckets.entry(bucket).or_default();
                let at = entries.partition_point(|entry| (entry.at, entry.id) < (now, id));
                entries.insert(at, inserted);
            }
            let changes = trim_taken_changes(sender, &mut loaded.buckets, now, inserted);
            self.save(changes, Some(&target))?;
        } else {
            let at = target_entries.partition_point(|entry| (entry.at, entry.id) < (now, id));
            target_entries.insert(at, Entry { id, at: now });
            let mut changes = if fast_cap {
                self.evict_at_cap(sender, bucket, &target, &mut target_entries, oldest)?
            } else {
                Vec::new()
            };
            changes.push(Change {
                key: target.clone(),
                value: Some(encode_taken(&target_entries)),
            });
            self.save(changes, Some(&target))?;
        }
        self.raise_last_count(sender, meta, count)?;
        Ok(RecordedMark::Stored { already: false })
    }

    /// At the cap, drop the oldest identifier from its bucket before the new one replaces it: the
    /// oldest leaves `target_entries` when it shares the new identifier's bucket, otherwise its own
    /// bucket's change is returned for the caller's save. The new identifier is never the evicted
    /// one, even when a backwards clock sorts it oldest.
    fn evict_at_cap(
        &self,
        sender: &PeerId,
        bucket: u8,
        target: &str,
        target_entries: &mut Vec<Entry>,
        oldest: Option<(u8, Entry)>,
    ) -> Result<Vec<Change>, MessageError> {
        let Some((oldest_bucket, oldest_entry)) = oldest else {
            return Err(inconsistent(
                target,
                "the at-cap taken scan named no oldest identifier",
            ));
        };
        if oldest_bucket == bucket {
            let Some(at) = target_entries
                .iter()
                .position(|entry| entry.id == oldest_entry.id)
            else {
                return Err(inconsistent(
                    target,
                    "the oldest taken identifier was not in its scanned bucket",
                ));
            };
            target_entries.remove(at);
            return Ok(Vec::new());
        }
        let key = keys::message_taken(sender, oldest_bucket);
        let Some(bytes) = self.read(&key)? else {
            return Err(inconsistent(
                &key,
                "the oldest taken bucket vanished between two reads",
            ));
        };
        let mut entries = decode_taken(&key, &bytes, oldest_bucket)?;
        let Some(at) = entries.iter().position(|entry| entry.id == oldest_entry.id) else {
            return Err(inconsistent(
                &key,
                "the oldest taken identifier vanished between two reads",
            ));
        };
        entries.remove(at);
        Ok(vec![Change {
            key,
            value: (!entries.is_empty()).then(|| encode_taken(&entries)),
        }])
    }

    /// Drop every queued message for `peer` that has waited longer than `older_than` at `now`,
    /// answering what was removed even when a later removal failed.
    pub(crate) fn prune(
        &self,
        now: Timestamp,
        older_than: std::time::Duration,
        epoch: &Epoch,
    ) -> (Vec<EnvelopeId>, Result<(), MessageError>) {
        let peer = epoch.peer();
        let _held = match self.lock(peer) {
            Ok(held) => held,
            Err(error) => return (Vec::new(), Err(error)),
        };
        if epoch.stale() {
            return (Vec::new(), Ok(()));
        }
        let mut removed = Vec::new();
        let keys = match self.queue_keys(peer) {
            Ok(keys) => keys,
            Err(error) => return (removed, Err(error)),
        };
        for entry in keys {
            if waited(Timestamp::from_unix_seconds(entry.queued_at), now) > older_than {
                if let Err(error) = self.delete(&entry.key) {
                    return (removed, Err(error));
                }
                removed.push(entry.id());
            }
        }
        (removed, Ok(()))
    }

    /// Record the terminal decision `reason` on the queued message `id` carrying `count` and answer
    /// the decision the record now holds: the reason just stored, or the one it already carried
    /// from an earlier attempt whose outcome was never reported. `None` means no such message is
    /// queued any more. A damaged record is never rewritten and answers `reason` so its caller
    /// reports that outcome and removes it.
    pub(crate) fn record_outcome(
        &self,
        id: EnvelopeId,
        count: u64,
        reason: MessageOutcomeReason,
        epoch: &Epoch,
    ) -> Result<Option<MessageOutcomeReason>, MessageError> {
        let peer = epoch.peer();
        let _held = self.lock(peer)?;
        if epoch.stale() {
            return Ok(None);
        }
        let Some(entry) = self
            .queue_keys(peer)?
            .into_iter()
            .find(|entry| entry.id == *id.as_bytes() && entry.count == count)
        else {
            return Ok(None);
        };
        let Some(body) = self.read(&entry.key)? else {
            return Ok(None);
        };
        let Ok(stored) = decode_queue(&entry.key, &body) else {
            return Ok(Some(reason));
        };
        if let Some(existing) = stored.decision {
            return Ok(Some(existing));
        }
        let Some(encoded) = StoredOutcome::new(reason) else {
            return Ok(None);
        };
        let body = encode_queue(&stored.reference, Some(encoded));
        self.write(&entry.key, &body)?;
        Ok(Some(reason))
    }

    /// Every queued record of `peer` in queue order, as a withdrawal sweep reads them: the key's
    /// envelope and its reference, or `None` for a damaged record. A failed listing or read ends
    /// the sweep with the records gathered so far.
    pub(crate) fn queue_readings(
        &self,
        peer: &PeerId,
    ) -> (Vec<QueueReading>, Result<(), MessageError>) {
        let keys = match self.queue_keys(peer) {
            Ok(keys) => keys,
            Err(error) => return (Vec::new(), Err(error)),
        };
        self.readings(keys)
    }

    /// Read one reading per queue key, stopping at the first failed read with the records gathered
    /// so far.
    fn readings(&self, keys: Vec<QueueKey>) -> (Vec<QueueReading>, Result<(), MessageError>) {
        let mut readings = Vec::with_capacity(keys.len());
        for entry in keys {
            let (reference, decision) = match self.read(&entry.key) {
                Ok(Some(bytes)) => decode_queue(&entry.key, &bytes)
                    .map_or((None, None), |stored| {
                        (Some(stored.reference), stored.decision)
                    }),
                Ok(None) => continue,
                Err(error) => return (readings, Err(error)),
            };
            readings.push(QueueReading {
                envelope: entry.envelope(),
                reference,
                decision,
            });
        }
        (readings, Ok(()))
    }

    /// Survey every recognised message-family record of `peer` before a forget: whether any
    /// recognised key existed and one reading per readable queue key, in queue order. A damaged
    /// queue record keeps its key and reads with no reference.
    pub(crate) fn forget_survey(
        &self,
        peer: &PeerId,
    ) -> Result<(Vec<QueueReading>, bool), MessageError> {
        let _held = self.lock(peer)?;
        let listed = crate::peer::store::peer_keys(
            self.storage.as_ref(),
            &keys::message_peer_prefix(peer),
            keys::message_peer,
            peer,
            MessageError::store,
        )?;
        let had_keys = !listed.is_empty();
        let queued = listed
            .into_iter()
            .filter_map(|key| Self::parse_queue_key(key, peer))
            .collect();
        let (readings, done) = self.readings(queued);
        done?;
        Ok((readings, had_keys))
    }

    /// Erase every recognised message-family record of `peer`: its metadata, queue and taken
    /// buckets. Answers whether any recognised key existed; a failed delete leaves the remaining
    /// keys for a retry.
    pub(crate) fn forget_erase(&self, peer: &PeerId) -> Result<bool, MessageError> {
        let _held = self.lock(peer)?;
        let had_keys = crate::peer::store::erase_peer_keys(
            self.storage.as_ref(),
            &keys::message_peer_prefix(peer),
            keys::message_peer,
            peer,
            MessageError::store,
            |key| self.damage.invalidate(key),
        )?;
        let had_inflight = {
            let mut inflight = self
                .inflight
                .lock()
                .expect("the in-flight take set is not poisoned");
            let before = inflight.len();
            inflight.retain(|(owner, _, _)| owner != peer);
            inflight.len() != before
        };
        Ok(had_keys || had_inflight)
    }

    /// Forget taken identifiers past retention. A family over the cap is damaged and refused, not
    /// trimmed; the high-water count is not lowered: past the retention the same message is
    /// delivered again. Each bucket is validated and filtered as it is visited, and no change is
    /// written unless the whole family is sound, so an over-cap family is never rewritten.
    pub(crate) fn expire(&self, now: Timestamp, epoch: &Epoch) -> Result<(), MessageError> {
        let peer = epoch.peer();
        let _held = self.lock(peer)?;
        if epoch.stale() {
            return Ok(());
        }
        let mut total = 0usize;
        let mut changes = Vec::new();
        self.each_taken_bucket(peer, |key, _, original| {
            count_taken(key, &mut total, original.len())?;
            let before = original.len();
            let kept: Vec<Entry> = original
                .into_iter()
                .filter(|entry| entry.at.plus(TAKEN_RETENTION) > now)
                .collect();
            if kept.len() == before {
                return Ok(());
            }
            let value = (!kept.is_empty()).then(|| encode_taken(&kept));
            changes.push(Change {
                key: key.to_owned(),
                value,
            });
            Ok(())
        })?;
        if changes.is_empty() {
            return Ok(());
        }
        self.save(changes, None)
    }

    /// Every peer with a message record; keys that do not parse name no peer and are ignored here.
    pub(crate) fn peers(&self) -> Result<Vec<PeerId>, MessageError> {
        let mut peers = BTreeSet::new();
        for key in self.list(keys::message_prefix())? {
            if let Some(peer) = keys::message_peer(&key) {
                peers.insert(peer);
            }
        }
        Ok(peers.into_iter().collect())
    }

    /// One damage report per damaged message record, naming its key; never rewrites one. Keys that
    /// do not parse as a message record are not validated here (the machine's unknown-key scan
    /// reports them); a failed read of any listed key is reported as a store failure naming that
    /// key.
    pub(crate) fn damage(&self) -> Result<Vec<Damage>, MessageError> {
        self.damage_scan(keys::message_prefix())
    }

    /// One damage report per damaged record of `peer`'s message family, naming its key; keys that
    /// do not parse are not validated here and belong to the machine's scans, though a store
    /// failure reading one is reported under its key before the caller keeps only keys naming
    /// `peer`.
    pub(crate) fn damage_for(&self, peer: &PeerId) -> Result<Vec<Damage>, MessageError> {
        self.damage_scan(&keys::message_peer_prefix(peer))
    }

    #[expect(
        clippy::result_large_err,
        reason = "MessageError carries a record key, refusal and storage source"
    )]
    fn damage_scan(&self, prefix: &str) -> Result<Vec<Damage>, MessageError> {
        store::damage_scan(
            &self.damage,
            &*self.storage,
            prefix,
            |key, bytes| check_record(key, bytes).map_err(|error| MessageDamage::of(&error)),
            |key, source| MessageDamage::of(&MessageError::store(key, source)),
            |checked| checked.map(|(peer, count)| (peer, count, MAX_TAKEN)),
            |fault| fault.damage,
            |key, _, _| MessageDamage::of(&taken_over_cap(key)).damage,
            MessageError::store,
        )
    }

    fn claim(&self, peer: &PeerId, id: EnvelopeId) -> Option<Claim> {
        let mut inflight = self
            .inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if inflight
            .iter()
            .any(|(owner, held, _)| owner == peer && *held == id)
        {
            return None;
        }
        let token = self.next_claim.fetch_add(1, Ordering::Relaxed);
        inflight.insert((*peer, id, token));
        Some(Claim {
            inflight: Arc::clone(&self.inflight),
            key: (*peer, id, token),
        })
    }

    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, MessageError> {
        self.storage
            .read(key)
            .map_err(|source| MessageError::store(key, source))
    }

    fn write(&self, key: &str, value: &[u8]) -> Result<(), MessageError> {
        let done = self.storage.write(key, value);
        // A failed write may still have landed, so the cached verdict is dropped either way.
        self.invalidate(key);
        done.map_err(|source| MessageError::store(key, source))
    }

    fn delete(&self, key: &str) -> Result<(), MessageError> {
        let done = self.storage.delete(key);
        self.invalidate(key);
        done.map_err(|source| MessageError::store(key, source))
    }

    fn invalidate(&self, key: &str) {
        self.damage.invalidate(key);
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, MessageError> {
        self.storage
            .list(prefix)
            .map_err(|source| MessageError::store(prefix, source))
    }

    fn read_meta(&self, peer: &PeerId) -> Result<Meta, MessageError> {
        let key = keys::message_meta(peer);
        let Some(bytes) = self.read(&key)? else {
            return Ok(Meta::default());
        };
        decode_meta(&key, &bytes)
    }

    /// `peer`'s queued keys in queue order: the key's leading count orders them, and the fixed
    /// widths of its other fields keep equal counts in a stable order.
    fn queue_keys(&self, peer: &PeerId) -> Result<Vec<QueueKey>, MessageError> {
        let mut keys = self.list(&keys::message_queue_prefix(peer))?;
        keys.sort();
        Ok(keys
            .into_iter()
            .filter_map(|key| Self::parse_queue_key(key, peer))
            .collect())
    }

    fn parse_queue_key(key: String, peer: &PeerId) -> Option<QueueKey> {
        let (owner, count, composed_at, queued_at, id) = keys::parse_message_queue(&key)?;
        (owner == *peer).then_some(QueueKey {
            key,
            count,
            composed_at,
            queued_at,
            id,
        })
    }

    /// Visit every taken bucket of `peer` in key order, validating its bytes; the one loader shared by
    /// taken checks, recording and sweeping.
    fn each_taken_bucket(
        &self,
        peer: &PeerId,
        mut visit: impl FnMut(&str, u8, Vec<Entry>) -> Result<(), MessageError>,
    ) -> Result<(), MessageError> {
        let mut keys = self.list(&keys::message_taken_prefix(peer))?;
        keys.sort();
        for key in keys {
            let Some((owner, bucket)) = keys::parse_message_taken(&key) else {
                continue;
            };
            if owner != *peer {
                continue;
            }
            let Some(bytes) = self.read(&key)? else {
                continue;
            };
            let entries = decode_taken(&key, &bytes, bucket)?;
            visit(&key, bucket, entries)?;
        }
        Ok(())
    }

    /// The taken memory as storage holds it; a family whose loaded count crosses [`MAX_TAKEN`] is
    /// damaged, naming the record that crossed the cap.
    fn load_taken(&self, peer: &PeerId) -> Result<LoadedTaken, MessageError> {
        let mut loaded = LoadedTaken::default();
        let mut count = 0usize;
        self.each_taken_bucket(peer, |key, bucket, entries| {
            count_taken(key, &mut count, entries.len())?;
            loaded.buckets.insert(bucket, entries);
            Ok(())
        })?;
        Ok(loaded)
    }

    /// Whether one identifier is remembered as taken: the whole taken family must be sound before
    /// a take is answered, and checking it keeps no entries beyond the one bucket read.
    fn taken_contains(&self, peer: &PeerId, id: &EnvelopeId) -> Result<bool, MessageError> {
        let target = keys::bucket(id.as_bytes());
        let mut total = 0usize;
        let mut found = false;
        self.each_taken_bucket(peer, |key, bucket, entries| {
            count_taken(key, &mut total, entries.len())?;
            if bucket == target && entries.iter().any(|entry| entry.id == *id) {
                found = true;
            }
            Ok(())
        })?;
        Ok(found)
    }

    /// Write every changed bucket, writing `last` last when named so a caller's own record is written
    /// after its supporting buckets.
    fn save(&self, changes: Vec<Change>, last: Option<&str>) -> Result<(), MessageError> {
        store::write_changes(
            &*self.storage,
            changes,
            last,
            |key| self.damage.invalidate(key),
            MessageError::store,
        )
    }
}

/// Drop expired entries and the oldest beyond [`MAX_TAKEN`], keeping the identifier just recorded
/// even when a backwards clock would sort it oldest, keeping every bucket in the same
/// deterministic `(at, id)` order the records use, and answer one change per bucket that changed.
/// Each bucket is filtered in place and only the excess oldest entries are removed.
fn trim_taken_changes(
    peer: &PeerId,
    buckets: &mut BTreeMap<u8, Vec<Entry>>,
    now: Timestamp,
    inserted: Entry,
) -> Vec<Change> {
    let mut changed = BTreeSet::from([keys::bucket(inserted.id.as_bytes())]);
    for (bucket, entries) in buckets.iter_mut() {
        let before = entries.len();
        entries.retain(|entry| entry.at.plus(TAKEN_RETENTION) > now);
        if entries.len() != before {
            changed.insert(*bucket);
        }
    }
    let mut total: usize = buckets.values().map(Vec::len).sum();
    while total > MAX_TAKEN {
        let mut oldest: Option<(u8, Entry)> = None;
        for (bucket, entries) in buckets.iter() {
            let Some(first) = entries
                .iter()
                .filter(|entry| entry.id != inserted.id)
                .min_by_key(|entry| (entry.at, entry.id))
                .copied()
            else {
                continue;
            };
            if oldest.is_none_or(|(_, best)| (first.at, first.id) < (best.at, best.id)) {
                oldest = Some((*bucket, first));
            }
        }
        let Some((bucket, victim)) = oldest else {
            break;
        };
        if let Some(entries) = buckets.get_mut(&bucket)
            && let Some(at) = entries.iter().position(|entry| entry.id == victim.id)
        {
            entries.remove(at);
            changed.insert(bucket);
            total -= 1;
        } else {
            break;
        }
    }
    changed
        .into_iter()
        .map(|bucket| {
            let after = buckets.get(&bucket).map_or(&[][..], Vec::as_slice);
            Change {
                key: keys::message_taken(peer, bucket),
                value: (!after.is_empty()).then(|| encode_taken(after)),
            }
        })
        .collect()
}

fn decode_meta(key: &str, bytes: &[u8]) -> Result<Meta, MessageError> {
    if bytes.len() > MAX_RECORD_VALUE_BYTES {
        return Err(malformed(
            key,
            MessageMalformed::TooLarge {
                bytes: bytes.len() as u64,
                limit: MAX_RECORD_VALUE_BYTES,
            },
        ));
    }
    if bytes.is_empty() {
        return Err(malformed(key, MessageMalformed::Empty));
    }
    let Some(rest) = bytes.strip_prefix(META_MAGIC) else {
        return Err(malformed(
            key,
            MessageMalformed::Framing(FramingFault::Magic),
        ));
    };
    if rest.len() != 1 + 2 * MOMENT_BYTES {
        return Err(malformed(
            key,
            MessageMalformed::Framing(FramingFault::Truncated),
        ));
    }
    // The placeholder byte is written one and never read.
    let (_, counts) = rest.split_at(1);
    let next_bytes: [u8; MOMENT_BYTES] = counts[..MOMENT_BYTES]
        .try_into()
        .expect("a moment is eight bytes");
    let last_bytes: [u8; MOMENT_BYTES] = counts[MOMENT_BYTES..]
        .try_into()
        .expect("a moment is eight bytes");
    Ok(Meta {
        next_count: u64::from_be_bytes(next_bytes),
        last_count: u64::from_be_bytes(last_bytes),
    })
}

fn encode_meta(meta: Meta) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(META_LEN);
    bytes.extend_from_slice(META_MAGIC);
    bytes.push(VERSION);
    bytes.extend_from_slice(&meta.next_count.to_be_bytes());
    bytes.extend_from_slice(&meta.last_count.to_be_bytes());
    bytes
}

fn decode_taken(key: &str, bytes: &[u8], bucket: u8) -> Result<Vec<Entry>, MessageError> {
    let raw = store::decode_id_bucket_with(
        key,
        bytes,
        TAKEN_MAGIC,
        MAX_TAKEN,
        bucket,
        store::bucket_fault::<MessageError>,
        MessageError::malformed_detail,
    )?;
    let mut entries: Vec<Entry> = raw
        .into_iter()
        .map(|(id, at)| Entry {
            id: EnvelopeId::from_bytes(id),
            at: Timestamp::from_unix_seconds(at),
        })
        .collect();
    if !entries
        .windows(2)
        .all(|pair| (pair[0].at, pair[0].id) <= (pair[1].at, pair[1].id))
    {
        entries.sort_by_key(|entry| (entry.at, entry.id));
    }
    Ok(entries)
}

fn encode_taken(entries: &[Entry]) -> Vec<u8> {
    store::encode_id_bucket(
        TAKEN_MAGIC,
        entries.len(),
        entries
            .iter()
            .map(|entry| (*entry.id.as_bytes(), entry.at.unix_seconds())),
    )
}

/// Validate one message-family record by its key; a valid taken bucket answers its peer and entry
/// count for the family cap, and keys of another family are not this scan's.
fn check_record(key: &str, bytes: &[u8]) -> Result<MessageCheck, MessageError> {
    if keys::parse_message_meta(key).is_some() {
        decode_meta(key, bytes).map(|_| None)
    } else if let Some((peer, bucket)) = keys::parse_message_taken(key) {
        decode_taken(key, bytes, bucket).map(|entries| Some((peer, entries.len())))
    } else if keys::parse_message_queue(key).is_some() {
        decode_queue(key, bytes).map(|_| None)
    } else {
        Ok(None)
    }
}

/// The meta record's bytes, for the rig planting a queue's counts.
#[cfg_attr(not(feature = "internals"), allow(dead_code))]
pub(crate) fn codec_meta(next_count: u64, last_count: u64) -> Vec<u8> {
    encode_meta(Meta {
        next_count,
        last_count,
    })
}

/// A taken bucket's bytes, for the rig planting a taken memory: `(identifier, moment)`.
#[cfg_attr(not(feature = "internals"), allow(dead_code))]
pub(crate) fn codec_taken(entries: &[([u8; 16], u64)]) -> Vec<u8> {
    let entries: Vec<Entry> = entries
        .iter()
        .map(|&(id, at)| Entry {
            id: EnvelopeId::from_bytes(id),
            at: Timestamp::from_unix_seconds(at),
        })
        .collect();
    encode_taken(&entries)
}

/// A queued record's bytes, for the rig planting a queued reference or a recorded decision.
#[cfg_attr(not(feature = "internals"), allow(dead_code))]
pub(crate) fn codec_queue(reference: &str, decision: Option<MessageOutcomeReason>) -> Vec<u8> {
    encode_queue(reference, decision.and_then(StoredOutcome::new))
}

/// A queued record's stored decision: the state and reason bytes of a reason a record may carry,
/// never the in-process-only `forgotten`.
#[derive(Clone, Copy)]
struct StoredOutcome {
    state: u8,
    reason: u8,
}

impl StoredOutcome {
    /// `None` for the in-process-only `forgotten` reason, which has no queued form.
    fn new(reason: MessageOutcomeReason) -> Option<Self> {
        let state = match reason.kind() {
            MessageOutcomeKind::Refused => QUEUE_REFUSED,
            MessageOutcomeKind::Dropped => QUEUE_DROPPED,
        };
        Some(Self {
            state,
            reason: reason.code()?,
        })
    }
}

/// One queued record's bytes: its magic, the version placeholder byte, the state and reason bytes
/// of `decision`, and the reference text.
fn encode_queue(reference: &str, decision: Option<StoredOutcome>) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(QUEUE_HEADER_LEN + reference.len());
    bytes.extend_from_slice(QUEUE_MAGIC);
    bytes.push(VERSION);
    let (state, reason) = match decision {
        None => (QUEUE_PENDING, 0),
        Some(decision) => (decision.state, decision.reason),
    };
    bytes.push(state);
    bytes.push(reason);
    bytes.extend_from_slice(reference.as_bytes());
    bytes
}

/// Parse a queued record's value: its reference and its stored decision; any fault is damage
/// naming the record's key.
fn decode_queue(key: &str, bytes: &[u8]) -> Result<StoredQueue, MessageError> {
    if bytes.len() > QUEUE_RECORD_MAX {
        return Err(malformed(
            key,
            MessageMalformed::TooLarge {
                bytes: bytes.len() as u64,
                limit: QUEUE_RECORD_MAX,
            },
        ));
    }
    if bytes.is_empty() {
        return Err(malformed(key, MessageMalformed::Empty));
    }
    let Some(rest) = bytes.strip_prefix(QUEUE_MAGIC) else {
        return Err(malformed(
            key,
            MessageMalformed::Framing(FramingFault::Magic),
        ));
    };
    let Some(header) = rest.get(..3) else {
        return Err(malformed(
            key,
            MessageMalformed::Framing(FramingFault::Truncated),
        ));
    };
    // The placeholder byte is written one and never read.
    let (state, reason) = (header[1], header[2]);
    let reference = std::str::from_utf8(&rest[3..]).map_err(|_| {
        malformed(
            key,
            MessageMalformed::Record {
                detail: "the reference is not UTF-8 text".to_owned(),
            },
        )
    })?;
    let decision = if state == QUEUE_PENDING && reason == 0 {
        None
    } else {
        let decision = MessageOutcomeReason::from_code(reason).ok_or_else(|| {
            malformed(
                key,
                MessageMalformed::Record {
                    detail: "the record's reason is not one this build writes".to_owned(),
                },
            )
        })?;
        let expected = match decision.kind() {
            MessageOutcomeKind::Refused => QUEUE_REFUSED,
            MessageOutcomeKind::Dropped => QUEUE_DROPPED,
        };
        if state != expected {
            return Err(malformed(
                key,
                MessageMalformed::Record {
                    detail: "the record's state does not match its reason".to_owned(),
                },
            ));
        }
        Some(decision)
    };
    Ok(StoredQueue {
        reference: reference.to_owned(),
        decision,
    })
}

fn waited(at: Timestamp, now: Timestamp) -> std::time::Duration {
    std::time::Duration::from_secs(now.unix_seconds().saturating_sub(at.unix_seconds()))
}

fn inconsistent(key: &str, detail: &str) -> MessageError {
    MessageError::store(key, StorageError::new(detail))
}

fn malformed(key: &str, reason: MessageMalformed) -> MessageError {
    MessageError::Malformed {
        key: key.to_owned(),
        reason,
    }
}

impl store::Fault for MessageError {
    fn empty(key: &str) -> Self {
        malformed(key, MessageMalformed::Empty)
    }

    fn too_large(key: &str, bytes: u64) -> Self {
        malformed(
            key,
            MessageMalformed::TooLarge {
                bytes,
                limit: MAX_RECORD_VALUE_BYTES,
            },
        )
    }

    fn framing(key: &str, fault: FramingFault) -> Self {
        malformed(key, MessageMalformed::Framing(fault))
    }

    fn too_many(key: &str, entries: usize, limit: usize) -> Self {
        store::Fault::malformed_detail(
            key,
            &format!("it names {entries} entries, more than {limit}"),
        )
    }

    fn wrong_body(key: &str, bytes: usize, expected: usize) -> Self {
        store::Fault::malformed_detail(
            key,
            &format!("its body is {bytes} bytes where its count names {expected}"),
        )
    }

    fn store(key: &str, source: StorageError) -> Self {
        MessageError::Store {
            key: key.to_owned(),
            source,
        }
    }

    fn retry(&self) -> Retry {
        MessageError::retry(self)
    }

    fn person_can_help(&self) -> bool {
        MessageError::person_can_help(self)
    }

    fn failure_id(&self) -> crate::peer::refusal::FailureId {
        crate::peer::refusal::message_failure_id(self)
    }

    fn storage_source(&self) -> Option<&StorageError> {
        MessageError::storage_source(self)
    }

    fn damage_key(&self) -> String {
        match self {
            Self::Malformed { key, .. } | Self::Store { key, .. } => key.clone(),
            _ => String::new(),
        }
    }
}

/// The fault of a taken family whose loaded entries cross [`MAX_TAKEN`]: damage naming the record
/// that crossed the cap.
fn taken_over_cap(key: &str) -> MessageError {
    MessageError::malformed_detail(
        key,
        &format!("it takes the peer's taken identifiers over the {MAX_TAKEN} cap"),
    )
}

/// Add one bucket's entry count to a running taken total and refuse the family once it crosses
/// [`MAX_TAKEN`].
fn count_taken(key: &str, total: &mut usize, entries: usize) -> Result<(), MessageError> {
    *total += entries;
    if *total > MAX_TAKEN {
        Err(taken_over_cap(key))
    } else {
        Ok(())
    }
}
