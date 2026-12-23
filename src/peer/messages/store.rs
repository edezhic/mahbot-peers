//! The durable queue: one append-only journal per peer under `messages/`, named
//! `<64 hex>.messages`.
//!
//! `mahbot-peer-messages`, one version byte, an eight-byte generation, the next count, the highest
//! count delivered and the record count (each eight bytes), then `[tag][len u32 big-endian][body]`
//! records: `0x01` a queued message (`id` 16, count 8, composed 8, queued 8, then the body),
//! `0x02` a taken identifier (`id`, count, moment), `0x03` a receipt (`id`, moment), `0x04` a
//! removal (`id`) and `0x05` a cut (moment) dropping taken entries and receipts older than it.
//! Appending one record is one enqueue or take and updates the header's record count; the file is
//! rewritten to its live entries only when a record would cross the file's churn bound or the
//! dead-record threshold, and that rewrite bumps the generation so another reader tells a rewrite
//! from an append. A trailing incomplete record is a torn append that the next write cuts. At most
//! [`MAX_CACHED_QUEUES`] idle peers' metadata indexes stay decoded in process, and the total live
//! metadata entries across idle cached peers stay under [`MAX_CACHED_ENTRIES`]; an index in use is
//! not evicted and can transiently exceed it. A further peer scans its journal's headers on the
//! next touch, and a body is read from the file only when it is offered. A journal larger than the
//! file bound or declaring more records than [`MAX_RECORDS`] allows is refused from its header and
//! length before its records are decoded. Any other version or an unknown tag is refused, never
//! rewritten.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

use crate::hex;
use crate::identity::{FINGERPRINT_LEN, Fingerprint, PeerId};
use crate::peer::messages::{
    CUT_RECORD_BYTES, Delivery, ENVELOPE_ID_BYTES, Envelope, EnvelopeId, FramingFault, Gap,
    MAX_BODY_BYTES, MAX_MESSAGES_BYTES, MAX_QUEUE, MAX_QUEUE_FILE_BYTES, MAX_RECEIPTS, MAX_TAKEN,
    MESSAGE_RETENTION, Message, MessageError, MessageMalformed, QUEUE_MAGIC, QUEUED_PREFIX_BYTES,
    QUEUED_RECORD_BYTES, RECEIPT_RECORD_BYTES, RECORD_HEADER_BYTES, Receipt, TAKEN_RECORD_BYTES,
    TAKEN_RETENTION,
};
use crate::peer::record::Timestamp;
use crate::peer::store::{self, Fault};
use crate::private::{self, PrivateFileError};

const DIR: &str = "messages";

/// A queue file's extension; a file without it is ignored, a file with it must be a queue.
const EXTENSION: &str = "messages";

const VERSION: u8 = 3;

const GENERATION_BYTES: usize = 8;

const MOMENT_BYTES: usize = 8;

const COUNTS_BYTES: usize = 2 * MOMENT_BYTES;

const RECORDS_BYTES: usize = 8;

/// The magic, version, generation, two counts and record count.
const HEADER_LEN: usize = QUEUE_MAGIC.len() + 1 + GENERATION_BYTES + COUNTS_BYTES + RECORDS_BYTES;

/// Where the header's record count lives.
const RECORDS_OFFSET: u64 = (HEADER_LEN - RECORDS_BYTES) as u64;

/// Where the header's highest delivered count lives.
const LAST_COUNT_OFFSET: u64 = (HEADER_LEN - RECORDS_BYTES - MOMENT_BYTES) as u64;

/// How many peers' metadata indexes this process keeps decoded at once; a further peer scans its
/// journal's headers on the next touch. The entry budget below keeps the common case of many
/// small queues from evicting each other; this hard bound caps empty ones.
const MAX_CACHED_QUEUES: usize = 64;

/// The total live metadata entries kept decoded across cached peers, about four full queues'
/// worth; an index in use is not evicted.
const MAX_CACHED_ENTRIES: usize = 4 * (MAX_QUEUE + MAX_TAKEN + MAX_RECEIPTS);

/// Dead records past this count trigger compaction on the next write, so a restart scans a bounded
/// tail instead of the whole journal; a removed multi-megabyte body is one dead record, not a
/// tombstone tail.
const TOMBSTONE_COMPACT_RECORDS: u64 = 65_536;

/// The most records a journal may hold: a full live queue, taken identifiers and receipts, the
/// compaction threshold's worth of dead records, one batch of removals, and a further full queue's
/// worth of headroom for a write that lands as the threshold is crossed.
const MAX_RECORDS: u64 =
    3 * MAX_QUEUE as u64 + MAX_TAKEN as u64 + MAX_RECEIPTS as u64 + TOMBSTONE_COMPACT_RECORDS + 8;

/// A stale header can need a re-read for each append that landed while it was read; four tries
/// cover a burst without letting a writer that never pauses spin the reader.
const REFRESH_ATTEMPTS: u8 = 4;

/// A whole head read can need a retry when `body` answers `None`: the generation changed after a
/// compaction or the record no longer matches the index. Four tries cover a burst without letting
/// a writer that never pauses spin the reader.
const HEAD_ATTEMPTS: u8 = 4;

/// One record's header: its tag and a four-byte length.
const RECORD_HEADER_LEN: usize = 1 + 4;

mod tag {
    pub const ENQUEUED: u8 = 0x01;
    pub const TAKEN: u8 = 0x02;
    pub const RECEIPT: u8 = 0x03;
    pub const REMOVED: u8 = 0x04;
    pub const CUT: u8 = 0x05;
}

const TAKEN_BODY_BYTES: usize = ENVELOPE_ID_BYTES + 2 * MOMENT_BYTES;

const RECEIPT_BODY_BYTES: usize = ENVELOPE_ID_BYTES + MOMENT_BYTES;

const REMOVED_BODY_BYTES: usize = ENVELOPE_ID_BYTES;

const CUT_BODY_BYTES: usize = MOMENT_BYTES;

// The header and record geometry this module reads and writes is the geometry the ceiling is
// derived from.
const _: () = {
    assert!(HEADER_LEN as u64 == super::QUEUE_HEADER_BYTES);
    assert!(RECORD_HEADER_LEN as u64 == RECORD_HEADER_BYTES);
    assert!(
        QUEUED_RECORD_BYTES
            == RECORD_HEADER_BYTES + QUEUED_PREFIX_BYTES as u64 + MAX_BODY_BYTES as u64
    );
    assert!(TAKEN_RECORD_BYTES == RECORD_HEADER_BYTES + TAKEN_BODY_BYTES as u64);
    assert!(TAKEN_BODY_BYTES == ENVELOPE_ID_BYTES + 2 * MOMENT_BYTES);
    assert!(RECEIPT_RECORD_BYTES == RECORD_HEADER_BYTES + RECEIPT_BODY_BYTES as u64);
    assert!(RECEIPT_BODY_BYTES == ENVELOPE_ID_BYTES + MOMENT_BYTES);
    assert!(CUT_RECORD_BYTES == RECORD_HEADER_BYTES + CUT_BODY_BYTES as u64);
    assert!(MAX_QUEUE_FILE_BYTES >= MAX_MESSAGES_BYTES + MAX_QUEUE as u64 * QUEUED_RECORD_BYTES);
    assert!(MAX_RECORDS <= MAX_QUEUE_FILE_BYTES / CUT_RECORD_BYTES);
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Accepted,
    AlreadyTaken,
    Declined,
    Refused,
    Busy,
}

struct QueueFile {
    next_count: u64,
    last_count: u64,
    queued: Vec<Queued>,
    taken: Entries,
    receipts: Entries,
}

impl Default for QueueFile {
    fn default() -> Self {
        Self::fresh(1, 0)
    }
}

impl QueueFile {
    fn fresh(next_count: u64, last_count: u64) -> Self {
        Self {
            next_count: next_count.max(1),
            last_count,
            queued: Vec::new(),
            taken: Entries::default(),
            receipts: Entries::default(),
        }
    }

    fn entries(&self) -> usize {
        self.queued.len() + self.taken.len() + self.receipts.len()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Queued {
    id: EnvelopeId,
    count: u64,
    composed_at: Timestamp,
    /// The moment it was queued: local, never sent, and what retention is measured from.
    at: Timestamp,
    record_offset: u64,
    body_offset: u64,
    body_len: usize,
}

impl Queued {
    fn envelope(&self) -> Envelope {
        Envelope {
            id: self.id,
            count: self.count,
            composed_at: self.composed_at,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    id: EnvelopeId,
    /// The moment it was taken, which its retention is measured from.
    at: Timestamp,
    /// The count a taken identifier carried; zero for a receipt.
    count: u64,
}

/// Taken identifiers or receipts, indexed by identifier, moment and insertion order so a trim,
/// lookup or removal is logarithmic in the count cap rather than a scan of every entry.
#[derive(Default)]
struct Entries {
    by_id: HashMap<EnvelopeId, (u64, Entry)>,
    by_time: BTreeSet<(Timestamp, EnvelopeId)>,
    by_seq: BTreeMap<u64, EnvelopeId>,
    next_seq: u64,
}

impl Entries {
    fn insert(&mut self, entry: Entry) {
        self.remove(&entry.id);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.by_time.insert((entry.at, entry.id));
        self.by_seq.insert(seq, entry.id);
        self.by_id.insert(entry.id, (seq, entry));
    }

    fn remove(&mut self, id: &EnvelopeId) -> Option<Entry> {
        let (seq, entry) = self.by_id.remove(id)?;
        self.by_time.remove(&(entry.at, entry.id));
        self.by_seq.remove(&seq);
        Some(entry)
    }

    fn contains(&self, id: &EnvelopeId) -> bool {
        self.by_id.contains_key(id)
    }

    fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Drop entries past retention, then the oldest insertions past `cap`; true when retention
    /// dropped anything.
    fn trim(&mut self, now: Timestamp, cap: usize) -> bool {
        let mut expired = false;
        while let Some(&(at, id)) = self.by_time.first() {
            if at.plus(TAKEN_RETENTION) > now {
                break;
            }
            self.remove(&id);
            expired = true;
        }
        self.trim_cap(cap);
        expired
    }

    fn trim_cap(&mut self, cap: usize) {
        while self.by_id.len() > cap {
            let Some(id) = self.by_seq.first_key_value().map(|(_, id)| *id) else {
                break;
            };
            self.remove(&id);
        }
    }

    /// Drop entries whose retention passed at `at`.
    fn cut(&mut self, at: Timestamp) {
        while let Some(&(entry_at, id)) = self.by_time.first() {
            if entry_at.plus(TAKEN_RETENTION) > at {
                break;
            }
            self.remove(&id);
        }
    }

    fn iter(&self) -> impl Iterator<Item = &Entry> + '_ {
        self.by_seq
            .values()
            .filter_map(|id| self.by_id.get(id).map(|(_, entry)| entry))
    }
}

/// The live and file ceilings and tombstone-record compaction threshold; production uses the
/// derived constants, while the workspace rig lowers them to exercise the same paths cheaply.
struct QueueLimits {
    live_ceiling: AtomicU64,
    file_ceiling: AtomicU64,
    tombstone_records: AtomicU64,
}

impl QueueLimits {
    fn new(live_ceiling: u64, file_ceiling: u64, tombstone_records: u64) -> Self {
        Self {
            live_ceiling: AtomicU64::new(live_ceiling),
            file_ceiling: AtomicU64::new(file_ceiling),
            tombstone_records: AtomicU64::new(tombstone_records),
        }
    }

    fn live_ceiling(&self) -> u64 {
        self.live_ceiling.load(Ordering::Relaxed)
    }

    fn file_ceiling(&self) -> u64 {
        self.file_ceiling.load(Ordering::Relaxed)
    }

    fn tombstone_records(&self) -> u64 {
        self.tombstone_records.load(Ordering::Relaxed)
    }

    fn set(&self, live_ceiling: u64, file_ceiling: u64, tombstone_records: u64) {
        self.live_ceiling.store(live_ceiling, Ordering::Relaxed);
        self.file_ceiling.store(file_ceiling, Ordering::Relaxed);
        self.tombstone_records
            .store(tombstone_records, Ordering::Relaxed);
    }
}

/// One peer's queue as this process last saw it, and the file position it consumed.
struct Cached {
    file: QueueFile,
    generation: Option<u64>,
    offset: u64,
    /// The complete records consumed through `offset`, as the header declares them.
    records: u64,
    /// The eight bytes before `offset`, so a delete-and-recreate is not mistaken for a
    /// continuation of the same journal.
    boundary: [u8; 8],
    entries: Arc<AtomicUsize>,
    limits: Arc<QueueLimits>,
}

impl Cached {
    fn new(entries: Arc<AtomicUsize>, limits: Arc<QueueLimits>) -> Self {
        Self {
            file: QueueFile::default(),
            generation: None,
            offset: 0,
            records: 0,
            boundary: [0; 8],
            entries,
            limits,
        }
    }

    fn reset(&mut self) {
        let entries = Arc::clone(&self.entries);
        let limits = Arc::clone(&self.limits);
        *self = Self::new(entries, limits);
        self.publish_entries();
    }

    fn publish_entries(&self) {
        self.entries.store(self.file.entries(), Ordering::Relaxed);
    }

    /// Whether appending `record_len` bytes would cross the file ceiling or leave dead records
    /// past their compaction threshold; both paths rewrite the live entries under the next
    /// generation.
    fn needs_rewrite(&self, record_len: usize) -> bool {
        if self.generation.is_none() {
            return false;
        }
        let crossing = self.offset.saturating_add(record_len as u64) > self.limits.file_ceiling();
        let dead = self.records.saturating_sub(self.file.entries() as u64);
        crossing || dead > self.limits.tombstone_records()
    }
}

struct Slot {
    cached: Arc<Mutex<Cached>>,
    entries: Arc<AtomicUsize>,
    /// The last touch, for evicting the least recently used index.
    seen: u64,
}

#[derive(Default)]
struct Queues {
    by_peer: std::collections::BTreeMap<PeerId, Slot>,
    clock: u64,
}

/// What an append does when the queue file vanished before it opened.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MissingQueue {
    /// A commit whose live state is already in `cached` rewrites the snapshot.
    Rewrite,
    /// An enqueue fails, because its new entry is not in `cached` until the append returns.
    Fail,
}

/// The queues of one storage root; every clone shares the same directory and writer.
pub(crate) struct MessageStore {
    files: Arc<store::Files>,
    /// The messages being handed over right now in this process; a second offer gets nothing.
    inflight: Arc<Mutex<BTreeSet<(PeerId, EnvelopeId)>>>,
    queues: Arc<Mutex<Queues>>,
    limits: Arc<QueueLimits>,
}

impl Clone for MessageStore {
    fn clone(&self) -> Self {
        Self {
            files: Arc::clone(&self.files),
            inflight: Arc::clone(&self.inflight),
            queues: Arc::clone(&self.queues),
            limits: Arc::clone(&self.limits),
        }
    }
}

impl fmt::Debug for MessageStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageStore")
            .field("dir", &self.files.dir())
            .finish_non_exhaustive()
    }
}

impl MessageStore {
    pub(crate) fn open(root: &Path) -> Result<Self, MessageError> {
        Ok(Self {
            files: Arc::new(store::Files::open(root, DIR).map_err(fault)?),
            inflight: Arc::new(Mutex::new(BTreeSet::new())),
            queues: Arc::new(Mutex::new(Queues::default())),
            limits: Arc::new(QueueLimits::new(
                MAX_MESSAGES_BYTES,
                MAX_QUEUE_FILE_BYTES,
                TOMBSTONE_COMPACT_RECORDS,
            )),
        })
    }

    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn set_limits(&self, live_ceiling: u64, file_ceiling: u64, tombstone_records: u64) {
        self.limits
            .set(live_ceiling, file_ceiling, tombstone_records);
    }

    pub(crate) fn enqueue(
        &self,
        peer: &PeerId,
        at: Timestamp,
        body: &[u8],
    ) -> Result<Envelope, MessageError> {
        let _held = self.lock(peer)?;
        let cache = self.cache(peer);
        let mut cached = cache.lock().expect("the message queue is not poisoned");
        self.refresh(peer, &mut cached)?;
        if cached.file.queued.len() >= MAX_QUEUE {
            return Err(MessageError::Full {
                peer: *peer,
                limit: MAX_QUEUE,
            });
        }
        let id = EnvelopeId::from_bytes(random_id()?);
        let count = cached.file.next_count;
        let composed_at = at;
        let record = enqueued_record(id, count, composed_at, at, body);
        // A record that would cross the file's churn bound or the dead-record threshold rewrites
        // the live entries first, dropping dead records and keeping the append within the bound.
        if cached.needs_rewrite(record.len()) {
            let generation = cached
                .generation
                .expect("checked just above")
                .wrapping_add(1);
            self.rewrite(peer, &mut cached, generation)?;
        }
        let record_offset = if cached.generation.is_some() {
            let offset = cached.offset;
            self.append_only(peer, &mut cached, &record)?;
            offset
        } else {
            let snapshot = header(1, count.saturating_add(1), cached.file.last_count, 1);
            let mut bytes = snapshot;
            bytes.extend_from_slice(&record);
            self.files.publish(peer, &bytes).map_err(fault)?;
            cached.generation = Some(1);
            cached.offset = bytes.len() as u64;
            cached.records = 1;
            cached.boundary = store::last_eight(&bytes);
            HEADER_LEN as u64
        };
        cached.file.next_count = count.saturating_add(1);
        cached.file.queued.push(Queued {
            id,
            count,
            composed_at,
            at,
            record_offset,
            body_offset: record_offset + RECORD_HEADER_LEN as u64 + QUEUED_PREFIX_BYTES as u64,
            body_len: body.len(),
        });
        cached.publish_entries();
        Ok(Envelope {
            id,
            count,
            composed_at,
        })
    }

    pub(crate) fn depth(&self, peer: &PeerId) -> Result<usize, MessageError> {
        let cache = self.cache(peer);
        let mut cached = cache.lock().expect("the message queue is not poisoned");
        self.refresh(peer, &mut cached)?;
        Ok(cached.file.queued.len())
    }

    pub(crate) fn pending(&self, peer: &PeerId) -> Result<Vec<Envelope>, MessageError> {
        let cache = self.cache(peer);
        let mut cached = cache.lock().expect("the message queue is not poisoned");
        self.refresh(peer, &mut cached)?;
        Ok(cached.file.queued.iter().map(Queued::envelope).collect())
    }

    pub(crate) fn taken(&self, peer: &PeerId) -> Result<Vec<EnvelopeId>, MessageError> {
        let cache = self.cache(peer);
        let mut cached = cache.lock().expect("the message queue is not poisoned");
        self.refresh(peer, &mut cached)?;
        Ok(cached.file.taken.iter().map(|entry| entry.id).collect())
    }

    pub(crate) fn receipts(&self, peer: &PeerId) -> Result<Vec<Receipt>, MessageError> {
        let cache = self.cache(peer);
        let mut cached = cache.lock().expect("the message queue is not poisoned");
        self.refresh(peer, &mut cached)?;
        Ok(cached
            .file
            .receipts
            .iter()
            .map(|entry| Receipt {
                id: entry.id,
                at: entry.at,
            })
            .collect())
    }

    pub(crate) fn head(&self, peer: &PeerId) -> Result<Option<Message>, MessageError> {
        for _ in 0..HEAD_ATTEMPTS {
            let (first, generation) = {
                let cache = self.cache(peer);
                let mut cached = cache.lock().expect("the message queue is not poisoned");
                self.refresh(peer, &mut cached)?;
                (cached.file.queued.first().cloned(), cached.generation)
            };
            let Some(first) = first else {
                return Ok(None);
            };
            let Some(generation) = generation else {
                return Ok(None);
            };
            if let Some(body) = self.body(peer, &first, generation)? {
                return Message::new(first.envelope(), body).map(Some);
            }
        }
        Err(MessageError::Busy { peer: *peer })
    }

    pub(crate) fn remove(&self, peer: &PeerId, id: &EnvelopeId) -> Result<(), MessageError> {
        self.drop_message(peer, id, None)
    }

    pub(crate) fn take(
        &self,
        peer: &PeerId,
        id: &EnvelopeId,
        at: Timestamp,
    ) -> Result<(), MessageError> {
        self.drop_message(peer, id, Some(at))
    }

    /// Remove one message, writing `receipt` with it when one is given: one record, so a crash
    /// between the two would lose one or invent the other.
    fn drop_message(
        &self,
        peer: &PeerId,
        id: &EnvelopeId,
        receipt: Option<Timestamp>,
    ) -> Result<(), MessageError> {
        let _held = self.lock(peer)?;
        let cache = self.cache(peer);
        let mut cached = cache.lock().expect("the message queue is not poisoned");
        self.refresh(peer, &mut cached)?;
        let cached = &mut *cached;
        let Some(index) = cached
            .file
            .queued
            .iter()
            .position(|queued| queued.id == *id)
        else {
            return Ok(());
        };
        cached.file.queued.remove(index);
        let record = match receipt {
            Some(at) => {
                let mut record = Vec::new();
                if !cached.file.receipts.contains(id) {
                    cached.file.receipts.insert(Entry {
                        id: *id,
                        at,
                        count: 0,
                    });
                    if cached.file.receipts.trim(at, MAX_RECEIPTS) {
                        record.extend_from_slice(&cut_record(at));
                    }
                }
                record.extend_from_slice(&receipt_record(*id, at));
                record
            }
            None => removed_record(*id),
        };
        cached.publish_entries();
        self.commit(peer, cached, &record)
    }

    /// Take one offered message: hand it to `deliver`, then remember it if the caller kept it. A
    /// product refusal is reported as [`Outcome::Refused`]; the caller audits it and then calls
    /// [`MessageStore::note_refused`] before answering. It runs with no lock held, so a slow
    /// caller delays that peer's later messages only.
    pub(crate) fn accept(
        &self,
        sender: &PeerId,
        message: &Message,
        now: Timestamp,
        deliver: impl FnOnce(Delivery) -> super::Acceptance,
    ) -> Result<Outcome, MessageError> {
        let envelope = *message.envelope();
        let id = envelope.id();
        let count = envelope.count();
        let (gap, _claim) = {
            let _held = self.lock(sender)?;
            let cache = self.cache(sender);
            let mut cached = cache.lock().expect("the message queue is not poisoned");
            self.refresh(sender, &mut cached)?;
            // Only a remembered identifier suppresses a message; the count never decides it.
            if cached.file.taken.contains(&id) {
                return Ok(Outcome::AlreadyTaken);
            }
            let Some(claim) = self.claim(sender, id) else {
                return Ok(Outcome::Busy);
            };
            // A count that jumped forward names what is missing; one already used is a rewind.
            let gap = if count > cached.file.last_count.saturating_add(1) {
                Some(Gap::Missing {
                    count: count - cached.file.last_count - 1,
                })
            } else if count > cached.file.last_count {
                None
            } else {
                Some(Gap::Rewound)
            };
            (gap, claim)
        };
        let delivery = Delivery {
            sender: *sender,
            envelope,
            body: message.body().to_vec(),
            gap,
        };
        // The claim is given back when this ends, panic or not: a stale one would hold the head.
        let answer = deliver(delivery);
        match answer {
            super::Acceptance::Taken => match self.record(sender, id, count, now) {
                Ok(()) => Ok(Outcome::Accepted),
                Err(error) => Err(error),
            },
            super::Acceptance::NotNow => Ok(Outcome::Declined),
            super::Acceptance::Refused => Ok(Outcome::Refused),
        }
    }

    /// A product refusal still consumes the message's count, so the next delivered message is not
    /// reported as a gap; the identifier is not remembered as taken.
    pub(crate) fn note_refused(&self, sender: &PeerId, count: u64) -> Result<(), MessageError> {
        let _held = self.lock(sender)?;
        let cache = self.cache(sender);
        let mut cached = cache.lock().expect("the message queue is not poisoned");
        self.refresh(sender, &mut cached)?;
        if count <= cached.file.last_count {
            return Ok(());
        }
        let path = self.files.path(sender);
        let Some(mut file) =
            private::repair_private(&path).map_err(|error| file_fault(&path, error))?
        else {
            cached.file.last_count = count;
            let generation = cached.generation.unwrap_or(0).wrapping_add(1);
            return self.rewrite(sender, &mut cached, generation);
        };
        write_header_word(&mut file, &path, LAST_COUNT_OFFSET, count)?;
        cached.file.last_count = count;
        Ok(())
    }

    /// Record one identifier as taken, and raise the high-water count with the count it carried.
    fn record(
        &self,
        sender: &PeerId,
        id: EnvelopeId,
        count: u64,
        now: Timestamp,
    ) -> Result<(), MessageError> {
        let _held = self.lock(sender)?;
        let cache = self.cache(sender);
        let mut cached = cache.lock().expect("the message queue is not poisoned");
        self.refresh(sender, &mut cached)?;
        if cached.file.taken.contains(&id) {
            return Ok(());
        }
        cached.file.last_count = cached.file.last_count.max(count);
        cached.file.taken.insert(Entry { id, at: now, count });
        let expired = cached.file.taken.trim(now, MAX_TAKEN);
        let mut record = Vec::new();
        if expired {
            record.extend_from_slice(&cut_record(now));
        }
        record.extend_from_slice(&taken_record(id, count, now));
        cached.publish_entries();
        self.commit(sender, &mut cached, &record)
    }

    /// Drop every queued message whose retention passed at `now`. The log's cross-process lock is
    /// taken with no queue held; a log that will not take it must not keep bodies on disk.
    pub(crate) fn drop_expired(
        &self,
        peer: &PeerId,
        now: Timestamp,
        record: impl FnOnce(&[Envelope]),
    ) -> Result<usize, MessageError> {
        self.drop_where(
            peer,
            |queued| queued.at.plus(MESSAGE_RETENTION) > now,
            record,
        )
    }

    pub(crate) fn drop_queue(
        &self,
        peer: &PeerId,
        record: impl FnOnce(&[Envelope]),
    ) -> Result<usize, MessageError> {
        self.drop_where(peer, |_| false, record)
    }

    /// Drop the queued messages `keep` rejects, recording them before the removal: the removal
    /// re-reads the queue: an entry may name a message that went in between, never a silent drop.
    fn drop_where(
        &self,
        peer: &PeerId,
        keep: impl Fn(&Queued) -> bool,
        record: impl FnOnce(&[Envelope]),
    ) -> Result<usize, MessageError> {
        // The snapshot takes the file lock, then gives it back before the audit log is written: a
        // log that will not take its lock must not keep bodies on disk.
        let dropped: Vec<Envelope> = {
            let _held = self.lock(peer)?;
            let cache = self.cache(peer);
            let mut cached = cache.lock().expect("the message queue is not poisoned");
            self.refresh(peer, &mut cached)?;
            cached
                .file
                .queued
                .iter()
                .filter(|queued| !keep(queued))
                .map(Queued::envelope)
                .collect()
        };
        if dropped.is_empty() {
            return Ok(0);
        }
        record(&dropped);
        let ids: Vec<EnvelopeId> = dropped.iter().map(Envelope::id).collect();
        let _held = self.lock(peer)?;
        let cache = self.cache(peer);
        let mut cached = cache.lock().expect("the message queue is not poisoned");
        self.refresh(peer, &mut cached)?;
        let present: Vec<EnvelopeId> = ids
            .iter()
            .copied()
            .filter(|id| cached.file.queued.iter().any(|queued| queued.id == *id))
            .collect();
        cached
            .file
            .queued
            .retain(|queued| !ids.contains(&queued.id));
        let removed = present.len();
        if removed == 0 {
            return Ok(0);
        }
        let mut records = Vec::new();
        for id in &present {
            records.extend_from_slice(&removed_record(*id));
        }
        cached.publish_entries();
        self.commit(peer, &mut cached, &records)?;
        Ok(removed)
    }

    /// Forget taken identifiers and receipts past retention and the oldest beyond their counts.
    /// The high-water count is not lowered: past the retention the same message is delivered again.
    pub(crate) fn expire(&self, peer: &PeerId, now: Timestamp) -> Result<(), MessageError> {
        let _held = self.lock(peer)?;
        let cache = self.cache(peer);
        let mut cached = cache.lock().expect("the message queue is not poisoned");
        self.refresh(peer, &mut cached)?;
        let cached = &mut *cached;
        let before = (cached.file.taken.len(), cached.file.receipts.len());
        cached.file.taken.trim(now, MAX_TAKEN);
        cached.file.receipts.trim(now, MAX_RECEIPTS);
        if (cached.file.taken.len(), cached.file.receipts.len()) == before {
            return Ok(());
        }
        let record = cut_record(now);
        cached.publish_entries();
        self.commit(peer, cached, &record)
    }

    /// Rewrite the live entries under the next generation, as an append at the file ceiling does.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn compact(&self, peer: &PeerId) -> Result<(), MessageError> {
        let _held = self.lock(peer)?;
        let cache = self.cache(peer);
        let mut cached = cache.lock().expect("the message queue is not poisoned");
        self.refresh(peer, &mut cached)?;
        let generation = cached.generation.unwrap_or(0).wrapping_add(1);
        self.rewrite(peer, &mut cached, generation)
    }

    /// Every peer with a queue file; a `.messages` name that is not 64 lowercase hex is refused.
    pub(crate) fn peers(&self) -> Result<Vec<PeerId>, MessageError> {
        let dir = self.files.dir();
        let entries = fs::read_dir(dir).map_err(|source| MessageError::Io {
            path: dir.to_owned(),
            source,
        })?;
        let mut peers = BTreeSet::new();
        for entry in entries {
            let path = entry
                .map_err(|source| MessageError::Io {
                    path: dir.to_owned(),
                    source,
                })?
                .path();
            if path
                .extension()
                .is_none_or(|extension| extension != EXTENSION)
            {
                continue;
            }
            let name = path
                .file_stem()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            let Some(peer) = peer_of_name(&name) else {
                return Err(MessageError::Malformed {
                    path: path.clone(),
                    reason: MessageMalformed::Name { name },
                });
            };
            peers.insert(peer);
        }
        Ok(peers.into_iter().collect())
    }

    /// Read the header and any records appended since the last look; a rewritten file is scanned
    /// whole again, and a trailing incomplete record is a torn append left for the next writer.
    fn refresh(&self, peer: &PeerId, cached: &mut Cached) -> Result<(), MessageError> {
        let result = self.refresh_inner(peer, cached);
        if result.is_err() {
            cached.reset();
        }
        result
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one refresh reads the header, bounds the file and scans the new records in one place"
    )]
    fn refresh_inner(&self, peer: &PeerId, cached: &mut Cached) -> Result<(), MessageError> {
        let path = self.files.path(peer);
        let Some(mut file) =
            private::open_private(&path).map_err(|error| file_fault(&path, error))?
        else {
            cached.reset();
            return Ok(());
        };
        let initial = file
            .metadata()
            .map_err(|source| io_fault(&path, source))?
            .len();
        if initial > cached.limits.file_ceiling() {
            return Err(malformed_at(
                &path,
                MessageMalformed::TooLarge { bytes: initial },
            ));
        }
        // A header read can predate a concurrent append, so a length past the count's bound
        // re-reads the header instead of calling a healthy queue malformed.
        let mut attempts = 0u8;
        let (generation, next_count, last_count, records, len) = loop {
            file.seek(SeekFrom::Start(0))
                .map_err(|source| io_fault(&path, source))?;
            let mut head = [0u8; HEADER_LEN];
            let mut filled = 0;
            while filled < HEADER_LEN {
                let read = match file.read(&mut head[filled..]) {
                    Ok(read) => read,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(io_fault(&path, error)),
                };
                if read == 0 {
                    break;
                }
                filled += read;
            }
            if filled == 0 {
                return Err(malformed_at(&path, MessageMalformed::Empty));
            }
            let (generation, next_count, last_count, records) =
                parse_header(&head[..filled]).map_err(|reason| malformed_at(&path, reason))?;
            if records > MAX_RECORDS {
                return Err(malformed_at(
                    &path,
                    framing(FramingFault::Field {
                        tag: 0,
                        detail: "the record count is larger than the queue allows".to_owned(),
                    }),
                ));
            }
            let len = file
                .metadata()
                .map_err(|source| io_fault(&path, source))?
                .len();
            if len > cached.limits.file_ceiling() {
                return Err(malformed_at(
                    &path,
                    MessageMalformed::TooLarge { bytes: len },
                ));
            }
            let minimum =
                (HEADER_LEN as u64).saturating_add(records.saturating_mul(CUT_RECORD_BYTES));
            if len < minimum {
                return Err(malformed_at(
                    &path,
                    framing(FramingFault::Field {
                        tag: 0,
                        detail: "the file is shorter than its record count".to_owned(),
                    }),
                ));
            }
            let maximum = (HEADER_LEN as u64)
                .saturating_add(records.saturating_mul(QUEUED_RECORD_BYTES))
                .saturating_add(QUEUED_RECORD_BYTES);
            if len <= maximum {
                break (generation, next_count, last_count, records, len);
            }
            attempts += 1;
            if attempts >= REFRESH_ATTEMPTS {
                return Err(malformed_at(
                    &path,
                    framing(FramingFault::Field {
                        tag: 0,
                        detail: "the file is longer than its record count allows".to_owned(),
                    }),
                ));
            }
        };
        if cached.generation == Some(generation)
            && cached.offset <= len
            && store::boundary(&mut file, cached.offset)
                .map_err(|source| io_fault(&path, source))?
                == cached.boundary
        {
            if records < cached.records {
                return Err(malformed_at(
                    &path,
                    framing(FramingFault::Field {
                        tag: 0,
                        detail: "the record count went backwards".to_owned(),
                    }),
                ));
            }
            let expected = records - cached.records;
            let consumed = scan_records(
                &mut file,
                &path,
                cached.offset,
                len,
                expected,
                &mut cached.file,
            )?;
            cached.offset = consumed;
            cached.records = records;
            cached.file.next_count = cached.file.next_count.max(next_count);
            cached.file.last_count = cached.file.last_count.max(last_count);
            cached.boundary = store::boundary(&mut file, cached.offset)
                .map_err(|source| io_fault(&path, source))?;
            cached.publish_entries();
            return Ok(());
        }
        let mut fresh = QueueFile::fresh(next_count, last_count);
        let consumed = scan_records(
            &mut file,
            &path,
            HEADER_LEN as u64,
            len,
            records,
            &mut fresh,
        )?;
        cached.file = fresh;
        cached.generation = Some(generation);
        cached.offset = consumed;
        cached.records = records;
        cached.boundary =
            store::boundary(&mut file, consumed).map_err(|source| io_fault(&path, source))?;
        cached.publish_entries();
        Ok(())
    }

    /// Read the body of one queued message at its recorded offset; `None` when the file was
    /// rewritten underneath and the index needs a fresh look.
    fn body(
        &self,
        peer: &PeerId,
        queued: &Queued,
        generation: u64,
    ) -> Result<Option<Vec<u8>>, MessageError> {
        let path = self.files.path(peer);
        let Some(mut file) =
            private::open_private(&path).map_err(|error| file_fault(&path, error))?
        else {
            return Ok(None);
        };
        let mut head = [0u8; HEADER_LEN];
        if file.read_exact(&mut head).is_err() {
            return Ok(None);
        }
        let Ok((found, _, _, _)) = parse_header(&head) else {
            return Ok(None);
        };
        if found != generation {
            return Ok(None);
        }
        let mut record = [0u8; RECORD_HEADER_LEN];
        file.seek(SeekFrom::Start(queued.record_offset))
            .map_err(|source| io_fault(&path, source))?;
        if file.read_exact(&mut record).is_err() {
            return Ok(None);
        }
        let length = usize::try_from(u32::from_be_bytes(
            record[1..]
                .try_into()
                .expect("a record header's length is four bytes"),
        ))
        .expect("a record body fits a usize");
        if record[0] != tag::ENQUEUED || length != QUEUED_PREFIX_BYTES + queued.body_len {
            return Ok(None);
        }
        let mut prefix = [0u8; QUEUED_PREFIX_BYTES];
        file.seek(SeekFrom::Start(
            queued.record_offset + RECORD_HEADER_LEN as u64,
        ))
        .map_err(|source| io_fault(&path, source))?;
        if file.read_exact(&mut prefix).is_err()
            || prefix[..ENVELOPE_ID_BYTES] != queued.id.as_bytes()[..]
        {
            return Ok(None);
        }
        file.seek(SeekFrom::Start(queued.body_offset))
            .map_err(|source| io_fault(&path, source))?;
        let mut body = vec![0u8; queued.body_len];
        if file.read_exact(&mut body).is_err() {
            return Ok(None);
        }
        Ok(Some(body))
    }

    /// Append `record` to the file, cutting any torn tail; a write that would cross the file
    /// ceiling rewrites the live entries instead.
    fn commit(
        &self,
        peer: &PeerId,
        cached: &mut Cached,
        record: &[u8],
    ) -> Result<(), MessageError> {
        let result = self.commit_inner(peer, cached, record);
        if result.is_err() {
            cached.reset();
        }
        result
    }

    fn commit_inner(
        &self,
        peer: &PeerId,
        cached: &mut Cached,
        record: &[u8],
    ) -> Result<(), MessageError> {
        let Some(generation) = cached.generation else {
            return self.rewrite(peer, cached, 1);
        };
        if cached.needs_rewrite(record.len()) {
            return self.rewrite(peer, cached, generation.wrapping_add(1));
        }
        self.append_record(peer, cached, record, MissingQueue::Rewrite)
    }

    /// Append `record` at the consumed position, cutting a torn tail; a record that would cross
    /// the file ceiling is refused, because the caller has already compacted when it needed to.
    /// When the file vanished, `missing` says whether the live state is already in `cached`.
    fn append_record(
        &self,
        peer: &PeerId,
        cached: &mut Cached,
        record: &[u8],
        missing: MissingQueue,
    ) -> Result<(), MessageError> {
        let Some(generation) = cached.generation else {
            return Err(io_fault(
                &self.files.path(peer),
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "the queue file is not open for an append",
                ),
            ));
        };
        let path = self.files.path(peer);
        let Some(mut file) =
            private::repair_private(&path).map_err(|error| file_fault(&path, error))?
        else {
            if missing == MissingQueue::Rewrite && cached.file.queued.is_empty() {
                return self.rewrite(peer, cached, generation.wrapping_add(1));
            }
            return Err(io_fault(
                &path,
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "the queue file vanished while it was open",
                ),
            ));
        };
        let len = file
            .metadata()
            .map_err(|source| io_fault(&path, source))?
            .len();
        if len < cached.offset {
            return Err(io_fault(
                &path,
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the queue file shrank while it was open",
                ),
            ));
        }
        if len > cached.offset {
            file.set_len(cached.offset)
                .map_err(|source| io_fault(&path, source))?;
        }
        if cached.offset.saturating_add(record.len() as u64) > cached.limits.file_ceiling() {
            return Err(MessageError::TooLarge {
                path,
                bytes: cached.offset.saturating_add(record.len() as u64),
            });
        }
        file.seek(SeekFrom::Start(cached.offset))
            .map_err(|source| io_fault(&path, source))?;
        file.write_all(record)
            .map_err(|source| io_fault(&path, source))?;
        file.sync_all().map_err(|source| io_fault(&path, source))?;
        let records = cached.records.saturating_add(records_in(record));
        write_header_word(&mut file, &path, RECORDS_OFFSET, records)?;
        cached.offset += record.len() as u64;
        cached.records = records;
        cached.boundary = store::last_eight(record);
        Ok(())
    }

    /// Append one record that the caller already proved fits the ceiling.
    fn append_only(
        &self,
        peer: &PeerId,
        cached: &mut Cached,
        record: &[u8],
    ) -> Result<(), MessageError> {
        let result = self.append_record(peer, cached, record, MissingQueue::Fail);
        if result.is_err() {
            cached.reset();
        }
        result
    }

    /// Rewrite the live entries as one snapshot with the next generation. Bodies are copied from
    /// the file at their recorded offsets, one at a time, so memory stays bounded.
    fn rewrite(
        &self,
        peer: &PeerId,
        cached: &mut Cached,
        generation: u64,
    ) -> Result<(), MessageError> {
        let result = self.rewrite_inner(peer, cached, generation);
        if result.is_err() {
            cached.reset();
        }
        result
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one rewrite writes the header, copies bodies, writes the memories and publishes the snapshot"
    )]
    fn rewrite_inner(
        &self,
        peer: &PeerId,
        cached: &mut Cached,
        generation: u64,
    ) -> Result<(), MessageError> {
        let path = self.files.path(peer);
        let mut old = if cached.file.queued.is_empty() {
            None
        } else {
            let Some(file) =
                private::open_private(&path).map_err(|error| file_fault(&path, error))?
            else {
                return Err(io_fault(
                    &path,
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        "the queue file vanished while it was being compacted",
                    ),
                ));
            };
            Some(file)
        };
        let prefix = format!(".{EXTENSION}.");
        let mut temp =
            private::private_temp(&path, &prefix).map_err(|error| file_fault(&path, error))?;
        let mut total = 0u64;
        let records = cached.file.entries() as u64;
        let head = header(
            generation,
            cached.file.next_count,
            cached.file.last_count,
            records,
        );
        temp.write_all(&head)
            .map_err(|source| io_fault(&path, source))?;
        total += head.len() as u64;
        let mut buffer = vec![0u8; 64 * 1024];
        for queued in &mut cached.file.queued {
            let body = QUEUED_PREFIX_BYTES + queued.body_len;
            let record_offset = total;
            let header = record_header(tag::ENQUEUED, body);
            temp.write_all(&header)
                .map_err(|source| io_fault(&path, source))?;
            let mut fixed = [0u8; QUEUED_PREFIX_BYTES];
            let count_at = ENVELOPE_ID_BYTES;
            let composed_at = count_at + MOMENT_BYTES;
            let at = composed_at + MOMENT_BYTES;
            fixed[..ENVELOPE_ID_BYTES].copy_from_slice(queued.id.as_bytes());
            fixed[count_at..composed_at].copy_from_slice(&queued.count.to_be_bytes());
            fixed[composed_at..at]
                .copy_from_slice(&queued.composed_at.unix_seconds().to_be_bytes());
            fixed[at..].copy_from_slice(&queued.at.unix_seconds().to_be_bytes());
            temp.write_all(&fixed)
                .map_err(|source| io_fault(&path, source))?;
            let Some(old) = old.as_mut() else {
                return Err(io_fault(
                    &path,
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        "the queue file vanished while it was being compacted",
                    ),
                ));
            };
            old.seek(SeekFrom::Start(queued.body_offset))
                .map_err(|source| io_fault(&path, source))?;
            let mut left = queued.body_len;
            while left > 0 {
                let take = left.min(buffer.len());
                old.read_exact(&mut buffer[..take])
                    .map_err(|source| io_fault(&path, source))?;
                temp.write_all(&buffer[..take])
                    .map_err(|source| io_fault(&path, source))?;
                left -= take;
            }
            queued.record_offset = record_offset;
            queued.body_offset =
                record_offset + RECORD_HEADER_LEN as u64 + QUEUED_PREFIX_BYTES as u64;
            total += RECORD_HEADER_LEN as u64 + u64::try_from(body).expect("a body is bounded");
        }
        for entry in cached.file.taken.iter() {
            let record = taken_record(entry.id, entry.count, entry.at);
            temp.write_all(&record)
                .map_err(|source| io_fault(&path, source))?;
            total += record.len() as u64;
        }
        for entry in cached.file.receipts.iter() {
            let record = receipt_record(entry.id, entry.at);
            temp.write_all(&record)
                .map_err(|source| io_fault(&path, source))?;
            total += record.len() as u64;
        }
        if total > cached.limits.live_ceiling() {
            return Err(MessageError::TooLarge {
                path: path.clone(),
                bytes: total,
            });
        }
        temp.as_file()
            .sync_all()
            .map_err(|source| io_fault(&path, source))?;
        let boundary =
            store::boundary(temp.as_file_mut(), total).map_err(|source| io_fault(&path, source))?;
        temp.persist(&path).map_err(|error| MessageError::Io {
            path: path.clone(),
            source: error.error,
        })?;
        cached.generation = Some(generation);
        cached.offset = total;
        cached.records = records;
        cached.boundary = boundary;
        Ok(())
    }

    fn lock(&self, peer: &PeerId) -> Result<store::Held<'_>, MessageError> {
        self.files.lock(peer).map_err(fault)
    }

    fn queues(&self) -> std::sync::MutexGuard<'_, Queues> {
        self.queues
            .lock()
            .expect("the message queues are not poisoned")
    }

    fn cache(&self, peer: &PeerId) -> Arc<Mutex<Cached>> {
        let mut queues = self.queues();
        slot(&mut queues, peer, &self.limits)
    }

    fn claim(&self, peer: &PeerId, id: EnvelopeId) -> Option<Claimed<'_>> {
        let key = (*peer, id);
        self.inflight
            .lock()
            .expect("the in-flight messages are not poisoned")
            .insert(key)
            .then(|| Claimed { store: self, key })
    }
}

/// One in-flight place, given back when dropped, so a panicking sink claims nothing for ever.
struct Claimed<'a> {
    store: &'a MessageStore,
    key: (PeerId, EnvelopeId),
}

impl Drop for Claimed<'_> {
    fn drop(&mut self) {
        self.store
            .inflight
            .lock()
            .expect("the in-flight messages are not poisoned")
            .remove(&self.key);
    }
}

fn slot(queues: &mut Queues, peer: &PeerId, limits: &Arc<QueueLimits>) -> Arc<Mutex<Cached>> {
    queues.clock = queues.clock.wrapping_add(1);
    let seen = queues.clock;
    let mut total: usize = queues
        .by_peer
        .values()
        .map(|slot| slot.entries.load(Ordering::Relaxed))
        .sum();
    let existing = queues.by_peer.contains_key(peer);
    while total >= MAX_CACHED_ENTRIES || (!existing && queues.by_peer.len() >= MAX_CACHED_QUEUES) {
        let Some(oldest) = queues
            .by_peer
            .iter()
            .filter(|(id, slot)| **id != *peer && Arc::strong_count(&slot.cached) == 1)
            .min_by_key(|(_, slot)| slot.seen)
            .map(|(oldest, _)| *oldest)
        else {
            break;
        };
        if let Some(evicted) = queues.by_peer.remove(&oldest) {
            total = total.saturating_sub(evicted.entries.load(Ordering::Relaxed));
        }
    }
    if let Some(slot) = queues.by_peer.get_mut(peer) {
        slot.seen = seen;
        return Arc::clone(&slot.cached);
    }
    let entries = Arc::new(AtomicUsize::new(0));
    let cached = Arc::new(Mutex::new(Cached::new(
        Arc::clone(&entries),
        Arc::clone(limits),
    )));
    queues.by_peer.insert(
        *peer,
        Slot {
            cached: Arc::clone(&cached),
            entries,
            seen,
        },
    );
    cached
}

fn header(generation: u64, next_count: u64, last_count: u64, records: u64) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(HEADER_LEN);
    bytes.extend_from_slice(QUEUE_MAGIC);
    bytes.push(VERSION);
    bytes.extend_from_slice(&generation.to_be_bytes());
    bytes.extend_from_slice(&next_count.to_be_bytes());
    bytes.extend_from_slice(&last_count.to_be_bytes());
    bytes.extend_from_slice(&records.to_be_bytes());
    bytes
}

/// Write one eight-byte header word and make it durable.
fn write_header_word(
    file: &mut File,
    path: &Path,
    offset: u64,
    value: u64,
) -> Result<(), MessageError> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|source| io_fault(path, source))?;
    file.write_all(&value.to_be_bytes())
        .map_err(|source| io_fault(path, source))?;
    file.sync_all().map_err(|source| io_fault(path, source))
}

/// How many records one concatenated append carries.
fn records_in(record: &[u8]) -> u64 {
    let mut at = 0usize;
    let mut count = 0u64;
    while at < record.len() {
        let length = usize::try_from(u32::from_be_bytes(
            record[at + 1..at + RECORD_HEADER_LEN]
                .try_into()
                .expect("a record header's length is four bytes"),
        ))
        .expect("a record body fits a usize");
        at += RECORD_HEADER_LEN + length;
        count += 1;
    }
    count
}

fn parse_header(bytes: &[u8]) -> Result<(u64, u64, u64, u64), MessageMalformed> {
    let rest = bytes
        .strip_prefix(QUEUE_MAGIC)
        .ok_or_else(|| framing(FramingFault::Magic))?;
    let (&version, rest) = rest
        .split_first()
        .ok_or_else(|| framing(FramingFault::Truncated))?;
    if version != VERSION {
        return Err(framing(FramingFault::Version {
            found: version,
            spoken: VERSION,
        }));
    }
    let needed = GENERATION_BYTES + COUNTS_BYTES + RECORDS_BYTES;
    if rest.len() < needed {
        return Err(framing(FramingFault::Truncated));
    }
    let generation = u64::from_be_bytes(
        rest[..GENERATION_BYTES]
            .try_into()
            .expect("a generation is eight bytes"),
    );
    let next_count = u64::from_be_bytes(
        rest[GENERATION_BYTES..GENERATION_BYTES + 8]
            .try_into()
            .expect("a count is eight bytes"),
    );
    let last_count = u64::from_be_bytes(
        rest[GENERATION_BYTES + 8..GENERATION_BYTES + 16]
            .try_into()
            .expect("a count is eight bytes"),
    );
    let records = u64::from_be_bytes(
        rest[GENERATION_BYTES + COUNTS_BYTES..needed]
            .try_into()
            .expect("a record count is eight bytes"),
    );
    if next_count == 0 {
        return Err(framing(FramingFault::Field {
            tag: 0,
            detail: "the next count is zero".to_owned(),
        }));
    }
    Ok((generation, next_count, last_count, records))
}

fn record_header(tag: u8, length: usize) -> Vec<u8> {
    let length = u32::try_from(length).expect("a record body fits a u32");
    let mut bytes = Vec::with_capacity(RECORD_HEADER_LEN);
    bytes.push(tag);
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes
}

fn enqueued_record(
    id: EnvelopeId,
    count: u64,
    composed_at: Timestamp,
    at: Timestamp,
    body: &[u8],
) -> Vec<u8> {
    let length = QUEUED_PREFIX_BYTES + body.len();
    let mut bytes = Vec::with_capacity(RECORD_HEADER_LEN + length);
    bytes.extend_from_slice(&record_header(tag::ENQUEUED, length));
    bytes.extend_from_slice(id.as_bytes());
    bytes.extend_from_slice(&count.to_be_bytes());
    bytes.extend_from_slice(&composed_at.unix_seconds().to_be_bytes());
    bytes.extend_from_slice(&at.unix_seconds().to_be_bytes());
    bytes.extend_from_slice(body);
    bytes
}

fn taken_record(id: EnvelopeId, count: u64, at: Timestamp) -> Vec<u8> {
    let body =
        usize::try_from(TAKEN_RECORD_BYTES).expect("a record fits a usize") - RECORD_HEADER_LEN;
    let mut bytes = Vec::with_capacity(RECORD_HEADER_LEN + body);
    bytes.extend_from_slice(&record_header(tag::TAKEN, body));
    bytes.extend_from_slice(id.as_bytes());
    bytes.extend_from_slice(&count.to_be_bytes());
    bytes.extend_from_slice(&at.unix_seconds().to_be_bytes());
    bytes
}

fn receipt_record(id: EnvelopeId, at: Timestamp) -> Vec<u8> {
    let body =
        usize::try_from(RECEIPT_RECORD_BYTES).expect("a record fits a usize") - RECORD_HEADER_LEN;
    let mut bytes = Vec::with_capacity(RECORD_HEADER_LEN + body);
    bytes.extend_from_slice(&record_header(tag::RECEIPT, body));
    bytes.extend_from_slice(id.as_bytes());
    bytes.extend_from_slice(&at.unix_seconds().to_be_bytes());
    bytes
}

fn removed_record(id: EnvelopeId) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(RECORD_HEADER_LEN + REMOVED_BODY_BYTES);
    bytes.extend_from_slice(&record_header(tag::REMOVED, REMOVED_BODY_BYTES));
    bytes.extend_from_slice(id.as_bytes());
    bytes
}

fn cut_record(at: Timestamp) -> Vec<u8> {
    let mut bytes =
        Vec::with_capacity(usize::try_from(CUT_RECORD_BYTES).expect("a record fits a usize"));
    bytes.extend_from_slice(&record_header(tag::CUT, CUT_BODY_BYTES));
    bytes.extend_from_slice(&at.unix_seconds().to_be_bytes());
    bytes
}

/// The live queued entries while scanning, keyed by journal order and by identifier so a receipt
/// or removal drops them without keeping every record the journal ever held.
struct QueuedTrack {
    entries: BTreeMap<u64, Queued>,
    index: HashMap<EnvelopeId, Vec<u64>>,
    next: u64,
    alive: usize,
}

impl QueuedTrack {
    fn new(queued: Vec<Queued>) -> Self {
        let mut entries = BTreeMap::new();
        let mut index: HashMap<EnvelopeId, Vec<u64>> = HashMap::new();
        let mut next = 0u64;
        for queued in queued {
            let seq = next;
            next = next.wrapping_add(1);
            index.entry(queued.id).or_default().push(seq);
            entries.insert(seq, queued);
        }
        let alive = entries.len();
        Self {
            entries,
            index,
            next,
            alive,
        }
    }

    fn add(&mut self, queued: Queued) {
        let seq = self.next;
        self.next = self.next.wrapping_add(1);
        self.index.entry(queued.id).or_default().push(seq);
        self.entries.insert(seq, queued);
        self.alive += 1;
    }

    fn remove(&mut self, id: EnvelopeId) {
        let Some(seqs) = self.index.remove(&id) else {
            return;
        };
        for seq in seqs {
            if self.entries.remove(&seq).is_some() {
                self.alive = self.alive.saturating_sub(1);
            }
        }
    }

    fn finish(self, queued: &mut Vec<Queued>) {
        *queued = self.entries.into_values().collect();
    }
}

fn records_fault(path: &Path, detail: &str) -> MessageError {
    malformed_at(
        path,
        framing(FramingFault::Field {
            tag: 0,
            detail: detail.to_owned(),
        }),
    )
}

/// Apply every complete record from `start` up to `end`; a trailing incomplete record is torn and
/// left for the next writer, and the end of the last complete record comes back.
#[expect(
    clippy::too_many_lines,
    reason = "one scanner reads every record tag the journal writes, in one place"
)]
fn scan_records(
    file: &mut File,
    path: &Path,
    start: u64,
    end: u64,
    expected: u64,
    state: &mut QueueFile,
) -> Result<u64, MessageError> {
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    reader
        .seek(SeekFrom::Start(start))
        .map_err(|source| io_fault(path, source))?;
    let mut pos = start;
    let mut queue = QueuedTrack::new(std::mem::take(&mut state.queued));
    let mut seen = 0u64;
    while seen < expected {
        let remaining = end - pos;
        if remaining < RECORD_HEADER_LEN as u64 {
            return Err(records_fault(
                path,
                "the file stops before its declared records",
            ));
        }
        let mut head = [0u8; RECORD_HEADER_LEN];
        reader
            .read_exact(&mut head)
            .map_err(|source| io_fault(path, source))?;
        let length = u64::from(u32::from_be_bytes(
            head[1..]
                .try_into()
                .expect("a record header's length is four bytes"),
        ));
        let body_start = pos + RECORD_HEADER_LEN as u64;
        if length > remaining - RECORD_HEADER_LEN as u64 {
            return Err(records_fault(
                path,
                "the file stops before its declared records",
            ));
        }
        let body_end = body_start + length;
        match head[0] {
            tag::ENQUEUED => {
                let length = usize::try_from(length).expect("a record body fits a usize");
                if length < QUEUED_PREFIX_BYTES {
                    return Err(malformed_at(
                        path,
                        framing(FramingFault::Field {
                            tag: tag::ENQUEUED,
                            detail: "is shorter than a queued message's fields".to_owned(),
                        }),
                    ));
                }
                let body_len = length - QUEUED_PREFIX_BYTES;
                if body_len > MAX_BODY_BYTES {
                    return Err(malformed_at(
                        path,
                        framing(FramingFault::Field {
                            tag: tag::ENQUEUED,
                            detail: "is longer than the body cap".to_owned(),
                        }),
                    ));
                }
                let mut prefix = [0u8; QUEUED_PREFIX_BYTES];
                reader
                    .read_exact(&mut prefix)
                    .map_err(|source| io_fault(path, source))?;
                let count_at = ENVELOPE_ID_BYTES;
                let composed_at = count_at + MOMENT_BYTES;
                let at = composed_at + MOMENT_BYTES;
                let id = EnvelopeId::from_bytes(
                    prefix[..ENVELOPE_ID_BYTES]
                        .try_into()
                        .expect("an identifier is sixteen bytes"),
                );
                let count = u64::from_be_bytes(
                    prefix[count_at..composed_at]
                        .try_into()
                        .expect("a count is eight bytes"),
                );
                if count == 0 {
                    return Err(malformed_at(
                        path,
                        framing(FramingFault::Field {
                            tag: tag::ENQUEUED,
                            detail: "the count is zero".to_owned(),
                        }),
                    ));
                }
                let composed_at = Timestamp::from_unix_seconds(u64::from_be_bytes(
                    prefix[composed_at..at]
                        .try_into()
                        .expect("a moment is eight bytes"),
                ));
                let at = Timestamp::from_unix_seconds(u64::from_be_bytes(
                    prefix[at..].try_into().expect("a moment is eight bytes"),
                ));
                state.next_count = state.next_count.max(count.saturating_add(1));
                if queue.alive >= MAX_QUEUE {
                    return Err(malformed_at(
                        path,
                        framing(FramingFault::Field {
                            tag: tag::ENQUEUED,
                            detail: "the queue is longer than its cap".to_owned(),
                        }),
                    ));
                }
                queue.add(Queued {
                    id,
                    count,
                    composed_at,
                    at,
                    record_offset: pos,
                    body_offset: body_start + QUEUED_PREFIX_BYTES as u64,
                    body_len,
                });
                if body_len > 0 {
                    let skip = i64::try_from(body_len).expect("a body fits an i64");
                    reader
                        .seek(SeekFrom::Current(skip))
                        .map_err(|source| io_fault(path, source))?;
                }
            }
            tag::TAKEN => {
                if length != TAKEN_BODY_BYTES as u64 {
                    return Err(malformed_at(
                        path,
                        framing(FramingFault::Field {
                            tag: tag::TAKEN,
                            detail: format!("is not {TAKEN_BODY_BYTES} bytes"),
                        }),
                    ));
                }
                let mut body = [0u8; TAKEN_BODY_BYTES];
                reader
                    .read_exact(&mut body)
                    .map_err(|source| io_fault(path, source))?;
                let id = EnvelopeId::from_bytes(
                    body[..ENVELOPE_ID_BYTES]
                        .try_into()
                        .expect("an identifier is sixteen bytes"),
                );
                let count = u64::from_be_bytes(
                    body[ENVELOPE_ID_BYTES..ENVELOPE_ID_BYTES + MOMENT_BYTES]
                        .try_into()
                        .expect("a count is 8"),
                );
                if count == 0 {
                    return Err(malformed_at(
                        path,
                        framing(FramingFault::Field {
                            tag: tag::TAKEN,
                            detail: "the count is zero".to_owned(),
                        }),
                    ));
                }
                let at = Timestamp::from_unix_seconds(u64::from_be_bytes(
                    body[ENVELOPE_ID_BYTES + MOMENT_BYTES..]
                        .try_into()
                        .expect("a moment is 8"),
                ));
                state.last_count = state.last_count.max(count);
                state.taken.insert(Entry { id, at, count });
                if state.taken.len() >= MAX_TAKEN.saturating_mul(2) {
                    state.taken.trim_cap(MAX_TAKEN);
                }
            }
            tag::RECEIPT => {
                if length != RECEIPT_BODY_BYTES as u64 {
                    return Err(malformed_at(
                        path,
                        framing(FramingFault::Field {
                            tag: tag::RECEIPT,
                            detail: format!("is not {RECEIPT_BODY_BYTES} bytes"),
                        }),
                    ));
                }
                let mut body = [0u8; RECEIPT_BODY_BYTES];
                reader
                    .read_exact(&mut body)
                    .map_err(|source| io_fault(path, source))?;
                let id = EnvelopeId::from_bytes(
                    body[..ENVELOPE_ID_BYTES]
                        .try_into()
                        .expect("an identifier is sixteen bytes"),
                );
                let at = Timestamp::from_unix_seconds(u64::from_be_bytes(
                    body[ENVELOPE_ID_BYTES..].try_into().expect("a moment is 8"),
                ));
                queue.remove(id);
                state.receipts.insert(Entry { id, at, count: 0 });
                if state.receipts.len() >= MAX_RECEIPTS.saturating_mul(2) {
                    state.receipts.trim_cap(MAX_RECEIPTS);
                }
            }
            tag::REMOVED => {
                if length != REMOVED_BODY_BYTES as u64 {
                    return Err(malformed_at(
                        path,
                        framing(FramingFault::Field {
                            tag: tag::REMOVED,
                            detail: format!("is not {REMOVED_BODY_BYTES} bytes"),
                        }),
                    ));
                }
                let mut body = [0u8; REMOVED_BODY_BYTES];
                reader
                    .read_exact(&mut body)
                    .map_err(|source| io_fault(path, source))?;
                queue.remove(EnvelopeId::from_bytes(body));
            }
            tag::CUT => {
                if length != CUT_BODY_BYTES as u64 {
                    return Err(malformed_at(
                        path,
                        framing(FramingFault::Field {
                            tag: tag::CUT,
                            detail: format!("is not {CUT_BODY_BYTES} bytes"),
                        }),
                    ));
                }
                let mut body = [0u8; CUT_BODY_BYTES];
                reader
                    .read_exact(&mut body)
                    .map_err(|source| io_fault(path, source))?;
                let at = Timestamp::from_unix_seconds(u64::from_be_bytes(body));
                state.taken.cut(at);
                state.receipts.cut(at);
            }
            other => {
                return Err(malformed_at(
                    path,
                    framing(FramingFault::Field {
                        tag: other,
                        detail: "is not a record this build reads".to_owned(),
                    }),
                ));
            }
        }
        seen += 1;
        pos = body_end;
    }
    if end - pos > QUEUED_RECORD_BYTES {
        return Err(records_fault(
            path,
            "the file holds more bytes than its records and one torn tail allow",
        ));
    }
    queue.finish(&mut state.queued);
    state.taken.trim_cap(MAX_TAKEN);
    state.receipts.trim_cap(MAX_RECEIPTS);
    Ok(pos)
}

fn fault(fault: Fault) -> MessageError {
    match fault {
        Fault::RootMissing(path) => MessageError::RootMissing { path },
        Fault::Io { path, source } => MessageError::Io { path, source },
        Fault::Insecure { path, reason } => MessageError::Insecure { path, reason },
        Fault::Busy(peer) => MessageError::Busy { peer },
    }
}

fn file_fault(path: &Path, error: PrivateFileError) -> MessageError {
    match error {
        PrivateFileError::Io(source) => MessageError::Io {
            path: path.to_owned(),
            source,
        },
        PrivateFileError::Insecure(reason) => MessageError::Insecure {
            path: path.to_owned(),
            reason,
        },
    }
}

fn io_fault(path: &Path, source: io::Error) -> MessageError {
    MessageError::Io {
        path: path.to_owned(),
        source,
    }
}

fn framing(reason: FramingFault) -> MessageMalformed {
    MessageMalformed::Framing(reason)
}

fn malformed_at(path: &Path, reason: MessageMalformed) -> MessageError {
    MessageError::Malformed {
        path: path.to_owned(),
        reason,
    }
}

pub(super) fn dir_in(root: &Path) -> PathBuf {
    root.join(DIR)
}

pub(super) fn path_in(dir: &Path, peer: &PeerId) -> PathBuf {
    store::path_in(dir, peer, EXTENSION)
}

pub(super) fn lock_in(dir: &Path, peer: &PeerId) -> PathBuf {
    store::lock_in(dir, peer)
}

fn peer_of_name(name: &str) -> Option<PeerId> {
    hex::decode(name).and_then(|bytes| {
        <[u8; FINGERPRINT_LEN]>::try_from(bytes.as_slice())
            .ok()
            .map(Fingerprint::from_digest)
    })
}

fn random_id() -> Result<[u8; ENVELOPE_ID_BYTES], MessageError> {
    let mut id = [0u8; ENVELOPE_ID_BYTES];
    SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| MessageError::Random)?;
    Ok(id)
}
