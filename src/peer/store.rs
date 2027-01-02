//! Shared plumbing for the record layers over [`Storage`]: the per-peer locks and storage
//! exclusive section, ordered record changes, cached record scanning and bucket framing.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::identity::PeerId;
use crate::peer::keys;
use crate::peer::refusal::FailureId;
use crate::peer::storage::{MAX_RECORD_VALUE_BYTES, Storage, StorageError, StorageGuard};
use crate::peer::tlv::FramingFault;
use crate::retry::Retry;

/// Whether a mutation waits for this process's record writer or answers busy at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Locking {
    Bounded,
    Try,
}

/// One mutating operation on a peer: this process's stripe lock held around the storage calls and
/// the storage's own exclusive section, which a file-backed store keeps across processes.
pub(crate) struct PeerScope<'a> {
    _stripe: MutexGuard<'a, ()>,
    _section: StorageGuard,
}

/// How many striped locks an in-process layer uses. A stripe keeps a mutating operation on one
/// peer waiting for another operation on the same stripe. It is held across the storage calls of
/// that operation (including the product's [`Storage`] callbacks), never across the other product
/// callbacks, which run with no library lock held.
const LOCK_STRIPES: usize = 64;

pub(crate) struct PeerLocks {
    stripes: [Mutex<()>; LOCK_STRIPES],
    storage: Arc<dyn Storage>,
}

impl PeerLocks {
    pub(crate) fn new(storage: Arc<dyn Storage>) -> Self {
        Self {
            stripes: std::array::from_fn(|_| Mutex::new(())),
            storage,
        }
    }

    /// Wait for `peer`'s stripe and then the storage's exclusive section; the guard is held only
    /// around storage calls.
    pub(crate) fn lock(&self, peer: &PeerId) -> Result<PeerScope<'_>, StorageError> {
        let index = usize::from(peer.as_bytes()[0]) % LOCK_STRIPES;
        let stripe = self.stripes[index]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let section = self.storage.exclusive()?;
        Ok(PeerScope {
            _stripe: stripe,
            _section: section,
        })
    }
}

/// One record to write or, when `value` is `None`, to delete.
pub(crate) struct Change {
    pub(crate) key: String,
    pub(crate) value: Option<Vec<u8>>,
}

/// Apply `changes` in order, writing `last` after the rest when it names one; `attempted` hears
/// every key a write or delete was attempted on, whether it succeeded or failed, because a failed
/// write may have landed.
pub(crate) fn write_changes<E>(
    storage: &dyn Storage,
    mut changes: Vec<Change>,
    last: Option<&str>,
    mut attempted: impl FnMut(&str),
    failed: impl Fn(&str, StorageError) -> E,
) -> Result<(), E> {
    if let Some(last_key) = last
        && let Some(position) = changes.iter().position(|change| change.key == last_key)
        && position + 1 != changes.len()
    {
        let target = changes.remove(position);
        changes.push(target);
    }
    for change in changes {
        let done = match &change.value {
            Some(value) => storage.write(&change.key, value),
            None => storage.delete(&change.key),
        };
        attempted(&change.key);
        done.map_err(|source| failed(&change.key, source))?;
    }
    Ok(())
}

/// One damaged record reported on the machine's trouble surface: its key, source identity and the
/// refusal built from the record error.
#[derive(Clone, Debug)]
pub(crate) struct Damage {
    pub(crate) key: String,
    pub(crate) refusal: crate::peer::refusal::Refusal,
    pub(crate) id: FailureId,
}

impl Damage {
    pub(crate) fn report(
        key: String,
        id: FailureId,
        retry: Retry,
        person_can_help: bool,
        detail: &impl std::fmt::Display,
    ) -> Self {
        Self {
            key,
            refusal: crate::peer::refusal::split(retry, person_can_help, detail),
            id,
        }
    }
}

/// A layer error a damaged counted record maps onto. The message and action stores frame their
/// buckets alike, so the bucket-fault and damage-report mappings are written once here and each
/// layer names only its own error constructors and record key.
pub(crate) trait Fault: Sized + std::fmt::Display {
    fn empty(key: &str) -> Self;
    fn too_large(key: &str, bytes: u64) -> Self;
    fn framing(key: &str, fault: FramingFault) -> Self;
    fn too_many(key: &str, entries: usize, limit: usize) -> Self;
    fn wrong_body(key: &str, bytes: usize, expected: usize) -> Self;
    fn store(key: &str, source: StorageError) -> Self;
    fn retry(&self) -> Retry;
    fn person_can_help(&self) -> bool;
    /// The record key this failure names, for its damage report; empty when it names none.
    fn damage_key(&self) -> String;
    /// The failure's source identity, shared with every other sighting of the same failure.
    fn failure_id(&self) -> FailureId;
    /// The storage failure behind it, when a storage operation raised it.
    fn storage_source(&self) -> Option<&StorageError> {
        None
    }

    fn malformed_detail(key: &str, detail: &str) -> Self {
        Self::framing(key, FramingFault::field(0, detail))
    }
}

/// The layer error for a damaged bucket record's shared framing fault.
pub(crate) fn bucket_fault<E: Fault>(key: &str, fault: BucketFault) -> E {
    match fault {
        BucketFault::Empty => E::empty(key),
        BucketFault::TooLarge { bytes } => E::too_large(key, bytes),
        BucketFault::Magic => E::framing(key, FramingFault::Magic),
        BucketFault::Truncated => E::framing(key, FramingFault::Truncated),
        BucketFault::TooMany { entries, limit } => E::too_many(key, entries, limit),
        BucketFault::WrongBody { bytes, expected } => E::wrong_body(key, bytes, expected),
    }
}

/// The damage report for a scan error: a storage failure speaks with the storage's own words and
/// classification, any other with its own.
pub(crate) fn error_damage<E: Fault>(error: &E) -> Damage {
    if let Some(source) = error.storage_source() {
        return Damage::report(
            error.damage_key(),
            error.failure_id(),
            source.retry(),
            source.person_can_help(),
            source,
        );
    }
    Damage::report(
        error.damage_key(),
        error.failure_id(),
        error.retry(),
        error.person_can_help(),
        error,
    )
}

/// Scan `prefix` through `cache`, collecting each held failure and one over-cap refusal per
/// group whose summed entry count crosses its limit.
#[expect(
    clippy::too_many_arguments,
    reason = "one call carries the check, grouping and error mapping of a damage scan"
)]
pub(crate) fn damage_scan<G, C, D, R, E>(
    cache: &ScanCache<C, D>,
    storage: &dyn Storage,
    prefix: &str,
    check: impl Fn(&str, &[u8]) -> Result<C, D>,
    failed: impl Fn(&str, StorageError) -> D,
    group: impl Fn(&C) -> Option<(G, usize, usize)>,
    to_refusal: impl Fn(D) -> R,
    over_cap: impl Fn(&str, usize, usize) -> R,
    map_store: impl Fn(&str, StorageError) -> E,
) -> Result<Vec<R>, E>
where
    G: Ord,
    C: Clone,
    D: Clone,
{
    let mut totals: BTreeMap<G, (usize, bool)> = BTreeMap::new();
    let mut out = Vec::new();
    for (key, marked) in cache
        .scan(storage, prefix, check, failed)
        .map_err(|source| map_store(prefix, source))?
    {
        match marked {
            Err(fault) => out.push(to_refusal(fault)),
            Ok(checked) => {
                let Some((group, count, limit)) = group(&checked) else {
                    continue;
                };
                let total = totals.entry(group).or_insert((0, false));
                total.0 += count;
                if !total.1 && total.0 > limit {
                    total.1 = true;
                    out.push(over_cap(&key, total.0, limit));
                }
            }
        }
    }
    Ok(out)
}

type Checked<C, E> = Vec<(String, Result<C, E>)>;

/// How many record reads one state scan performs before yielding to the next call, and how many
/// bytes those reads may total. Previously checked records are revalidated in round-robin slices,
/// so a state poll's work stays bounded at the documented caps while changes made outside the
/// machine are still seen within ceil(records / [`SCAN_RECORD_BUDGET`]) state reads; a record the
/// cache has never checked is validated when its turn comes. The byte budget is checked after a
/// read, so the read that crosses it may be a whole record as large as the record bound.
const SCAN_RECORD_BUDGET: usize = 64;
const SCAN_BYTE_BUDGET: usize = 1024 * 1024;

struct ScanCacheState<C, E> {
    marks: BTreeMap<String, Result<C, E>>,
    /// One round-robin cursor per scanned prefix, so a family-wide scan and a peer's scan keep
    /// separate turns and neither moves the other's cursor.
    cursors: BTreeMap<String, String>,
    /// Keys changed through this store while a scan was reading, with the epoch of that change;
    /// dropped once no active scan predates it, so the map stays bounded by in-flight changes.
    changed: BTreeMap<String, u64>,
    epoch: u64,
    /// Start epochs of the scans reading right now.
    active: Vec<u64>,
}

enum Fresh<C, E> {
    Mark(Result<C, E>),
    Vanished,
}

/// Validation marks for one record-checking scan: a damaged record's report and a valid record's
/// checked value are kept until revalidated, deleted or changed through the store. A read failure
/// is reported and cached like any checked outcome until the record's next round-robin turn, so a
/// persistent failure stays on the trouble surface. One scan reads at most
/// [`SCAN_RECORD_BUDGET`] records and stops after the read that reaches [`SCAN_BYTE_BUDGET`]; each
/// scanned prefix keeps its own cursor, which advances whatever writes happen meanwhile, so no
/// listed key is left unchecked forever.
pub(crate) struct ScanCache<C, E> {
    state: Mutex<ScanCacheState<C, E>>,
}

impl<C: Clone, E: Clone> ScanCache<C, E> {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(ScanCacheState {
                marks: BTreeMap::new(),
                cursors: BTreeMap::new(),
                changed: BTreeMap::new(),
                epoch: 0,
                active: Vec::new(),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, ScanCacheState<C, E>> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The current change epoch, for a reader that validates a record outside [`Self::scan`].
    pub(crate) fn epoch(&self) -> u64 {
        self.lock().epoch
    }

    /// The cached outcome for `key`, if a scan or [`Self::publish`] checked it and it has not been
    /// invalidated since.
    pub(crate) fn cached(&self, key: &str) -> Option<Result<C, E>> {
        self.lock().marks.get(key).cloned()
    }

    /// Cache `result` for a record validated outside [`Self::scan`], when nothing changed and no
    /// scan was reading since `epoch` was taken; a concurrent scan's outcome wins.
    pub(crate) fn publish(&self, key: &str, result: Result<C, E>, epoch: u64) {
        let mut state = self.lock();
        if state.epoch == epoch && state.active.is_empty() {
            state.marks.insert(key.to_owned(), result);
        }
    }

    /// Forget a key this store just wrote or deleted; the next scan treats it as unchecked, and a
    /// scan reading right now does not cache its possibly stale outcome for it.
    pub(crate) fn invalidate(&self, key: &str) {
        let mut state = self.lock();
        state.epoch = state.epoch.wrapping_add(1);
        let epoch = state.epoch;
        state.marks.remove(key);
        if !state.active.is_empty() {
            state.changed.insert(key.to_owned(), epoch);
        }
    }

    /// List `prefix` in key order, validate a bounded round-robin slice of its records and answer
    /// every cached outcome for the prefix; a listing failure is propagated.
    pub(crate) fn scan(
        &self,
        storage: &dyn Storage,
        prefix: &str,
        check: impl Fn(&str, &[u8]) -> Result<C, E>,
        failed: impl Fn(&str, StorageError) -> E,
    ) -> Result<Checked<C, E>, StorageError> {
        let mut keys = storage.list(prefix)?;
        keys.sort_unstable();
        let (start, start_seq) = {
            let mut state = self.lock();
            // Drop marks and cursors under `prefix` whose record storage no longer lists, so a
            // deleted peer leaves nothing behind and the work is restricted to `prefix`.
            let stale_marks: Vec<String> = state
                .marks
                .range(prefix.to_owned()..)
                .take_while(|(key, _)| key.starts_with(prefix))
                .filter(|(key, _)| keys.binary_search(key).is_err())
                .map(|(key, _)| key.clone())
                .collect();
            for key in stale_marks {
                state.marks.remove(&key);
            }
            // Drop a cursor only when no listed record remains under its scope; a cursor whose
            // own record vanished marks the round-robin position among the records still there.
            let stale_cursors: Vec<String> = state
                .cursors
                .range(prefix.to_owned()..)
                .take_while(|(scoped, _)| scoped.starts_with(prefix))
                .filter(|(scoped, _)| {
                    let at = keys.partition_point(|key| key.as_str() < scoped.as_str());
                    !keys
                        .get(at)
                        .is_some_and(|key| key.starts_with(scoped.as_str()))
                })
                .map(|(scoped, _)| scoped.clone())
                .collect();
            for scoped in stale_cursors {
                state.cursors.remove(&scoped);
            }
            if keys.is_empty() {
                return Ok(Vec::new());
            }
            let start_seq = state.epoch;
            state.active.push(start_seq);
            prune_changed(&mut state);
            let start = match state.cursors.get(prefix) {
                Some(cursor) => {
                    keys.partition_point(|key| key.as_str() <= cursor.as_str()) % keys.len()
                }
                None => 0,
            };
            (start, start_seq)
        };
        let mut fresh: BTreeMap<String, Fresh<C, E>> = BTreeMap::new();
        let mut visited = 0usize;
        let mut bytes_read = 0usize;
        let mut last = None;
        for offset in 0..keys.len() {
            let key = &keys[(start + offset) % keys.len()];
            let outcome = match storage.read(key) {
                Ok(Some(value)) => {
                    bytes_read += value.len();
                    Fresh::Mark(check(key, &value))
                }
                Ok(None) => Fresh::Vanished,
                Err(source) => Fresh::Mark(Err(failed(key, source))),
            };
            visited += 1;
            fresh.insert(key.clone(), outcome);
            last = Some(key.clone());
            if visited >= SCAN_RECORD_BUDGET || bytes_read >= SCAN_BYTE_BUDGET {
                break;
            }
        }
        let mut state = self.lock();
        for (key, entry) in &fresh {
            match entry {
                Fresh::Mark(result) => {
                    // A change that landed while the scan was reading wins over what it saw.
                    let racy = state.changed.get(key).is_some_and(|seq| *seq > start_seq);
                    if !racy {
                        state.marks.insert(key.clone(), result.clone());
                    }
                }
                Fresh::Vanished => {
                    state.marks.remove(key);
                }
            }
        }
        if let Some(last) = last {
            state.cursors.insert(prefix.to_owned(), last);
        }
        if let Some(at) = state.active.iter().position(|&seq| seq == start_seq) {
            state.active.remove(at);
        }
        prune_changed(&mut state);
        let mut out = Vec::with_capacity(keys.len());
        for key in &keys {
            let picked = match fresh.get(key) {
                Some(Fresh::Mark(result)) => Some(result.clone()),
                Some(Fresh::Vanished) => None,
                None => state.marks.get(key).cloned(),
            };
            if let Some(mark) = picked {
                out.push((key.clone(), mark));
            }
        }
        Ok(out)
    }
}

/// Drop change markers no active scan predates; with no scan reading, no marker matters.
fn prune_changed<C, E>(state: &mut ScanCacheState<C, E>) {
    if state.active.is_empty() {
        state.changed.clear();
        return;
    }
    let oldest = state.active.iter().copied().min().unwrap_or(u64::MAX);
    state.changed.retain(|_, seq| *seq > oldest);
}

/// Why a bucket record is not one: shared by every counted fixed-width bucket family.
#[derive(Clone, Copy)]
pub(crate) enum BucketFault {
    Empty,
    TooLarge { bytes: u64 },
    Magic,
    Truncated,
    TooMany { entries: usize, limit: usize },
    WrongBody { bytes: usize, expected: usize },
}

/// A bucket record's bytes for `count` entries of `entry_bytes` each.
pub(crate) fn bucket_header(magic: &[u8], count: usize, entry_bytes: usize) -> Vec<u8> {
    let count = u32::try_from(count).expect("a bucket fits its count");
    let mut bytes = Vec::with_capacity(magic.len() + 1 + 4 + count as usize * entry_bytes);
    bytes.extend_from_slice(magic);
    bytes.push(1);
    bytes.extend_from_slice(&count.to_be_bytes());
    bytes
}

/// The entry body of a bucket record whose magic is `magic` and which holds at most `limit`
/// entries of `entry_bytes` each.
pub(crate) fn bucket_body<'a>(
    bytes: &'a [u8],
    magic: &[u8],
    entry_bytes: usize,
    limit: usize,
) -> Result<&'a [u8], BucketFault> {
    if bytes.len() > MAX_RECORD_VALUE_BYTES {
        return Err(BucketFault::TooLarge {
            bytes: bytes.len() as u64,
        });
    }
    if bytes.is_empty() {
        return Err(BucketFault::Empty);
    }
    let Some(rest) = bytes.strip_prefix(magic) else {
        return Err(BucketFault::Magic);
    };
    let Some((_, rest)) = rest.split_first() else {
        return Err(BucketFault::Truncated);
    };
    let Some((count_bytes, body)) = rest.split_first_chunk::<4>() else {
        return Err(BucketFault::Truncated);
    };
    let count = usize::try_from(u32::from_be_bytes(*count_bytes)).expect("a count fits a usize");
    if count > limit {
        return Err(BucketFault::TooMany {
            entries: count,
            limit,
        });
    }
    if body.len() != count * entry_bytes {
        return Err(BucketFault::WrongBody {
            bytes: body.len(),
            expected: count * entry_bytes,
        });
    }
    Ok(body)
}

/// One `[identifier 16][moment 8]` entry in a counted identifier bucket.
pub(crate) const ID_ENTRY_BYTES: usize = 16 + 8;

/// Why bytes are not a bucket of `[identifier 16][moment 8]` entries.
#[derive(Clone, Copy)]
pub(crate) enum IdBucketFault {
    Shape(BucketFault),
    Foreign,
    Duplicate,
}

/// Decode a bucket record of `[identifier 16][moment 8]` entries, checking that every
/// identifier belongs to `bucket` and appears once. Every fault is mapped into the caller's
/// error: `shape` sees the shared framing fault and `detail` names a foreign or repeated
/// identifier.
pub(crate) fn decode_id_bucket_with<E>(
    key: &str,
    bytes: &[u8],
    magic: &[u8],
    limit: usize,
    bucket: u8,
    shape: impl FnOnce(&str, BucketFault) -> E,
    detail: impl FnOnce(&str, &str) -> E,
) -> Result<Vec<([u8; 16], u64)>, E> {
    match decode_id_bucket(bytes, magic, limit, bucket) {
        Ok(raw) => Ok(raw),
        Err(IdBucketFault::Shape(fault)) => Err(shape(key, fault)),
        Err(IdBucketFault::Foreign) => Err(detail(
            key,
            "it holds an identifier that belongs to another bucket",
        )),
        Err(IdBucketFault::Duplicate) => Err(detail(key, "it repeats an identifier")),
    }
}

/// Decode a bucket record of `[identifier 16][moment 8]` entries, checking that every
/// identifier belongs to `bucket` and appears once.
pub(crate) fn decode_id_bucket(
    bytes: &[u8],
    magic: &[u8],
    limit: usize,
    bucket: u8,
) -> Result<Vec<([u8; 16], u64)>, IdBucketFault> {
    let body = bucket_body(bytes, magic, ID_ENTRY_BYTES, limit).map_err(IdBucketFault::Shape)?;
    let (chunks, _) = body.as_chunks::<ID_ENTRY_BYTES>();
    let mut seen = HashSet::with_capacity(chunks.len());
    let mut entries = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let id: [u8; 16] = chunk[..16]
            .try_into()
            .expect("an identifier is sixteen bytes");
        if keys::bucket(&id) != bucket {
            return Err(IdBucketFault::Foreign);
        }
        if !seen.insert(id) {
            return Err(IdBucketFault::Duplicate);
        }
        let at: [u8; 8] = chunk[16..].try_into().expect("a moment is eight bytes");
        entries.push((id, u64::from_be_bytes(at)));
    }
    Ok(entries)
}

/// Encode `entries` as a bucket record with `magic`.
pub(crate) fn encode_id_bucket(
    magic: &[u8],
    count: usize,
    entries: impl Iterator<Item = ([u8; 16], u64)>,
) -> Vec<u8> {
    let mut bytes = bucket_header(magic, count, ID_ENTRY_BYTES);
    for (id, at) in entries {
        bytes.extend_from_slice(&id);
        bytes.extend_from_slice(&at.to_be_bytes());
    }
    bytes
}

/// The recognised keys under `prefix` that belong to `peer`, in key order.
pub(crate) fn peer_keys<E>(
    storage: &dyn Storage,
    prefix: &str,
    owner: fn(&str) -> Option<PeerId>,
    peer: &PeerId,
    mut failed: impl FnMut(&str, StorageError) -> E,
) -> Result<Vec<String>, E> {
    let mut listed = storage
        .list(prefix)
        .map_err(|source| failed(prefix, source))?;
    listed.retain(|key| owner(key) == Some(*peer));
    listed.sort();
    Ok(listed)
}

/// Delete the recognised keys under `prefix` that belong to `peer` in key order, answering
/// whether any existed. A delete failure stops the sweep and names its key; `failed` maps it, and
/// `invalidated` drops any cached verdict for a key once deleted.
pub(crate) fn erase_peer_keys<E>(
    storage: &dyn Storage,
    prefix: &str,
    owner: fn(&str) -> Option<PeerId>,
    peer: &PeerId,
    mut failed: impl FnMut(&str, StorageError) -> E,
    mut invalidated: impl FnMut(&str),
) -> Result<bool, E> {
    let listed = peer_keys(storage, prefix, owner, peer, &mut failed)?;
    let any = !listed.is_empty();
    for key in listed {
        storage
            .delete(&key)
            .map_err(|source| failed(&key, source))?;
        invalidated(&key);
    }
    Ok(any)
}
