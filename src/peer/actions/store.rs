//! The durable action memory: per peer, sixty-four executed buckets and sixty-four unknown
//! buckets stored as records.
//!
//! An executed bucket is keyed `action/<peer>/x/<bucket>` and an unknown bucket
//! `action/<peer>/u/<bucket>`, where the bucket is `id[0] & 0x3f`. Each record is the magic
//! `mahbot-peer-executed` or `mahbot-peer-unknown`, the version placeholder byte (written one,
//! never read), an entry count in four big-endian bytes, then that many `[id 16][moment 8,
//! big-endian seconds]` entries. A bucket absent from storage is empty; a record whose magic,
//! length or entries do not match the shape, that repeats an identifier, or that holds an
//! identifier outside its bucket is damaged and is never rewritten. One peer's memory holds at
//! most [`MAX_EXECUTED`] executed identifiers and [`MAX_UNKNOWN`] unknown marks; a family whose
//! loaded count exceeds its cap is damaged. Each operation reads the family it needs, so a
//! damaged executed record blocks running actions for that peer while the unknown memory keeps
//! working, and a damaged unknown record blocks the unknown memory alone. A mutating operation
//! waits for another operation on the same peer and holds the storage's exclusive section; only
//! changed buckets are written and a bucket that becomes empty is deleted.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::Arc;

use crate::identity::PeerId;
use crate::peer::FramingFault;
use crate::peer::actions::{
    ACTION_MEMORY_RETENTION, ActionError, ActionId, ActionMalformed, ActionMark, MAX_EXECUTED,
    MAX_UNKNOWN, Remembered,
};
use crate::peer::forget::Epoch;
use crate::peer::keys;
use crate::peer::record::Timestamp;
use crate::peer::refusal::Refusal;
use crate::peer::storage::{MAX_RECORD_VALUE_BYTES, Storage};
use crate::peer::store::{self, Change, Damage, Fault, PeerLocks, PeerScope, ScanCache};
use crate::retry::Retry;

const EXECUTED_MAGIC: &[u8] = b"mahbot-peer-executed";
const UNKNOWN_MAGIC: &[u8] = b"mahbot-peer-unknown";

const COUNT_BYTES: usize = 4;
const ENTRY_BYTES: usize = store::ID_ENTRY_BYTES;
const BUCKET_COUNT: usize = keys::BUCKETS as usize;

// A full bucket record of either family fits one storage value.
const _: () = assert!(
    EXECUTED_MAGIC.len() + 1 + COUNT_BYTES + MAX_EXECUTED * ENTRY_BYTES <= MAX_RECORD_VALUE_BYTES
        && UNKNOWN_MAGIC.len() + 1 + COUNT_BYTES + MAX_UNKNOWN * ENTRY_BYTES
            <= MAX_RECORD_VALUE_BYTES,
    "a full bucket record fits one storage value"
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Family {
    Executed,
    Unknown,
}

impl Family {
    const fn magic(self) -> &'static [u8] {
        match self {
            Self::Executed => EXECUTED_MAGIC,
            Self::Unknown => UNKNOWN_MAGIC,
        }
    }

    const fn limit(self) -> usize {
        match self {
            Self::Executed => MAX_EXECUTED,
            Self::Unknown => MAX_UNKNOWN,
        }
    }

    fn key(self, peer: &PeerId, bucket: u8) -> String {
        match self {
            Self::Executed => keys::action_executed(peer, bucket),
            Self::Unknown => keys::action_unknown(peer, bucket),
        }
    }

    fn prefix(self, peer: &PeerId) -> String {
        match self {
            Self::Executed => keys::action_executed_prefix(peer),
            Self::Unknown => keys::action_unknown_prefix(peer),
        }
    }

    fn parse(self, key: &str) -> Option<(PeerId, u8)> {
        match self {
            Self::Executed => keys::parse_action_executed(key),
            Self::Unknown => keys::parse_action_unknown(key),
        }
    }
}

/// Identifiers with the moment each was recorded, indexed both by identifier and by moment.
#[derive(Clone, Default, PartialEq, Eq)]
struct Entries {
    by_id: HashMap<ActionId, Timestamp>,
    by_time: BTreeSet<(Timestamp, ActionId)>,
}

impl Entries {
    fn insert(&mut self, id: ActionId, at: Timestamp) {
        if self.by_id.contains_key(&id) {
            return;
        }
        self.by_id.insert(id, at);
        self.by_time.insert((at, id));
    }

    fn remove(&mut self, id: &ActionId) -> bool {
        let Some(at) = self.by_id.remove(id) else {
            return false;
        };
        self.by_time.remove(&(at, *id));
        true
    }

    fn contains(&self, id: &ActionId) -> bool {
        self.by_id.contains_key(id)
    }

    fn len(&self) -> usize {
        self.by_id.len()
    }

    fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    fn forget_before(&mut self, since: Timestamp) {
        self.drop_while(|at| at < since);
    }

    fn trim(&mut self, now: Timestamp) {
        self.drop_while(|at| at.plus(ACTION_MEMORY_RETENTION) <= now);
    }

    /// Remove oldest entries past `limit`, keeping `keep` even when a backwards clock sorts it oldest.
    fn drop_oldest(&mut self, limit: usize, keep: &ActionId) {
        while self.by_id.len() > limit {
            let Some(&(at, id)) = self.by_time.iter().find(|(_, id)| id != keep) else {
                break;
            };
            self.by_id.remove(&id);
            self.by_time.remove(&(at, id));
        }
    }

    fn drop_while(&mut self, mut expired: impl FnMut(Timestamp) -> bool) {
        while let Some(&(at, id)) = self.by_time.first() {
            if !expired(at) {
                break;
            }
            self.by_id.remove(&id);
            self.by_time.pop_first();
        }
    }

    fn iter(&self) -> impl Iterator<Item = (ActionId, Timestamp)> + '_ {
        self.by_time.iter().map(|&(at, id)| (id, at))
    }

    fn drop_view(&mut self, now: Timestamp, since: Option<Timestamp>) {
        if let Some(since) = since {
            self.forget_before(since);
        }
        self.trim(now);
    }

    fn visible_at(&self, id: &ActionId, now: Timestamp, since: Option<Timestamp>) -> bool {
        let Some(&at) = self.by_id.get(id) else {
            return false;
        };
        since.is_none_or(|since| at >= since) && at.plus(ACTION_MEMORY_RETENTION) > now
    }
}

/// One family's loaded buckets, by bucket index, with `None` for an absent record.
type Snapshot = [Option<Entries>; BUCKET_COUNT];

/// What an action-family state scan needs from one record: its peer, family and entry count.
type ActionCheck = Option<(PeerId, Family, usize)>;

struct FamilyState {
    entries: Entries,
    buckets: Snapshot,
}

pub(crate) struct ActionStore {
    storage: Arc<dyn Storage>,
    /// The peers whose memory a mutating operation holds this instant; a second operation waits.
    locks: PeerLocks,
    damage: ScanCache<ActionCheck, Damage>,
}

impl fmt::Debug for ActionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionStore").finish_non_exhaustive()
    }
}

impl ActionStore {
    /// Open the memories over `storage`; nothing is created and no path is kept.
    pub(crate) fn open(storage: Arc<dyn Storage>) -> Self {
        Self {
            locks: PeerLocks::new(Arc::clone(&storage)),
            storage,
            damage: ScanCache::new(),
        }
    }

    fn lock(&self, peer: &PeerId) -> Result<PeerScope<'_>, ActionError> {
        self.locks
            .lock(peer)
            .map_err(|source| ActionError::store(&keys::action_peer_prefix(peer), source))
    }

    /// Remember one identifier as executed; expired entries and those before `since` go first.
    /// Refused when a forget overtook `epoch`.
    pub(crate) fn remember(
        &self,
        id: ActionId,
        now: Timestamp,
        since: Option<Timestamp>,
        epoch: &Epoch,
    ) -> Result<Remembered, ActionError> {
        let peer = epoch.peer();
        let _held = self.lock(peer)?;
        if epoch.stale() {
            return Err(ActionError::Refused(Refusal::NotPaired));
        }
        // The cap and the retention window span all executed buckets, so a new identifier reads
        // the executed family; the unknown family is untouched.
        let mut state = self.load_family(peer, Family::Executed)?;
        state.entries.drop_view(now, since);
        let outcome = if state.entries.contains(&id) {
            Some(Remembered::Already)
        } else if state.entries.len() >= MAX_EXECUTED {
            Some(Remembered::Full)
        } else {
            state.entries.insert(id, now);
            None
        };
        let changes = plan_family(peer, Family::Executed, &state.entries, &state.buckets);
        let target = outcome
            .is_none()
            .then(|| Family::Executed.key(peer, keys::bucket(id.as_bytes())));
        if !changes.is_empty() {
            self.save(changes, target.as_deref())?;
        }
        Ok(outcome.unwrap_or(Remembered::Inserted))
    }

    /// Forget one executed identifier: the whole executed family is validated first, so a damaged or
    /// over-cap family refuses as for a remember, and only the bucket holding the identifier is
    /// rewritten; an absent identifier changes nothing else, but entries trimmed by retention or
    /// `since` in that bucket are persisted. A no-op when a forget overtook `epoch`.
    pub(crate) fn forget(
        &self,
        id: ActionId,
        now: Timestamp,
        since: Option<Timestamp>,
        epoch: &Epoch,
    ) -> Result<(), ActionError> {
        let peer = epoch.peer();
        let _held = self.lock(peer)?;
        if epoch.stale() {
            return Ok(());
        }
        let bucket = keys::bucket(id.as_bytes());
        let state = self.load_family(peer, Family::Executed)?;
        let Some(original) = &state.buckets[usize::from(bucket)] else {
            return Ok(());
        };
        let mut entries = original.clone();
        entries.drop_view(now, since);
        entries.remove(&id);
        if entries == *original {
            return Ok(());
        }
        let key = Family::Executed.key(peer, bucket);
        let value = if entries.is_empty() {
            None
        } else {
            Some(encode_bucket(Family::Executed.magic(), &entries))
        };
        self.save(vec![Change { key, value }], None)
    }

    /// Mark one identifier unknown; an existing mark keeps its first moment. No-op when a forget
    /// overtook `epoch`.
    pub(crate) fn mark_unknown(
        &self,
        id: ActionId,
        now: Timestamp,
        since: Option<Timestamp>,
        epoch: &Epoch,
    ) -> Result<(), ActionError> {
        let peer = epoch.peer();
        let _held = self.lock(peer)?;
        if epoch.stale() {
            return Ok(());
        }
        let mut state = self.load_family(peer, Family::Unknown)?;
        state.entries.drop_view(now, since);
        let inserted = !state.entries.contains(&id);
        if inserted {
            state.entries.insert(id, now);
            state.entries.drop_oldest(MAX_UNKNOWN, &id);
        }
        let changes = plan_family(peer, Family::Unknown, &state.entries, &state.buckets);
        if changes.is_empty() {
            return Ok(());
        }
        let target = inserted.then(|| Family::Unknown.key(peer, keys::bucket(id.as_bytes())));
        self.save(changes, target.as_deref())
    }

    pub(crate) fn is_unknown(
        &self,
        peer: &PeerId,
        id: ActionId,
        now: Timestamp,
        since: Option<Timestamp>,
    ) -> Result<bool, ActionError> {
        // The whole unknown family must be sound before a mark is answered, so a damaged bucket
        // elsewhere or a family over its cap refuses instead of pretending the mark is absent.
        let state = self.load_family(peer, Family::Unknown)?;
        Ok(state.entries.visible_at(&id, now, since))
    }

    pub(crate) fn unknown(
        &self,
        peer: &PeerId,
        now: Timestamp,
        since: Option<Timestamp>,
    ) -> Result<Vec<ActionMark>, ActionError> {
        let mut state = self.load_family(peer, Family::Unknown)?;
        state.entries.drop_view(now, since);
        Ok(state
            .entries
            .iter()
            .map(|(id, at)| ActionMark { id, at })
            .collect())
    }

    /// Erase every recognised action-memory record of `peer`: its executed and unknown buckets.
    /// Answers whether any recognised key existed; a failed delete leaves the remaining keys for a
    /// retry.
    pub(crate) fn erase_peer(&self, peer: &PeerId) -> Result<bool, ActionError> {
        let _held = self.lock(peer)?;
        crate::peer::store::erase_peer_keys(
            self.storage.as_ref(),
            &keys::action_peer_prefix(peer),
            keys::action_peer,
            peer,
            |key, source| ActionError::Store {
                key: key.to_owned(),
                source,
            },
            |key| self.damage.invalidate(key),
        )
    }

    /// Drop entries before `since` and expired entries, persisting every changed bucket. The two
    /// families are independent: a damaged executed record still lets the unknown memory trim,
    /// and a damaged unknown record still lets the executed memory trim. A failure that is not a
    /// peer's own damaged record is returned in preference to one.
    /// As `sweep`, no-op when a forget overtook `epoch`.
    pub(crate) fn sweep(
        &self,
        now: Timestamp,
        since: Timestamp,
        epoch: &Epoch,
    ) -> Result<(), ActionError> {
        let peer = epoch.peer();
        let _held = self.lock(peer)?;
        if epoch.stale() {
            return Ok(());
        }
        let mut changes = Vec::new();
        let mut executed_failure = None;
        match self.load_family(peer, Family::Executed) {
            Ok(mut executed) => {
                executed.entries.drop_view(now, Some(since));
                changes.extend(plan_family(
                    peer,
                    Family::Executed,
                    &executed.entries,
                    &executed.buckets,
                ));
            }
            Err(error) => executed_failure = Some(error),
        }
        let mut unknown_failure = None;
        match self.load_family(peer, Family::Unknown) {
            Ok(mut unknown) => {
                unknown.entries.drop_view(now, Some(since));
                changes.extend(plan_family(
                    peer,
                    Family::Unknown,
                    &unknown.entries,
                    &unknown.buckets,
                ));
            }
            Err(error) => unknown_failure = Some(error),
        }
        if !changes.is_empty() {
            self.save(changes, None)?;
        }
        let failure = match (executed_failure, unknown_failure) {
            (Some(first), Some(second)) => {
                if first.is_peer_damage() && !second.is_peer_damage() {
                    Some(second)
                } else {
                    Some(first)
                }
            }
            (first, second) => first.or(second),
        };
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// One damage report per damaged action-memory record, naming its key; never rewrites one. Keys
    /// that do not parse as an action-memory record are not validated here (the machine's
    /// unknown-key scan reports them); a failed read of any listed key is reported as a store
    /// failure naming that key.
    pub(crate) fn damage(&self) -> Result<Vec<Damage>, ActionError> {
        self.damage_scan(keys::action_prefix())
    }

    /// One damage report per damaged action-memory record belonging to `peer`, naming its key;
    /// never rewrites one. Keys that do not parse are not validated here and belong to the
    /// machine's scans, though a store failure reading one is reported under its key before the
    /// caller keeps only keys naming `peer`.
    pub(crate) fn damage_for(&self, peer: &PeerId) -> Result<Vec<Damage>, ActionError> {
        self.damage_scan(&keys::action_peer_prefix(peer))
    }

    #[expect(
        clippy::result_large_err,
        reason = "ActionError carries a record key, refusal and storage source"
    )]
    fn damage_scan(&self, prefix: &str) -> Result<Vec<Damage>, ActionError> {
        store::damage_scan(
            &self.damage,
            &*self.storage,
            prefix,
            |key, bytes| record_count(key, bytes).map_err(|error| store::error_damage(&error)),
            |key, source| store::error_damage(&ActionError::store(key, source)),
            |checked| checked.map(|(peer, family, count)| ((peer, family), count, family.limit())),
            |damage| damage,
            |key, entries, limit| {
                store::error_damage(&malformed(key, ActionMalformed::TooMany { entries, limit }))
            },
            ActionError::store,
        )
    }

    fn load_family(&self, peer: &PeerId, family: Family) -> Result<FamilyState, ActionError> {
        let prefix = family.prefix(peer);
        let mut keys = self
            .storage
            .list(&prefix)
            .map_err(|source| ActionError::Store {
                key: prefix.clone(),
                source,
            })?;
        keys.sort();
        let mut buckets: Snapshot = std::array::from_fn(|_| None);
        let mut entries = Entries::default();
        for key in keys {
            let Some((owner, bucket)) = family.parse(&key) else {
                continue;
            };
            if owner != *peer {
                continue;
            }
            let Some(bytes) = self
                .storage
                .read(&key)
                .map_err(|source| ActionError::Store {
                    key: key.clone(),
                    source,
                })?
            else {
                continue;
            };
            let decoded = decode_bucket(&key, &bytes, family, bucket)?;
            for (id, at) in decoded.iter() {
                entries.insert(id, at);
            }
            if entries.len() > family.limit() {
                return Err(malformed(
                    &key,
                    ActionMalformed::TooMany {
                        entries: entries.len(),
                        limit: family.limit(),
                    },
                ));
            }
            buckets[usize::from(bucket)] = Some(decoded);
        }
        Ok(FamilyState { entries, buckets })
    }

    /// Persist the changed buckets, writing `last` last when named so an action's own insertion
    /// is the final unconfirmed step.
    fn save(&self, changes: Vec<Change>, last: Option<&str>) -> Result<(), ActionError> {
        store::write_changes(
            &*self.storage,
            changes,
            last,
            |key| self.damage.invalidate(key),
            |key, source| ActionError::Store {
                key: key.to_owned(),
                source,
            },
        )
    }
}

fn plan_family(peer: &PeerId, family: Family, entries: &Entries, loaded: &Snapshot) -> Vec<Change> {
    let buckets = partition(entries);
    let mut changes = Vec::new();
    for (bucket, final_entries) in buckets.iter().enumerate() {
        let unchanged = match &loaded[bucket] {
            Some(previous) => previous == final_entries,
            None => final_entries.is_empty(),
        };
        if unchanged {
            continue;
        }
        let key = family.key(peer, u8::try_from(bucket).expect("a bucket fits a byte"));
        let value = if final_entries.is_empty() {
            None
        } else {
            Some(encode_bucket(family.magic(), final_entries))
        };
        changes.push(Change { key, value });
    }
    changes
}

fn partition(entries: &Entries) -> [Entries; BUCKET_COUNT] {
    let mut buckets: [Entries; BUCKET_COUNT] = std::array::from_fn(|_| Entries::default());
    for (id, at) in entries.iter() {
        buckets[usize::from(keys::bucket(id.as_bytes()))].insert(id, at);
    }
    buckets
}

fn decode_bucket(
    key: &str,
    bytes: &[u8],
    family: Family,
    bucket: u8,
) -> Result<Entries, ActionError> {
    let raw = store::decode_id_bucket_with(
        key,
        bytes,
        family.magic(),
        family.limit(),
        bucket,
        store::bucket_fault::<ActionError>,
        ActionError::malformed_detail,
    )?;
    let mut entries = Entries::default();
    for (id_bytes, at) in raw {
        entries.insert(
            ActionId::from_bytes(id_bytes),
            Timestamp::from_unix_seconds(at),
        );
    }
    Ok(entries)
}

fn encode_bucket(magic: &[u8], entries: &Entries) -> Vec<u8> {
    store::encode_id_bucket(
        magic,
        entries.len(),
        entries
            .iter()
            .map(|(id, at)| (*id.as_bytes(), at.unix_seconds())),
    )
}

/// Validate one action-memory record by its key; keys of another family are not this scan's.
/// Returns the record's peer, family and identifier count.
fn record_count(key: &str, bytes: &[u8]) -> Result<ActionCheck, ActionError> {
    if let Some((peer, bucket)) = keys::parse_action_executed(key) {
        let entries = decode_bucket(key, bytes, Family::Executed, bucket)?;
        Ok(Some((peer, Family::Executed, entries.len())))
    } else if let Some((peer, bucket)) = keys::parse_action_unknown(key) {
        let entries = decode_bucket(key, bytes, Family::Unknown, bucket)?;
        Ok(Some((peer, Family::Unknown, entries.len())))
    } else {
        Ok(None)
    }
}

/// A bucket record's bytes, for the rig planting an action memory: `(identifier, moment)`.
#[cfg_attr(not(feature = "internals"), allow(dead_code))]
pub(crate) fn codec_bucket(unknown: bool, entries: &[([u8; 16], u64)]) -> Vec<u8> {
    let mut set = Entries::default();
    for &(id, at) in entries {
        set.insert(ActionId::from_bytes(id), Timestamp::from_unix_seconds(at));
    }
    encode_bucket(
        if unknown {
            UNKNOWN_MAGIC
        } else {
            EXECUTED_MAGIC
        },
        &set,
    )
}

fn malformed(key: &str, reason: ActionMalformed) -> ActionError {
    ActionError::Malformed {
        key: key.to_owned(),
        reason,
    }
}

impl store::Fault for ActionError {
    fn empty(key: &str) -> Self {
        malformed(key, ActionMalformed::Empty)
    }

    fn too_large(key: &str, bytes: u64) -> Self {
        malformed(key, ActionMalformed::TooLarge { bytes })
    }

    fn framing(key: &str, fault: FramingFault) -> Self {
        malformed(key, ActionMalformed::Framing(fault))
    }

    fn too_many(key: &str, entries: usize, limit: usize) -> Self {
        malformed(key, ActionMalformed::TooMany { entries, limit })
    }

    fn wrong_body(key: &str, bytes: usize, expected: usize) -> Self {
        store::Fault::malformed_detail(
            key,
            &format!("its body is {bytes} bytes where its count names {expected}"),
        )
    }

    fn store(key: &str, source: crate::peer::storage::StorageError) -> Self {
        ActionError::Store {
            key: key.to_owned(),
            source,
        }
    }

    fn retry(&self) -> Retry {
        ActionError::retry(self)
    }

    fn person_can_help(&self) -> bool {
        ActionError::person_can_help(self)
    }

    fn failure_id(&self) -> crate::peer::refusal::FailureId {
        crate::peer::refusal::action_failure_id(self)
    }

    fn storage_source(&self) -> Option<&crate::peer::storage::StorageError> {
        ActionError::storage_source(self)
    }

    fn damage_key(&self) -> String {
        match self {
            Self::Malformed { key, .. } | Self::Store { key, .. } => key.clone(),
            _ => String::new(),
        }
    }
}
