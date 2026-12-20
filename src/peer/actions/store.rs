//! The durable action memory: one append-only journal per peer under `actions/`, named
//! `<64 hex>.actions`.
//!
//! `mahbot-peer-actions`, one version byte, an eight-byte generation, then
//! `[tag][len u16 big-endian][body]` records: `0x01` an executed identifier and `0x02` an unknown
//! mark, each a field list of `0x01` the identifier (16 bytes) and `0x02` the moment (8, seconds),
//! `0x03` a released identifier, and `0x04` a cut dropping every entry before a moment. Appending
//! one record is the per-action write; the file is rewritten to its live entries only when a
//! record would cross [`MAX_ACTIONS_BYTES`], and that rewrite bumps the generation so another
//! reader tells a rewrite from an append. One peer's memory holds at most [`MAX_EXECUTED`] executed
//! identifiers and [`MAX_UNKNOWN`] unknown marks, and a trailing incomplete record is a torn
//! append that the next write cuts. At most [`MAX_CACHED_MEMORIES`] peers' memories stay decoded
//! in process. Any other version or an unknown tag is refused, and one lock file per peer is held
//! over the read-modify-append.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::identity::PeerId;
use crate::peer::FramingFault;
use crate::peer::actions::{
    ACTION_ID_BYTES, ACTION_MEMORY_RETENTION, ActionError, ActionId, ActionMalformed, ActionMark,
    MAX_ACTIONS_BYTES, MAX_EXECUTED, MAX_UNKNOWN, Remembered,
};
use crate::peer::record::Timestamp;
use crate::peer::store::{self, Fault};
use crate::peer::tlv;
use crate::private::{self, PrivateFileError};

const DIR: &str = "actions";

const EXTENSION: &str = "actions";

const MAGIC: &[u8] = b"mahbot-peer-actions";

const VERSION: u8 = 2;

const GENERATION_BYTES: usize = 8;

const HEADER_LEN: usize = MAGIC.len() + 1 + GENERATION_BYTES;

const ID_FIELD_BYTES: usize = tlv::HEADER_BYTES + ACTION_ID_BYTES;

const AT_FIELD_BYTES: usize = tlv::HEADER_BYTES + 8;

const ENTRY_BODY_BYTES: usize = ID_FIELD_BYTES + AT_FIELD_BYTES;

const ENTRY_RECORD_BYTES: u64 = (tlv::HEADER_BYTES + ENTRY_BODY_BYTES) as u64;

const CUT_RECORD_BYTES: u64 = (tlv::HEADER_BYTES + 8) as u64;

/// How many peers' memories this process keeps decoded at once; a further peer rereads its
/// journal on the next touch, so resident memory stays bounded however many peers are paired.
const MAX_CACHED_MEMORIES: usize = 4;

// A full snapshot plus the largest append (a cut and one entry) fits the byte ceiling, so the
// byte ceiling can never fire before the count ceilings.
const _: () = assert!(
    MAX_ACTIONS_BYTES
        >= HEADER_LEN as u64
            + (MAX_EXECUTED as u64 + MAX_UNKNOWN as u64) * ENTRY_RECORD_BYTES
            + ENTRY_RECORD_BYTES
            + CUT_RECORD_BYTES,
    "the byte ceiling would fire before the count ceilings"
);

mod tag {
    pub const EXECUTED: u8 = 0x01;
    pub const UNKNOWN: u8 = 0x02;
    pub const RELEASED: u8 = 0x03;
    pub const CUT: u8 = 0x04;
}

mod entry_tag {
    pub const ID: u8 = 0x01;
    pub const AT: u8 = 0x02;
}

/// Identifiers with the moment each was recorded, indexed both by identifier and by moment.
#[derive(Default)]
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

    fn mark(&mut self, id: ActionId, at: Timestamp) {
        match self.by_id.insert(id, at) {
            Some(previous) if previous != at => {
                self.by_time.remove(&(previous, id));
                self.by_time.insert((at, id));
            }
            Some(_) => {}
            None => {
                self.by_time.insert((at, id));
            }
        }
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

    fn forget_before(&mut self, since: Timestamp) -> bool {
        self.drop_while(|at| at < since)
    }

    fn trim(&mut self, now: Timestamp) -> bool {
        self.drop_while(|at| at.plus(ACTION_MEMORY_RETENTION) <= now)
    }

    fn drop_oldest(&mut self, limit: usize) {
        while self.by_id.len() > limit {
            let Some((_, id)) = self.by_time.pop_first() else {
                break;
            };
            self.by_id.remove(&id);
        }
    }

    fn drop_while(&mut self, mut expired: impl FnMut(Timestamp) -> bool) -> bool {
        let mut dropped = false;
        while let Some(&(at, id)) = self.by_time.first() {
            if !expired(at) {
                break;
            }
            self.by_id.remove(&id);
            self.by_time.pop_first();
            dropped = true;
        }
        dropped
    }

    fn iter(&self) -> impl Iterator<Item = (ActionId, Timestamp)> + '_ {
        self.by_time.iter().map(|&(at, id)| (id, at))
    }
}

#[derive(Default)]
struct Memory {
    executed: Entries,
    unknown: Entries,
}

impl Memory {
    fn forget_before(&mut self, since: Option<Timestamp>) -> bool {
        let Some(since) = since else {
            return false;
        };
        self.executed.forget_before(since) | self.unknown.forget_before(since)
    }

    fn trim(&mut self, now: Timestamp) -> bool {
        self.executed.trim(now) | self.unknown.trim(now)
    }
}

/// One peer's memory as this process last saw it, and the file position it consumed.
#[derive(Default)]
struct Cached {
    memory: Memory,
    generation: Option<u64>,
    offset: u64,
    /// The eight bytes before `offset`, so a delete-and-recreate is not mistaken for a
    /// continuation of the same journal.
    boundary: [u8; 8],
    /// The greatest cut already recorded in the file; a later write appends a cut only past it.
    cutoff: Option<Timestamp>,
    /// Entries dropped from the in-memory view that the file still holds; a sweep records them
    /// as a cut even when the view already looks trimmed.
    trimmed: bool,
    /// The last touch, for evicting the least recently used memory.
    seen: u64,
}

impl Cached {
    fn reset(&mut self) {
        let seen = self.seen;
        *self = Self {
            seen,
            ..Self::default()
        };
    }

    fn drop_stale(&mut self, now: Timestamp, since: Option<Timestamp>) {
        self.trimmed |= self.memory.forget_before(since) | self.memory.trim(now);
    }
}

#[derive(Default)]
struct Memories {
    by_peer: BTreeMap<PeerId, Cached>,
    clock: u64,
}

pub(crate) struct ActionStore {
    files: Arc<store::Files>,
    memories: Mutex<Memories>,
}

impl fmt::Debug for ActionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionStore")
            .field("dir", &self.files.dir())
            .finish_non_exhaustive()
    }
}

impl ActionStore {
    /// Open the memories under `root`, creating `actions/` on the first start.
    pub(crate) fn open(root: &Path) -> Result<Self, ActionError> {
        Ok(Self {
            files: Arc::new(store::Files::open(root, DIR).map_err(fault)?),
            memories: Mutex::new(Memories::default()),
        })
    }

    /// Remember one identifier as executed; expired entries and those before `since` go first.
    pub(crate) fn remember(
        &self,
        peer: &PeerId,
        id: ActionId,
        now: Timestamp,
        since: Option<Timestamp>,
    ) -> Result<Remembered, ActionError> {
        let _held = self.lock(peer)?;
        let mut memories = self.memories();
        let cached = self.recall(&mut memories, peer, now, since)?;
        if cached.memory.executed.contains(&id) {
            return Ok(Remembered::Already);
        }
        if cached.memory.executed.len() >= MAX_EXECUTED {
            return Ok(Remembered::Full);
        }
        cached.memory.executed.insert(id, now);
        let mut records = Vec::new();
        if cached.trimmed {
            cached.cutoff = advance_cutoff(&mut records, cached.cutoff, cutoff_for(now, since));
        }
        put_record(&mut records, tag::EXECUTED, &entry_body(id, now));
        self.commit_kept(peer, cached, &records)?;
        Ok(Remembered::Inserted)
    }

    /// Forget one executed identifier; an absent identifier itself writes no record.
    pub(crate) fn forget(
        &self,
        peer: &PeerId,
        id: ActionId,
        now: Timestamp,
        since: Option<Timestamp>,
    ) -> Result<(), ActionError> {
        let _held = self.lock(peer)?;
        let mut memories = self.memories();
        let cached = self.recall(&mut memories, peer, now, since)?;
        let removed = cached.memory.executed.remove(&id);
        let mut records = Vec::new();
        if cached.trimmed {
            cached.cutoff = advance_cutoff(&mut records, cached.cutoff, cutoff_for(now, since));
        }
        if removed {
            put_record(&mut records, tag::RELEASED, id.as_bytes());
        }
        if records.is_empty() {
            // A persisted cut already covers anything dropped from the view.
            cached.trimmed = false;
            return Ok(());
        }
        self.commit_kept(peer, cached, &records)
    }

    /// Mark one identifier unknown; an existing mark keeps its first moment.
    pub(crate) fn mark_unknown(
        &self,
        peer: &PeerId,
        id: ActionId,
        now: Timestamp,
        since: Option<Timestamp>,
    ) -> Result<(), ActionError> {
        let _held = self.lock(peer)?;
        let mut memories = self.memories();
        let cached = self.recall(&mut memories, peer, now, since)?;
        if cached.memory.unknown.contains(&id) {
            return Ok(());
        }
        cached.memory.unknown.insert(id, now);
        cached.memory.unknown.drop_oldest(MAX_UNKNOWN);
        let mut records = Vec::new();
        if cached.trimmed {
            cached.cutoff = advance_cutoff(&mut records, cached.cutoff, cutoff_for(now, since));
        }
        put_record(&mut records, tag::UNKNOWN, &entry_body(id, now));
        self.commit_kept(peer, cached, &records)
    }

    pub(crate) fn is_unknown(
        &self,
        peer: &PeerId,
        id: ActionId,
        now: Timestamp,
        since: Option<Timestamp>,
    ) -> Result<bool, ActionError> {
        let mut memories = self.memories();
        let cached = self.recall(&mut memories, peer, now, since)?;
        Ok(cached.memory.unknown.contains(&id))
    }

    pub(crate) fn unknown(
        &self,
        peer: &PeerId,
        now: Timestamp,
        since: Option<Timestamp>,
    ) -> Result<Vec<ActionMark>, ActionError> {
        let mut memories = self.memories();
        let cached = self.recall(&mut memories, peer, now, since)?;
        Ok(cached
            .memory
            .unknown
            .iter()
            .map(|(id, at)| ActionMark { id, at })
            .collect())
    }

    /// Drop entries before `since` and expired entries; nothing to drop means neither lock nor
    /// append. A view already trimmed by a read still records its cut, so the journal is marked
    /// on the sweep rather than waiting for another touch.
    pub(crate) fn sweep(
        &self,
        peer: &PeerId,
        now: Timestamp,
        since: Timestamp,
    ) -> Result<(), ActionError> {
        {
            let mut memories = self.memories();
            let cached = self.recall(&mut memories, peer, now, Some(since))?;
            if !cached.trimmed {
                return Ok(());
            }
        }
        let _held = self.lock(peer)?;
        let mut memories = self.memories();
        let cached = self.recall(&mut memories, peer, now, Some(since))?;
        if !cached.trimmed {
            return Ok(());
        }
        let mut records = Vec::new();
        let cutoff = advance_cutoff(&mut records, cached.cutoff, cutoff_for(now, Some(since)));
        if records.is_empty() {
            // A persisted cut already covers everything dropped from the view.
            cached.trimmed = false;
            return Ok(());
        }
        cached.cutoff = cutoff;
        self.commit_kept(peer, cached, &records)
    }

    /// The peer's memory, refreshed from its journal and trimmed of entries stale at `now` and
    /// before `since`.
    fn recall<'a>(
        &self,
        memories: &'a mut Memories,
        peer: &PeerId,
        now: Timestamp,
        since: Option<Timestamp>,
    ) -> Result<&'a mut Cached, ActionError> {
        let cached = slot(memories, peer);
        self.refresh(peer, cached)?;
        cached.drop_stale(now, since);
        Ok(cached)
    }

    fn memories(&self) -> MutexGuard<'_, Memories> {
        self.memories
            .lock()
            .expect("the action memories are not poisoned")
    }

    fn lock(&self, peer: &PeerId) -> Result<store::Held<'_>, ActionError> {
        self.files.lock(peer).map_err(fault)
    }

    /// Read the header and any records appended since the last look; a rewritten file is read
    /// whole again, and a trailing incomplete record is a torn append left for the next writer.
    fn refresh(&self, peer: &PeerId, cached: &mut Cached) -> Result<(), ActionError> {
        let path = self.files.path(peer);
        let Some(mut file) =
            private::open_private(&path).map_err(|error| file_fault(&path, error))?
        else {
            cached.reset();
            return Ok(());
        };
        let len = file
            .metadata()
            .map_err(|source| io_fault(&path, source))?
            .len();
        if len > MAX_ACTIONS_BYTES {
            return Err(malformed_at(
                &path,
                ActionMalformed::TooLarge { bytes: len },
            ));
        }
        if len == 0 {
            return Err(malformed_at(&path, ActionMalformed::Empty));
        }
        let head_len =
            usize::try_from(len.min(HEADER_LEN as u64)).expect("a header is a small length");
        let mut head = vec![0u8; head_len];
        file.read_exact(&mut head)
            .map_err(|source| io_fault(&path, source))?;
        let generation = header(&head).map_err(|reason| malformed_at(&path, reason))?;
        if cached.generation == Some(generation)
            && cached.offset <= len
            && boundary(&mut file, &path, cached.offset)? == cached.boundary
        {
            let remaining = MAX_ACTIONS_BYTES - cached.offset;
            file.seek(SeekFrom::Start(cached.offset))
                .map_err(|source| io_fault(&path, source))?;
            let mut delta = Vec::new();
            (&mut file)
                .take(remaining + 1)
                .read_to_end(&mut delta)
                .map_err(|source| io_fault(&path, source))?;
            if delta.len() as u64 > remaining {
                return Err(malformed_at(
                    &path,
                    ActionMalformed::TooLarge {
                        bytes: cached.offset + delta.len() as u64,
                    },
                ));
            }
            let mut cutoff = cached.cutoff;
            let consumed = match apply_records(&mut cached.memory, &mut cutoff, &delta) {
                Ok(consumed) => consumed,
                Err(reason) => {
                    cached.reset();
                    return Err(malformed_at(&path, reason));
                }
            };
            cached.offset += consumed as u64;
            cached.cutoff = cutoff;
            cached.boundary = boundary(&mut file, &path, cached.offset)?;
            return Ok(());
        }
        let remaining = MAX_ACTIONS_BYTES - HEADER_LEN as u64;
        file.seek(SeekFrom::Start(HEADER_LEN as u64))
            .map_err(|source| io_fault(&path, source))?;
        let mut bytes = Vec::new();
        (&mut file)
            .take(remaining + 1)
            .read_to_end(&mut bytes)
            .map_err(|source| io_fault(&path, source))?;
        if bytes.len() as u64 > remaining {
            return Err(malformed_at(
                &path,
                ActionMalformed::TooLarge {
                    bytes: HEADER_LEN as u64 + bytes.len() as u64,
                },
            ));
        }
        let mut memory = Memory::default();
        let mut cutoff = None;
        let consumed = apply_records(&mut memory, &mut cutoff, &bytes)
            .map_err(|reason| malformed_at(&path, reason))?;
        let offset = HEADER_LEN as u64 + consumed as u64;
        let seen = cached.seen;
        *cached = Cached {
            memory,
            generation: Some(generation),
            offset,
            boundary: boundary(&mut file, &path, offset)?,
            cutoff,
            trimmed: false,
            seen,
        };
        Ok(())
    }

    /// Commit `records`, discarding the cached view when the write fails so the next look
    /// reloads what is on disk.
    fn commit_kept(
        &self,
        peer: &PeerId,
        cached: &mut Cached,
        records: &[u8],
    ) -> Result<(), ActionError> {
        match self.commit(peer, cached, records) {
            Ok(()) => {
                cached.trimmed = false;
                Ok(())
            }
            Err(error) => {
                cached.reset();
                Err(error)
            }
        }
    }

    /// Append `records`, or rewrite the live memory when the append would cross the ceiling.
    fn commit(
        &self,
        peer: &PeerId,
        cached: &mut Cached,
        records: &[u8],
    ) -> Result<(), ActionError> {
        let path = self.files.path(peer);
        let Some(generation) = cached.generation else {
            return self.rewrite(peer, cached, 1);
        };
        let Some(mut file) =
            private::repair_private(&path).map_err(|error| file_fault(&path, error))?
        else {
            return self.rewrite(peer, cached, generation.wrapping_add(1));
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
                    "the action memory shrank while it was open",
                ),
            ));
        }
        if len > cached.offset {
            file.set_len(cached.offset)
                .map_err(|source| io_fault(&path, source))?;
        }
        if cached.offset + records.len() as u64 > MAX_ACTIONS_BYTES {
            drop(file);
            return self.rewrite(peer, cached, generation.wrapping_add(1));
        }
        file.seek(SeekFrom::Start(cached.offset))
            .map_err(|source| io_fault(&path, source))?;
        file.write_all(records)
            .map_err(|source| io_fault(&path, source))?;
        file.sync_all().map_err(|source| io_fault(&path, source))?;
        cached.offset += records.len() as u64;
        cached.boundary = last_eight(records);
        Ok(())
    }

    /// Rewrite the live memory as one snapshot with the next generation.
    fn rewrite(
        &self,
        peer: &PeerId,
        cached: &mut Cached,
        generation: u64,
    ) -> Result<(), ActionError> {
        let snapshot = encode(&cached.memory, generation, cached.cutoff);
        self.files.publish(peer, &snapshot).map_err(fault)?;
        cached.generation = Some(generation);
        cached.offset = snapshot.len() as u64;
        cached.boundary = last_eight(&snapshot);
        Ok(())
    }
}

/// The least recently used memory is evicted before a further peer is added.
fn slot<'a>(memories: &'a mut Memories, peer: &PeerId) -> &'a mut Cached {
    memories.clock = memories.clock.wrapping_add(1);
    let seen = memories.clock;
    if !memories.by_peer.contains_key(peer)
        && memories.by_peer.len() >= MAX_CACHED_MEMORIES
        && let Some(oldest) = memories
            .by_peer
            .iter()
            .min_by_key(|(_, cached)| cached.seen)
            .map(|(oldest, _)| *oldest)
    {
        memories.by_peer.remove(&oldest);
    }
    let cached = memories.by_peer.entry(*peer).or_default();
    cached.seen = seen;
    cached
}

/// The eight bytes before `at`, or zeros when the file is shorter than that.
fn boundary(file: &mut File, path: &Path, at: u64) -> Result<[u8; 8], ActionError> {
    let mut bytes = [0u8; 8];
    if at >= 8 {
        file.seek(SeekFrom::Start(at - 8))
            .map_err(|source| io_fault(path, source))?;
        file.read_exact(&mut bytes)
            .map_err(|source| io_fault(path, source))?;
    }
    Ok(bytes)
}

fn last_eight(bytes: &[u8]) -> [u8; 8] {
    bytes[bytes.len() - 8..]
        .try_into()
        .expect("a record or snapshot is at least eight bytes")
}

fn header(bytes: &[u8]) -> Result<u64, ActionMalformed> {
    if bytes.is_empty() {
        return Err(ActionMalformed::Empty);
    }
    let rest = bytes
        .strip_prefix(MAGIC)
        .ok_or(framing(FramingFault::Magic))?;
    let (&version, rest) = rest.split_first().ok_or(framing(FramingFault::Truncated))?;
    if version != VERSION {
        return Err(framing(FramingFault::Version {
            found: version,
            spoken: VERSION,
        }));
    }
    let generation = rest
        .get(..GENERATION_BYTES)
        .ok_or(framing(FramingFault::Truncated))?;
    Ok(u64::from_be_bytes(
        generation.try_into().expect("a generation is eight bytes"),
    ))
}

fn apply_records(
    memory: &mut Memory,
    cutoff: &mut Option<Timestamp>,
    bytes: &[u8],
) -> Result<usize, ActionMalformed> {
    let mut offset = 0;
    while offset < bytes.len() {
        let Some((tag, body, used)) = next_field(&bytes[offset..]) else {
            break;
        };
        match tag {
            tag::EXECUTED => {
                let (id, at) = read_entry(body)?;
                if !memory.executed.contains(&id) && memory.executed.len() >= MAX_EXECUTED {
                    return Err(ActionMalformed::TooMany {
                        entries: memory.executed.len() + 1,
                        limit: MAX_EXECUTED,
                    });
                }
                memory.executed.insert(id, at);
            }
            tag::UNKNOWN => {
                let (id, at) = read_entry(body)?;
                // The latest mark's moment wins, matching a mark re-recorded after the cap evicted it.
                memory.unknown.mark(id, at);
                memory.unknown.drop_oldest(MAX_UNKNOWN);
            }
            tag::RELEASED => {
                let id = ActionId::from_bytes(tlv::id_of(tag, body).map_err(field_fault)?);
                memory.executed.remove(&id);
            }
            tag::CUT => {
                let at = Timestamp::from_unix_seconds(tlv::u64_of(tag, body).map_err(field_fault)?);
                memory.forget_before(Some(at));
                if cutoff.is_none_or(|current| at > current) {
                    *cutoff = Some(at);
                }
            }
            _ => return Err(unknown_field(tag)),
        }
        offset += used;
    }
    Ok(offset)
}

fn next_field(bytes: &[u8]) -> Option<(u8, &[u8], usize)> {
    let (&tag, rest) = bytes.split_first()?;
    let (length, rest) = rest.split_first_chunk::<2>()?;
    let length = usize::from(u16::from_be_bytes(*length));
    let (body, _) = rest.split_at_checked(length)?;
    Some((tag, body, tlv::HEADER_BYTES + length))
}

fn cutoff_for(now: Timestamp, since: Option<Timestamp>) -> Option<Timestamp> {
    match (retention_cutoff(now), since) {
        (Some(retention), Some(since)) => Some(retention.max(since)),
        (retention, since) => retention.or(since),
    }
}

fn retention_cutoff(now: Timestamp) -> Option<Timestamp> {
    let keep = ACTION_MEMORY_RETENTION.as_secs();
    let now = now.unix_seconds();
    if now < keep {
        return None;
    }
    Some(Timestamp::from_unix_seconds(now - keep + 1))
}

fn advance_cutoff(
    records: &mut Vec<u8>,
    persisted: Option<Timestamp>,
    desired: Option<Timestamp>,
) -> Option<Timestamp> {
    let Some(desired) = desired else {
        return persisted;
    };
    if persisted.is_some_and(|current| current >= desired) {
        return persisted;
    }
    put_record(records, tag::CUT, &desired.unix_seconds().to_be_bytes());
    Some(desired)
}

fn encode(memory: &Memory, generation: u64, cutoff: Option<Timestamp>) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(HEADER_LEN);
    bytes.extend_from_slice(MAGIC);
    bytes.push(VERSION);
    bytes.extend_from_slice(&generation.to_be_bytes());
    for (id, at) in memory.executed.iter() {
        put_record(&mut bytes, tag::EXECUTED, &entry_body(id, at));
    }
    for (id, at) in memory.unknown.iter() {
        put_record(&mut bytes, tag::UNKNOWN, &entry_body(id, at));
    }
    if let Some(cutoff) = cutoff {
        put_record(&mut bytes, tag::CUT, &cutoff.unix_seconds().to_be_bytes());
    }
    bytes
}

fn entry_body(id: ActionId, at: Timestamp) -> Vec<u8> {
    let mut body = Vec::with_capacity(ENTRY_BODY_BYTES);
    tlv::put_short(&mut body, entry_tag::ID, id.as_bytes());
    tlv::put_short(&mut body, entry_tag::AT, &at.unix_seconds().to_be_bytes());
    body
}

fn put_record(bytes: &mut Vec<u8>, tag: u8, body: &[u8]) {
    tlv::put_short(bytes, tag, body);
}

fn read_entry(bytes: &[u8]) -> Result<(ActionId, Timestamp), ActionMalformed> {
    let mut seen = tlv::Seen::default();
    let mut id = None;
    let mut at = None;
    for field in tlv::Fields::new(bytes) {
        let (tag, body) = field.map_err(field_fault)?;
        if !seen.first(tag) {
            return Err(framing(FramingFault::twice(tag)));
        }
        match tag {
            entry_tag::ID => {
                id = Some(ActionId::from_bytes(
                    tlv::id_of(tag, body).map_err(field_fault)?,
                ));
            }
            entry_tag::AT => {
                at = Some(Timestamp::from_unix_seconds(
                    tlv::u64_of(tag, body).map_err(field_fault)?,
                ));
            }
            _ => return Err(unknown_field(tag)),
        }
    }
    Ok((
        id.ok_or_else(|| {
            field_fault(tlv::FieldError {
                tag: entry_tag::ID,
                detail: "is missing",
            })
        })?,
        at.ok_or_else(|| {
            field_fault(tlv::FieldError {
                tag: entry_tag::AT,
                detail: "is missing",
            })
        })?,
    ))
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

fn framing(reason: FramingFault) -> ActionMalformed {
    ActionMalformed::Framing(reason)
}

fn field_fault(error: tlv::FieldError) -> ActionMalformed {
    framing(FramingFault::Field {
        tag: error.tag,
        detail: error.detail.to_owned(),
    })
}

fn unknown_field(tag: u8) -> ActionMalformed {
    framing(FramingFault::Field {
        tag,
        detail: "is not a field this build reads".to_owned(),
    })
}

fn malformed_at(path: &Path, reason: ActionMalformed) -> ActionError {
    ActionError::Malformed {
        path: path.to_owned(),
        reason,
    }
}

fn fault(fault: Fault) -> ActionError {
    match fault {
        Fault::RootMissing(path) => ActionError::RootMissing { path },
        Fault::Io { path, source } => ActionError::Io { path, source },
        Fault::Insecure { path, reason } => ActionError::Insecure { path, reason },
        Fault::Busy(peer) => ActionError::Busy { peer },
    }
}

fn file_fault(path: &Path, error: PrivateFileError) -> ActionError {
    match error {
        PrivateFileError::Io(source) => ActionError::Io {
            path: path.to_owned(),
            source,
        },
        PrivateFileError::Insecure(reason) => ActionError::Insecure {
            path: path.to_owned(),
            reason,
        },
    }
}

fn io_fault(path: &Path, source: io::Error) -> ActionError {
    ActionError::Io {
        path: path.to_owned(),
        source,
    }
}
