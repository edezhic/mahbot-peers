//! The durable action memory: one file per peer under `actions/`, named `<64 hex>.actions`.
//!
//! `mahbot-peer-actions`, one version byte, then `[tag][len u16 big-endian][body]` fields: `0x01`
//! executed identifiers and `0x02` unknown marks, each repeated oldest first, each a field list of
//! `0x01` the identifier (16 bytes) and `0x02` the moment (8, seconds). Any other version or an
//! unknown tag is refused, and one lock file per peer is held over the read-modify-publish.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::identity::PeerId;
use crate::peer::FramingFault;
use crate::peer::actions::{
    ACTION_MEMORY_RETENTION, ActionError, ActionId, ActionMalformed, ActionMark, MAX_ACTIONS_BYTES,
    MAX_EXECUTED, MAX_UNKNOWN,
};
use crate::peer::record::Timestamp;
use crate::peer::store::{self, Coded, Fault};
use crate::peer::tlv;

const DIR: &str = "actions";

const EXTENSION: &str = "actions";

const MAGIC: &[u8] = b"mahbot-peer-actions";

const VERSION: u8 = 1;

mod tag {
    pub const EXECUTED: u8 = 0x01;
    pub const UNKNOWN: u8 = 0x02;
}

mod entry_tag {
    pub const ID: u8 = 0x01;
    pub const AT: u8 = 0x02;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Remembered {
    Inserted,
    Already,
    Full,
}

#[derive(Default)]
struct MemoryFile {
    executed: Vec<Entry>,
    unknown: Vec<Entry>,
}

impl MemoryFile {
    /// Drop everything recorded before `since`; a moment equal is kept, so nothing runs twice.
    fn forget_before(&mut self, since: Option<Timestamp>) {
        let Some(since) = since else {
            return;
        };
        self.executed.retain(|entry| entry.at >= since);
        self.unknown.retain(|entry| entry.at >= since);
    }

    fn unknown_from(&self, since: Option<Timestamp>) -> impl Iterator<Item = &Entry> {
        self.unknown
            .iter()
            .filter(move |entry| since.is_none_or(|since| entry.at >= since))
    }
}

fn holds_before(file: &MemoryFile, since: Timestamp) -> bool {
    file.executed
        .iter()
        .chain(&file.unknown)
        .any(|entry| entry.at < since)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    id: ActionId,
    /// The moment it was executed, or the moment its result stopped coming back.
    at: Timestamp,
}

pub(crate) struct ActionStore {
    files: Arc<store::Files>,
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
            files: Arc::new(store::Files::open(root, DIR).map_err(MemoryFile::fault)?),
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
        let mut file = self.read(peer)?;
        file.forget_before(since);
        trim(&mut file.executed, now);
        if file.executed.iter().any(|entry| entry.id == id) {
            return Ok(Remembered::Already);
        }
        if file.executed.len() >= MAX_EXECUTED {
            return Ok(Remembered::Full);
        }
        file.executed.push(Entry { id, at: now });
        self.write(peer, &mut file)?;
        Ok(Remembered::Inserted)
    }

    /// Forget one executed identifier; nothing happens when it is absent.
    pub(crate) fn forget(
        &self,
        peer: &PeerId,
        id: ActionId,
        since: Option<Timestamp>,
    ) -> Result<(), ActionError> {
        let _held = self.lock(peer)?;
        let mut file = self.read(peer)?;
        let before = (file.executed.len(), file.unknown.len());
        file.forget_before(since);
        file.executed.retain(|entry| entry.id != id);
        if (file.executed.len(), file.unknown.len()) == before {
            return Ok(());
        }
        self.write(peer, &mut file)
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
        let mut file = self.read(peer)?;
        file.forget_before(since);
        trim(&mut file.unknown, now);
        if file.unknown.iter().any(|entry| entry.id == id) {
            return Ok(());
        }
        file.unknown.push(Entry { id, at: now });
        // Oldest first by moment, so the cap drops the oldest mark whichever finished first.
        file.unknown.sort_by_key(|entry| entry.at);
        if file.unknown.len() > MAX_UNKNOWN {
            let excess = file.unknown.len() - MAX_UNKNOWN;
            file.unknown.drain(..excess);
        }
        self.write(peer, &mut file)
    }

    pub(crate) fn is_unknown(
        &self,
        peer: &PeerId,
        id: ActionId,
        now: Timestamp,
        since: Option<Timestamp>,
    ) -> Result<bool, ActionError> {
        Ok(self
            .read(peer)?
            .unknown_from(since)
            .any(|entry| entry.id == id && entry.at.plus(ACTION_MEMORY_RETENTION) > now))
    }

    pub(crate) fn unknown(
        &self,
        peer: &PeerId,
        now: Timestamp,
        since: Option<Timestamp>,
    ) -> Result<Vec<ActionMark>, ActionError> {
        Ok(self
            .read(peer)?
            .unknown_from(since)
            .filter(|entry| entry.at.plus(ACTION_MEMORY_RETENTION) > now)
            .map(|entry| ActionMark {
                id: entry.id,
                at: entry.at,
            })
            .collect())
    }

    /// Compact away entries before `since`; nothing to drop means neither lock nor rewrite.
    pub(crate) fn sweep(&self, peer: &PeerId, since: Timestamp) -> Result<(), ActionError> {
        // A lock-free look first: the sweep runs every 30 s and most rounds have nothing to drop;
        // an entry written just after the withdrawal is filtered by every read, then swept.
        let seen = self.read(peer)?;
        if !holds_before(&seen, since) {
            return Ok(());
        }
        let _held = self.lock(peer)?;
        let mut file = self.read(peer)?;
        let before = (file.executed.len(), file.unknown.len());
        file.forget_before(Some(since));
        if (file.executed.len(), file.unknown.len()) == before {
            return Ok(());
        }
        self.write(peer, &mut file)
    }

    fn read(&self, peer: &PeerId) -> Result<MemoryFile, ActionError> {
        store::read_coded(&self.files.path(peer))
    }

    fn write(&self, peer: &PeerId, file: &mut MemoryFile) -> Result<(), ActionError> {
        self.files.write_coded(peer, file)
    }

    fn lock(&self, peer: &PeerId) -> Result<store::Held<'_>, ActionError> {
        self.files.lock(peer).map_err(MemoryFile::fault)
    }
}

impl store::Coded for MemoryFile {
    const CAP: u64 = MAX_ACTIONS_BYTES;
    type Error = ActionError;

    fn absent() -> Self {
        Self::default()
    }

    fn encode(&self, path: &Path) -> Result<Vec<u8>, ActionError> {
        encode(self).map_err(|reason| malformed_at(path, reason))
    }

    fn decode(path: &Path, bytes: &[u8]) -> Result<Self, ActionError> {
        decode(bytes).map_err(|reason| malformed_at(path, reason))
    }

    fn malformed(path: &Path, reason: store::Malformed) -> ActionError {
        malformed_at(path, reason.into())
    }

    fn too_large(path: &Path, bytes: u64) -> ActionError {
        ActionError::TooLarge {
            path: path.to_owned(),
            bytes,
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
}

impl From<store::Malformed> for ActionMalformed {
    fn from(reason: store::Malformed) -> Self {
        match reason {
            store::Malformed::Empty => Self::Empty,
            store::Malformed::TooLarge { bytes } => Self::TooLarge { bytes },
        }
    }
}

fn trim(entries: &mut Vec<Entry>, now: Timestamp) {
    entries.retain(|entry| entry.at.plus(ACTION_MEMORY_RETENTION) > now);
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

fn encode(file: &MemoryFile) -> Result<Vec<u8>, ActionMalformed> {
    let mut bytes = Vec::with_capacity(256);
    bytes.extend_from_slice(MAGIC);
    bytes.push(VERSION);
    for entry in &file.executed {
        put(&mut bytes, tag::EXECUTED, &entry_bytes(entry)?)?;
    }
    for entry in &file.unknown {
        put(&mut bytes, tag::UNKNOWN, &entry_bytes(entry)?)?;
    }
    Ok(bytes)
}

fn entry_bytes(entry: &Entry) -> Result<Vec<u8>, ActionMalformed> {
    let mut body = Vec::with_capacity(32);
    put(&mut body, entry_tag::ID, entry.id.as_bytes())?;
    put(
        &mut body,
        entry_tag::AT,
        &entry.at.unix_seconds().to_be_bytes(),
    )?;
    Ok(body)
}

/// Read a memory from its bytes; any other version, unknown tag or doubled scalar is refused.
fn decode(bytes: &[u8]) -> Result<MemoryFile, ActionMalformed> {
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
    let mut file = MemoryFile::default();
    for field in tlv::Fields::new(rest) {
        let (tag, body) = field.map_err(field_fault)?;
        match tag {
            tag::EXECUTED => file.executed.push(read_entry(body)?),
            tag::UNKNOWN => file.unknown.push(read_entry(body)?),
            _ => return Err(unknown_field(tag)),
        }
    }
    Ok(file)
}

fn read_entry(bytes: &[u8]) -> Result<Entry, ActionMalformed> {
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
    Ok(Entry {
        id: id.ok_or_else(|| {
            field_fault(tlv::FieldError {
                tag: entry_tag::ID,
                detail: "is missing",
            })
        })?,
        at: at.ok_or_else(|| {
            field_fault(tlv::FieldError {
                tag: entry_tag::AT,
                detail: "is missing",
            })
        })?,
    })
}

fn put(bytes: &mut Vec<u8>, tag: u8, body: &[u8]) -> Result<(), ActionMalformed> {
    tlv::put(bytes, tag, body).map_err(|_| {
        framing(FramingFault::Field {
            tag,
            detail: "is longer than a field can name".to_owned(),
        })
    })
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
