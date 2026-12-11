//! The durable queue: one file per peer under `messages/`, named `<64 hex>.messages`.
//!
//! `mahbot-peer-messages`, one version byte, then `[tag][len u16 big-endian][body]` fields: `0x01`
//! the next count, `0x02` the highest count delivered, `0x03` a queued message (`0x01` id 16,
//! `0x02` count, `0x03` composed, `0x04` queued, `0x05` body), `0x04` a taken identifier, `0x05` a
//! receipt, the last three repeating; any other version or unknown tag is refused, never rewritten.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

use crate::hex;
use crate::identity::{FINGERPRINT_LEN, Fingerprint, PeerId};
use crate::peer::messages::{
    Delivery, ENVELOPE_ID_BYTES, Envelope, EnvelopeId, FramingFault, Gap, MAX_BODY_BYTES,
    MAX_MESSAGES_BYTES, MAX_QUEUE, MAX_RECEIPTS, MAX_TAKEN, MESSAGE_RETENTION, Message,
    MessageError, MessageMalformed, Receipt, TAKEN_RETENTION,
};
use crate::peer::record::Timestamp;
use crate::peer::store::{self, Coded, Fault};
use crate::peer::tlv;

const DIR: &str = "messages";

/// A queue file's extension; a file without it is ignored, a file with it must be a queue.
const EXTENSION: &str = "messages";

const MAGIC: &[u8] = b"mahbot-peer-messages";

const VERSION: u8 = 1;

mod tag {
    pub const NEXT_COUNT: u8 = 0x01;
    pub const LAST_COUNT: u8 = 0x02;
    pub const QUEUED: u8 = 0x03;
    pub const TAKEN: u8 = 0x04;
    pub const RECEIPT: u8 = 0x05;
}

mod queued_tag {
    pub const ID: u8 = 0x01;
    pub const COUNT: u8 = 0x02;
    pub const COMPOSED_AT: u8 = 0x03;
    pub const QUEUED_AT: u8 = 0x04;
    pub const BODY: u8 = 0x05;
}

mod entry_tag {
    pub const ID: u8 = 0x01;
    pub const AT: u8 = 0x02;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Accepted,
    AlreadyTaken,
    Declined,
    Busy,
}

struct QueueFile {
    next_count: u64,
    last_count: u64,
    queued: Vec<Queued>,
    taken: Vec<Entry>,
    receipts: Vec<Entry>,
}

impl Default for QueueFile {
    fn default() -> Self {
        Self {
            next_count: 1,
            last_count: 0,
            queued: Vec::new(),
            taken: Vec::new(),
            receipts: Vec::new(),
        }
    }
}

impl store::Coded for QueueFile {
    const CAP: u64 = MAX_MESSAGES_BYTES;
    type Error = MessageError;

    fn absent() -> Self {
        Self::default()
    }

    fn encode(&self, path: &Path) -> Result<Vec<u8>, MessageError> {
        encode(self).map_err(|reason| malformed_at(path, reason))
    }

    fn decode(path: &Path, bytes: &[u8]) -> Result<Self, MessageError> {
        decode(bytes).map_err(|reason| malformed_at(path, reason))
    }

    fn malformed(path: &Path, reason: store::Malformed) -> MessageError {
        malformed_at(path, reason.into())
    }

    fn too_large(path: &Path, bytes: u64) -> MessageError {
        MessageError::TooLarge {
            path: path.to_owned(),
            bytes,
        }
    }

    fn fault(fault: Fault) -> MessageError {
        match fault {
            Fault::RootMissing(path) => MessageError::RootMissing { path },
            Fault::Io { path, source } => MessageError::Io { path, source },
            Fault::Insecure { path, reason } => MessageError::Insecure { path, reason },
            Fault::Busy(peer) => MessageError::Busy { peer },
        }
    }

    /// Drop the oldest receipts to cover `over` bytes; one receipt's cost is measured, not derived.
    fn shed(&mut self, over: u64) -> bool {
        let Some(smallest) = self
            .receipts
            .iter()
            .filter_map(|entry| entry_bytes(entry).ok())
            .map(|bytes| bytes.len() as u64)
            .min()
        else {
            return false;
        };
        let count = over.div_ceil(smallest);
        let count = usize::try_from(count.min(self.receipts.len() as u64))
            .expect("a receipt count is a list's length");
        self.receipts.drain(..count);
        true
    }
}

impl From<store::Malformed> for MessageMalformed {
    fn from(reason: store::Malformed) -> Self {
        match reason {
            store::Malformed::Empty => Self::Empty,
            store::Malformed::TooLarge { bytes } => Self::TooLarge { bytes },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Queued {
    id: EnvelopeId,
    count: u64,
    composed_at: Timestamp,
    /// The moment it was queued: local, never sent, and what retention is measured from.
    at: Timestamp,
    body: Vec<u8>,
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
}

/// The queues of one storage root; every clone shares the same directory and writer.
pub(crate) struct MessageStore {
    files: Arc<store::Files>,
    /// The messages being handed over right now in this process; a second offer gets nothing.
    inflight: Arc<Mutex<BTreeSet<(PeerId, EnvelopeId)>>>,
}

impl Clone for MessageStore {
    fn clone(&self) -> Self {
        Self {
            files: Arc::clone(&self.files),
            inflight: Arc::clone(&self.inflight),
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
            files: Arc::new(store::Files::open(root, DIR).map_err(QueueFile::fault)?),
            inflight: Arc::new(Mutex::new(BTreeSet::new())),
        })
    }

    pub(crate) fn enqueue(
        &self,
        peer: &PeerId,
        at: Timestamp,
        body: &[u8],
    ) -> Result<Envelope, MessageError> {
        let _held = self.lock(peer)?;
        let mut file = self.read(peer)?;
        if file.queued.len() >= MAX_QUEUE {
            return Err(MessageError::Full {
                peer: *peer,
                limit: MAX_QUEUE,
            });
        }
        let id = EnvelopeId::from_bytes(random_id()?);
        let count = file.next_count;
        file.next_count = count.saturating_add(1);
        file.queued.push(Queued {
            id,
            count,
            composed_at: at,
            at,
            body: body.to_vec(),
        });
        self.write(peer, &mut file)?;
        Ok(Envelope {
            id,
            count,
            composed_at: at,
        })
    }

    pub(crate) fn depth(&self, peer: &PeerId) -> Result<usize, MessageError> {
        Ok(self.read(peer)?.queued.len())
    }

    pub(crate) fn pending(&self, peer: &PeerId) -> Result<Vec<Envelope>, MessageError> {
        Ok(self
            .read(peer)?
            .queued
            .iter()
            .map(Queued::envelope)
            .collect())
    }

    pub(crate) fn receipts(&self, peer: &PeerId) -> Result<Vec<Receipt>, MessageError> {
        Ok(self
            .read(peer)?
            .receipts
            .iter()
            .map(|entry| Receipt {
                id: entry.id,
                at: entry.at,
            })
            .collect())
    }

    pub(crate) fn head(&self, peer: &PeerId) -> Result<Option<Message>, MessageError> {
        let file = self.read(peer)?;
        let Some(first) = file.queued.first() else {
            return Ok(None);
        };
        Message::new(first.envelope(), first.body.clone()).map(Some)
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

    /// Remove one message, writing `receipt` with it when one is given: one publish, because
    /// a crash between the two would lose one or invent the other.
    fn drop_message(
        &self,
        peer: &PeerId,
        id: &EnvelopeId,
        receipt: Option<Timestamp>,
    ) -> Result<(), MessageError> {
        let _held = self.lock(peer)?;
        let mut file = self.read(peer)?;
        let before = file.queued.len();
        file.queued.retain(|queued| queued.id != *id);
        if file.queued.len() == before {
            return Ok(());
        }
        if let Some(at) = receipt
            && !file.receipts.iter().any(|entry| entry.id == *id)
        {
            file.receipts.push(Entry { id: *id, at });
            trim(&mut file.receipts, at, MAX_RECEIPTS);
        }
        self.write(peer, &mut file)
    }

    /// Take one offered message: hand it to `deliver`, then record it if the caller kept it.
    /// It runs with no lock held, so a slow caller delays that peer's later messages only.
    pub(crate) fn accept(
        &self,
        sender: &PeerId,
        message: &Message,
        now: Timestamp,
        deliver: impl FnOnce(Delivery) -> bool,
    ) -> Result<Outcome, MessageError> {
        let envelope = *message.envelope();
        let id = envelope.id();
        let count = envelope.count();
        let (gap, _claim) = {
            let _held = self.lock(sender)?;
            let file = self.read(sender)?;
            // Only a remembered identifier suppresses a message; the count never decides it.
            if file.taken.iter().any(|entry| entry.id == id) {
                return Ok(Outcome::AlreadyTaken);
            }
            let Some(claim) = self.claim(sender, id) else {
                return Ok(Outcome::Busy);
            };
            // A count that jumped forward names what is missing; one already used is a rewind.
            let gap = if count > file.last_count.saturating_add(1) {
                Some(Gap::Missing {
                    count: count - file.last_count - 1,
                })
            } else if count > file.last_count {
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
        let kept = deliver(delivery);
        let recorded = if kept {
            Some(self.record(sender, id, count, now))
        } else {
            None
        };
        match recorded {
            Some(Ok(())) => Ok(Outcome::Accepted),
            Some(Err(error)) => Err(error),
            None => Ok(Outcome::Declined),
        }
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
        let mut file = self.read(sender)?;
        if file.taken.iter().any(|entry| entry.id == id) {
            return Ok(());
        }
        file.last_count = file.last_count.max(count);
        file.taken.push(Entry { id, at: now });
        trim(&mut file.taken, now, MAX_TAKEN);
        self.write(sender, &mut file)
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
        let dropped: Vec<Envelope> = {
            let _held = self.lock(peer)?;
            let file = self.read(peer)?;
            file.queued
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
        let mut file = self.read(peer)?;
        let before = file.queued.len();
        file.queued.retain(|queued| !ids.contains(&queued.id));
        let removed = before - file.queued.len();
        if removed == 0 {
            return Ok(0);
        }
        self.write(peer, &mut file)?;
        Ok(removed)
    }

    /// Forget taken identifiers and receipts past retention and the oldest beyond their counts.
    /// The high-water count is not lowered: past the retention the same message is delivered again.
    pub(crate) fn expire(&self, peer: &PeerId, now: Timestamp) -> Result<(), MessageError> {
        let _held = self.lock(peer)?;
        let mut file = self.read(peer)?;
        let before = (file.taken.len(), file.receipts.len());
        trim(&mut file.taken, now, MAX_TAKEN);
        trim(&mut file.receipts, now, MAX_RECEIPTS);
        if (file.taken.len(), file.receipts.len()) == before {
            return Ok(());
        }
        self.write(peer, &mut file)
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

    fn read(&self, peer: &PeerId) -> Result<QueueFile, MessageError> {
        store::read_coded(&self.files.path(peer))
    }

    fn write(&self, peer: &PeerId, file: &mut QueueFile) -> Result<(), MessageError> {
        self.files.write_coded(peer, file)
    }

    fn lock(&self, peer: &PeerId) -> Result<store::Held<'_>, MessageError> {
        self.files.lock(peer).map_err(QueueFile::fault)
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

fn trim(entries: &mut Vec<Entry>, now: Timestamp, cap: usize) {
    entries.retain(|entry| entry.at.plus(TAKEN_RETENTION) > now);
    if entries.len() > cap {
        let excess = entries.len() - cap;
        entries.drain(..excess);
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

/// The queue's bytes; every body here is bounded, so the framing cannot refuse.
fn encode(file: &QueueFile) -> Result<Vec<u8>, MessageMalformed> {
    let mut bytes = Vec::with_capacity(256);
    bytes.extend_from_slice(MAGIC);
    bytes.push(VERSION);
    put(&mut bytes, tag::NEXT_COUNT, &file.next_count.to_be_bytes())?;
    put(&mut bytes, tag::LAST_COUNT, &file.last_count.to_be_bytes())?;
    for queued in &file.queued {
        let mut body = Vec::with_capacity(queued.body.len() + 56);
        put(&mut body, queued_tag::ID, queued.id.as_bytes())?;
        put(&mut body, queued_tag::COUNT, &queued.count.to_be_bytes())?;
        put(
            &mut body,
            queued_tag::COMPOSED_AT,
            &queued.composed_at.unix_seconds().to_be_bytes(),
        )?;
        put(
            &mut body,
            queued_tag::QUEUED_AT,
            &queued.at.unix_seconds().to_be_bytes(),
        )?;
        put(&mut body, queued_tag::BODY, &queued.body)?;
        put(&mut bytes, tag::QUEUED, &body)?;
    }
    for entry in &file.taken {
        put(&mut bytes, tag::TAKEN, &entry_bytes(entry)?)?;
    }
    for entry in &file.receipts {
        put(&mut bytes, tag::RECEIPT, &entry_bytes(entry)?)?;
    }
    Ok(bytes)
}

fn entry_bytes(entry: &Entry) -> Result<Vec<u8>, MessageMalformed> {
    let mut body = Vec::with_capacity(32);
    put(&mut body, entry_tag::ID, entry.id.as_bytes())?;
    put(
        &mut body,
        entry_tag::AT,
        &entry.at.unix_seconds().to_be_bytes(),
    )?;
    Ok(body)
}

/// Read a queue from its bytes; any other version, unknown tag or doubled scalar is refused.
fn decode(bytes: &[u8]) -> Result<QueueFile, MessageMalformed> {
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
    let mut file = QueueFile::default();
    let mut seen = tlv::Seen::default();
    let mut next = None;
    let mut last = None;
    for field in tlv::Fields::new(rest) {
        let (tag, body) = field.map_err(field_fault)?;
        // The two counts are written once and the three lists may repeat; other tags are refused.
        if !matches!(tag, tag::QUEUED | tag::TAKEN | tag::RECEIPT) && !seen.first(tag) {
            return Err(framing(FramingFault::twice(tag)));
        }
        match tag {
            tag::NEXT_COUNT => next = Some(tlv::u64_of(tag, body).map_err(field_fault)?),
            tag::LAST_COUNT => last = Some(tlv::u64_of(tag, body).map_err(field_fault)?),
            tag::QUEUED => file.queued.push(read_queued(body)?),
            tag::TAKEN => file.taken.push(read_entry(body)?),
            tag::RECEIPT => file.receipts.push(read_entry(body)?),
            _ => return Err(unknown_field(tag)),
        }
    }
    let next = next.ok_or_else(|| {
        framing(FramingFault::Field {
            tag: tag::NEXT_COUNT,
            detail: "is missing".to_owned(),
        })
    })?;
    file.last_count = last.ok_or_else(|| {
        framing(FramingFault::Field {
            tag: tag::LAST_COUNT,
            detail: "is missing".to_owned(),
        })
    })?;
    if next == 0 {
        return Err(framing(FramingFault::Field {
            tag: tag::NEXT_COUNT,
            detail: "is zero".to_owned(),
        }));
    }
    file.next_count = next;
    Ok(file)
}

fn read_queued(body: &[u8]) -> Result<Queued, MessageMalformed> {
    let mut seen = tlv::Seen::default();
    let mut id = None;
    let mut count = None;
    let mut composed_at = None;
    let mut queued_at = None;
    let mut message = None;
    for field in tlv::Fields::new(body) {
        let (tag, body) = field.map_err(field_fault)?;
        if !seen.first(tag) {
            return Err(framing(FramingFault::twice(tag)));
        }
        match tag {
            queued_tag::ID => {
                id = Some(EnvelopeId::from_bytes(
                    tlv::id_of(tag, body).map_err(field_fault)?,
                ));
            }
            queued_tag::COUNT => count = Some(read_count(tag, body)?),
            queued_tag::COMPOSED_AT => {
                composed_at = Some(Timestamp::from_unix_seconds(
                    tlv::u64_of(tag, body).map_err(field_fault)?,
                ));
            }
            queued_tag::QUEUED_AT => {
                queued_at = Some(Timestamp::from_unix_seconds(
                    tlv::u64_of(tag, body).map_err(field_fault)?,
                ));
            }
            queued_tag::BODY => {
                if body.len() > MAX_BODY_BYTES {
                    return Err(framing(FramingFault::Field {
                        tag,
                        detail: "is longer than the body cap".to_owned(),
                    }));
                }
                message = Some(body.to_vec());
            }
            _ => return Err(unknown_field(tag)),
        }
    }
    let missing = |tag| {
        framing(FramingFault::Field {
            tag,
            detail: "is missing".to_owned(),
        })
    };
    Ok(Queued {
        id: id.ok_or_else(|| missing(queued_tag::ID))?,
        count: count.ok_or_else(|| missing(queued_tag::COUNT))?,
        composed_at: composed_at.ok_or_else(|| missing(queued_tag::COMPOSED_AT))?,
        at: queued_at.ok_or_else(|| missing(queued_tag::QUEUED_AT))?,
        body: message.ok_or_else(|| missing(queued_tag::BODY))?,
    })
}

fn read_entry(body: &[u8]) -> Result<Entry, MessageMalformed> {
    let mut seen = tlv::Seen::default();
    let mut id = None;
    let mut at = None;
    for field in tlv::Fields::new(body) {
        let (tag, body) = field.map_err(field_fault)?;
        if !seen.first(tag) {
            return Err(framing(FramingFault::twice(tag)));
        }
        match tag {
            entry_tag::ID => {
                id = Some(EnvelopeId::from_bytes(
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
    let missing = |tag| {
        framing(FramingFault::Field {
            tag,
            detail: "is missing".to_owned(),
        })
    };
    Ok(Entry {
        id: id.ok_or_else(|| missing(entry_tag::ID))?,
        at: at.ok_or_else(|| missing(entry_tag::AT))?,
    })
}

fn put(bytes: &mut Vec<u8>, tag: u8, body: &[u8]) -> Result<(), MessageMalformed> {
    tlv::put(bytes, tag, body).map_err(|_| {
        framing(FramingFault::Field {
            tag,
            detail: "is longer than 65535 bytes".to_owned(),
        })
    })
}

fn read_count(tag: u8, body: &[u8]) -> Result<u64, MessageMalformed> {
    let count = tlv::u64_of(tag, body).map_err(field_fault)?;
    if count == 0 {
        return Err(framing(FramingFault::Field {
            tag,
            detail: "is zero".to_owned(),
        }));
    }
    Ok(count)
}

fn framing(reason: FramingFault) -> MessageMalformed {
    MessageMalformed::Framing(reason)
}

fn field_fault(error: tlv::FieldError) -> MessageMalformed {
    framing(FramingFault::Field {
        tag: error.tag,
        detail: error.detail.to_owned(),
    })
}

fn unknown_field(tag: u8) -> MessageMalformed {
    framing(FramingFault::Field {
        tag,
        detail: "is not a field this build reads".to_owned(),
    })
}

fn malformed_at(path: &Path, reason: MessageMalformed) -> MessageError {
    MessageError::Malformed {
        path: path.to_owned(),
        reason,
    }
}
