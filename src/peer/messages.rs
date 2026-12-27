//! A message one machine composes for another: its JSON document, its attachments and what happens
//! to them on the way.
//!
//! One append-only journal per peer under `messages/`, named by the 64 lowercase hex of the peer's
//! key, holding the queue and the taken identifiers. The library never drops a queued message by
//! age on its own: the product decides a queued message's lifetime with [`Messages::drop_message`] and
//! [`Messages::prune`], and [`Messages::waiting`] reports how long each has waited; `TAKEN_RETENTION`
//! ages taken identifiers as the backstop that keeps at-least-once delivery bounded. A message is
//! delivered at least once: `Deliveries::deliver` runs before the identifier is recorded; only a
//! remembered one suppresses, and a product's refusal drops it at the sender with a refusal event
//! while a refusal a retry may pass keeps it queued. The message right and the floor are settled
//! before the budget; an offered document is then charged to the peer's shared in-flight budget by
//! its size before it is read, and a document the budget cannot hold is answered `Throttled` with
//! the shortest retry wait. A message with attachments then settles its attachments operation once
//! the document names them, before any attachment byte moves, and streams the files on the same
//! stream after the document, resuming from the receiver's offsets, verifying a partial or a
//! previously published copy by digest and reusing a copy only when its recorded identity, size
//! and digest still match.

pub(crate) mod document;
pub(crate) mod files;
mod store;
mod wire;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::convert::Infallible;
use std::fmt;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use quinn::{Connection, Endpoint, RecvStream, Runtime, SendStream, VarInt};
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, Visitor};

use crate::beacon::{sleep, timeout};
use crate::hex;
use crate::identity::Fingerprint;
use crate::identity::access::Insecurity;
use crate::peer::MIN_THROTTLE_WAIT;
use crate::peer::access::{Pair, Right};
use crate::peer::budget::{BUDGET_RETRY, Budget, Direction};
use crate::peer::connect::{Connections, TRUST_POLL, Traffic};
use crate::peer::event;
use crate::peer::file::{Digest, FILE_CHUNK, FILE_STALL, FILE_WAIT, MAX_FILE_BYTES};
use crate::peer::messages::document::{Attachment, Document};
use crate::peer::messages::store::{Begin, Claim, MessageStore, Outcome};
use crate::peer::moment::Moment;
use crate::peer::record::{RecordError, RecordStore, Timestamp, Untrusted};
use crate::peer::recovery::ConnectFailure;
use crate::peer::rights::{
    Admission, Floor, Operation, Refusal, Rights, RightsConfig, RightsError, Supplies, Writing,
};
use crate::peer::stream;
use crate::peer::stream::REQUEST_BUDGET;
use crate::peer::sweep::Due;
use crate::peer::window::Windows;
use crate::private::Staging;
use crate::retry::{Retry, io_retry};

/// The magic the durable queue file opens with.
pub(crate) const QUEUE_MAGIC: &[u8] = b"mahbot-peer-messages";

/// The most bytes the product's content and extra fields together may have, as it hands them over
/// before the document is encoded as JSON.
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// The most bytes the document's attachments array may have.
pub const MAX_ATTACHMENT_METADATA_BYTES: usize = 1024 * 1024;

/// The smallest attachment object and its separating comma in the metadata array: `path` and
/// `name` are non-empty, so `{"path":"/","name":"a","size":0},` is 33 bytes.
const MIN_ATTACHMENT_ENTRY_BYTES: usize = 33;

/// The most attachments the metadata bound can hold.
pub(crate) const MAX_ATTACHMENTS_BY_METADATA: usize =
    (MAX_ATTACHMENT_METADATA_BYTES - 1) / MIN_ATTACHMENT_ENTRY_BYTES;

/// The most bytes one message document may have: the worst JSON escaping of the content and extra
/// fields, the attachment metadata and the fixed fields around them.
pub const MAX_DOCUMENT_BYTES: usize = 6 * MAX_BODY_BYTES + MAX_ATTACHMENT_METADATA_BYTES + 256;

/// The bytes in an envelope's identifier.
pub(crate) const ENVELOPE_ID_BYTES: usize = 16;

pub const MAX_QUEUE: usize = 1024;

/// How many taken identifiers one peer's memory keeps: the newest, oldest forgotten first.
pub const MAX_TAKEN: usize = 65_536;

/// One queue record's tag and four-byte length.
pub(crate) const RECORD_HEADER_BYTES: u64 = 1 + 4;

/// One queued record's fixed prefix: identifier, count, composed moment and queued moment.
pub(crate) const QUEUED_PREFIX_BYTES: usize = ENVELOPE_ID_BYTES + 3 * 8;

/// One queued message's record, framing included: its header, fixed fields and a full document.
pub(crate) const QUEUED_RECORD_BYTES: u64 =
    RECORD_HEADER_BYTES + QUEUED_PREFIX_BYTES as u64 + MAX_DOCUMENT_BYTES as u64;

/// One taken identifier's record, framing included: header, identifier, count and moment.
pub(crate) const TAKEN_RECORD_BYTES: u64 = RECORD_HEADER_BYTES + (ENVELOPE_ID_BYTES + 2 * 8) as u64;

/// One cut's record, framing included: header and moment.
pub(crate) const CUT_RECORD_BYTES: u64 = RECORD_HEADER_BYTES + 8;

/// The queue file's magic, version placeholder, generation, two counts and record count.
const QUEUE_HEADER_BYTES: u64 = (QUEUE_MAGIC.len() + 1 + 4 * 8) as u64;

/// The most bytes one peer's queue may hold live: a full queue of largest bodies plus every
/// taken identifier, and one cut. The cap keeps a hostile file out of memory; a file may be larger
/// by the churn room MAX_QUEUE_FILE_BYTES adds and is refused from its declared length before a
/// byte is read.
pub const MAX_MESSAGES_BYTES: u64 = QUEUE_HEADER_BYTES
    + MAX_QUEUE as u64 * QUEUED_RECORD_BYTES
    + MAX_TAKEN as u64 * TAKEN_RECORD_BYTES
    + CUT_RECORD_BYTES;

/// The dead records a full queue can leave between compactions: one full queue of documents plus
/// the taken and cut records churn writes beside them.
pub(crate) const MAX_CHURN_BYTES: u64 =
    MAX_QUEUE as u64 * (QUEUED_RECORD_BYTES + TAKEN_RECORD_BYTES + CUT_RECORD_BYTES);

/// The most bytes one peer's queue file may have: what the queue holds plus room for the churn a
/// full queue produces before it compacts.
pub(crate) const MAX_QUEUE_FILE_BYTES: u64 = MAX_MESSAGES_BYTES + MAX_CHURN_BYTES;

/// How long a taken identifier is remembered; past it the same message can be delivered again.
pub const TAKEN_RETENTION: Duration = Duration::from_hours(7 * 24);

pub const MESSAGE_WINDOW: Duration = Duration::from_secs(60);

pub const MAX_OFFERS_PER_WINDOW: u32 = 1024;

/// How long the service waits between rounds when there is nothing to offer.
pub(crate) const MESSAGE_POLL: Duration = Duration::from_secs(1);

/// How long a message whose attachment failed waits before it is offered again, so a missing or
/// changed file is not re-hashed and re-streamed every poll.
const ATTACHMENT_RETRY: Duration = Duration::from_secs(5);

/// How long one maximum-size offer and its answer may take on a slow path, measured by the
/// injected runtime: about thirty-four KiB/s, the same allowance the action and folder wires give
/// one frame.
pub(crate) const MESSAGE_BUDGET: Duration = Duration::from_secs(750);

/// One message frame's total: its document, magic, header and fixed fields.
pub(crate) const MAX_MESSAGE_BYTES: usize = MAX_DOCUMENT_BYTES + 256;

// One maximum-size message frame fits the connection window beside two full streams, and one
// message fits the peer's in-flight budget; the stream window bounds buffering, not a frame.
const _: () = assert!(
    MAX_MESSAGE_BYTES + 2 * crate::net::MAX_STREAM_BYTES <= crate::net::MAX_BUFFERED_BYTES,
    "a maximum-size message does not fit the connection window beside two full streams"
);
const _: () = assert!(
    MAX_MESSAGE_BYTES <= crate::peer::MAX_IN_FLIGHT_BYTES,
    "a maximum-size message does not fit one peer's in-flight budget"
);

/// How many bytes of an answer this build reads; a longer one is no answer at all.
const ANSWER_WIRE_BYTES: usize = 256;

/// The name of an envelope: the 16 bytes of the product's UUID text, which a receiver deduplicates
/// on.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvelopeId([u8; ENVELOPE_ID_BYTES]);

impl EnvelopeId {
    #[must_use]
    pub(crate) const fn from_bytes(bytes: [u8; ENVELOPE_ID_BYTES]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; ENVELOPE_ID_BYTES] {
        &self.0
    }

    /// Parse a UUID in its standard hyphenated text form, accepting either hex case.
    #[must_use]
    pub fn parse_uuid(text: &str) -> Option<Self> {
        document::parse_uuid(text)
    }
}

impl fmt::Display for EnvelopeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex::write(f, &self.0)
    }
}

impl fmt::Debug for EnvelopeId {
    /// The identifier's one spelling, not a second one.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Envelope {
    id: EnvelopeId,
    count: u64,
    composed_at: Timestamp,
}

impl Envelope {
    #[must_use]
    pub const fn id(&self) -> EnvelopeId {
        self.id
    }

    /// The message's count: one for the first message to this peer, then one more each.
    #[must_use]
    pub const fn count(&self) -> u64 {
        self.count
    }

    #[must_use]
    pub const fn composed_at(&self) -> Timestamp {
        self.composed_at
    }
}

/// One queued message and how long it has waited, counted on this machine's clock from when it was
/// queued: a relative wait, not an instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Waiting {
    pub envelope: Envelope,
    pub waited: Duration,
}

/// One message as it travels and waits in the queue: its envelope, its JSON document and its
/// attachment metadata. The content and extra fields are read from the document only when a
/// delivery with attachments rewrites it.
#[derive(Clone, PartialEq, Eq)]
pub struct Message {
    envelope: Envelope,
    document: String,
    attachments: Arc<[Attachment]>,
}

/// One message the product composes: its UUID text, content, attached files and raw extra fields.
#[derive(Clone, PartialEq, Eq)]
pub struct MessageDraft {
    id: String,
    content: String,
    attachments: Vec<PathBuf>,
    extra: Option<String>,
}

impl fmt::Debug for MessageDraft {
    /// The id and lengths, never the content or extra fields.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageDraft")
            .field("id", &self.id)
            .field("content_len", &self.content.len())
            .field("attachments", &self.attachments.len())
            .field("extra_len", &self.extra.as_deref().map_or(0, str::len))
            .finish()
    }
}

impl MessageDraft {
    /// `id` is the message's UUID in its standard hyphenated text form and `content` is its text.
    #[must_use]
    pub fn new(id: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            content: content.into(),
            attachments: Vec::new(),
            extra: None,
        }
    }

    /// Attach one file named by its absolute local path.
    #[must_use]
    pub fn attachment(mut self, path: impl Into<PathBuf>) -> Self {
        self.attachments.push(path.into());
        self
    }

    /// Attach every file named by its absolute local path.
    #[must_use]
    pub fn attachments<I, P>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: Into<PathBuf>,
    {
        self.attachments.extend(paths.into_iter().map(Into::into));
        self
    }

    /// The product's extra fields as a JSON object's text, carried verbatim beside the three
    /// document fields.
    #[must_use]
    pub fn extra_fields(mut self, fields: impl Into<String>) -> Self {
        self.extra = Some(fields.into());
        self
    }
}

/// Validate the product's extra fields as a JSON object and return its raw members without the
/// outer braces, so they can be spliced verbatim.
fn extra_members(text: &str) -> Result<String, MessageError> {
    let mut reserved = None;
    let mut deserializer = serde_json::Deserializer::from_str(text);
    match deserializer.deserialize_map(ExtraVisitor {
        reserved: &mut reserved,
    }) {
        Ok(()) => {
            deserializer.end().map_err(|_| MessageError::Extra {
                reason: ExtraFieldsError::NotJson,
            })?;
            let trimmed = text.trim();
            let inner = &trimmed[1..trimmed.len() - 1];
            Ok(if inner.trim().is_empty() {
                String::new()
            } else {
                inner.to_owned()
            })
        }
        Err(error) => {
            if let Some(key) = reserved {
                return Err(MessageError::Extra {
                    reason: ExtraFieldsError::ReservedKey { key },
                });
            }
            Err(MessageError::Extra {
                reason: if error.classify() == serde_json::error::Category::Data {
                    ExtraFieldsError::NotObject
                } else {
                    ExtraFieldsError::NotJson
                },
            })
        }
    }
}

/// Walks the extra fields' top-level keys without building their values.
struct ExtraVisitor<'a> {
    reserved: &'a mut Option<String>,
}

impl<'de> Visitor<'de> for ExtraVisitor<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if matches!(key.as_str(), "id" | "content" | "attachments") {
                *self.reserved = Some(key);
                return Err(de::Error::custom("reserved key"));
            }
            map.next_value::<IgnoredAny>()?;
        }
        Ok(())
    }
}

/// Validate the product's attachment paths at send time: each absolute, ordinary and existing,
/// with a bare name and a total size at most one gibibyte.
fn draft_attachments(paths: &[PathBuf]) -> Result<Vec<Attachment>, MessageError> {
    let mut attachments = Vec::with_capacity(paths.len());
    let mut total = 0u64;
    for path in paths {
        if !path.is_absolute() {
            return Err(AttachmentError::Relative { path: path.clone() }.into());
        }
        let path_text = path
            .to_str()
            .ok_or_else(|| AttachmentError::NotUtf8 { path: path.clone() })?
            .to_owned();
        let handle = match crate::durable::open_no_follow(path) {
            Ok(handle) => handle,
            Err(_) if is_symlink(path) => {
                return Err(AttachmentError::NotFile { path: path.clone() }.into());
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(AttachmentError::Missing { path: path.clone() }.into());
            }
            Err(_) => return Err(AttachmentError::Unreadable { path: path.clone() }.into()),
        };
        let metadata = crate::durable::ordinary_metadata(&handle)
            .ok_or_else(|| AttachmentError::NotFile { path: path.clone() })?;
        let size = metadata.len();
        let next = total.checked_add(size);
        let Some(next) = next.filter(|next| *next <= MAX_FILE_BYTES) else {
            return Err(AttachmentError::TotalTooLarge {
                bytes: total.saturating_add(size),
                limit: MAX_FILE_BYTES,
            }
            .into());
        };
        total = next;
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| document::bare_name(name))
            .ok_or_else(|| AttachmentError::InvalidName { path: path.clone() })?;
        attachments.push(Attachment {
            path: path_text,
            name: name.to_owned(),
            size,
        });
    }
    if !attachments.is_empty() {
        let bytes = document::attachments_len(&attachments);
        if bytes > MAX_ATTACHMENT_METADATA_BYTES {
            return Err(AttachmentError::MetadataTooLarge {
                bytes,
                limit: MAX_ATTACHMENT_METADATA_BYTES,
            }
            .into());
        }
    }
    Ok(attachments)
}

/// Whether `path` itself is a symbolic link, which `open_no_follow` refuses as an I/O fault.
fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink())
}

impl Message {
    /// Validate `document` as a message document whose `id` names `envelope`'s identifier.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub fn new(envelope: Envelope, document: impl Into<String>) -> Result<Self, MessageError> {
        let document = document.into();
        let parsed = Document::parse(&document).map_err(|error| MessageError::Document {
            detail: error.to_string(),
        })?;
        Self::from_parsed(envelope, document, &parsed)
    }

    /// Build from a document already parsed for the wire, carrying a copy of its attachment
    /// metadata.
    pub(crate) fn from_parsed(
        envelope: Envelope,
        document: String,
        parsed: &Document,
    ) -> Result<Self, MessageError> {
        check_document_id(parsed, &envelope)?;
        Ok(Self {
            envelope,
            document,
            attachments: parsed.attachments.clone().into(),
        })
    }

    /// Build a message from a queue record whose document was already validated when the queue was
    /// scanned, carrying the attachment metadata parsed then.
    pub(crate) fn from_queued(
        envelope: Envelope,
        document: String,
        attachments: Arc<[Attachment]>,
    ) -> Self {
        Self {
            envelope,
            document,
            attachments,
        }
    }

    #[must_use]
    pub const fn envelope(&self) -> &Envelope {
        &self.envelope
    }

    /// The message's JSON document as text.
    #[must_use]
    pub fn document(&self) -> &str {
        &self.document
    }

    pub(crate) fn attachments(&self) -> &[Attachment] {
        &self.attachments
    }

    pub fn encode(&self) -> Result<Vec<u8>, MessageError> {
        wire::encode_message(self)
    }

    /// Decode a wire frame into the message and the document parsed from it.
    pub(crate) fn decode(bytes: &[u8]) -> Result<(Self, Document), MessageError> {
        wire::decode_message(bytes)
    }
}

fn check_document_id(parsed: &Document, envelope: &Envelope) -> Result<(), MessageError> {
    if parsed.id == envelope.id {
        Ok(())
    } else {
        Err(MessageError::Document {
            detail: "the document's id does not match the envelope".to_owned(),
        })
    }
}

impl fmt::Debug for Message {
    /// The envelope and the document's length, never the document.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Message")
            .field("id", &self.envelope.id)
            .field("count", &self.envelope.count)
            .field("composed_at", &self.envelope.composed_at)
            .field("document_len", &self.document.len())
            .finish_non_exhaustive()
    }
}

/// The cause a refused message answer names, as the sender's `message_refused` event reports it.
/// Every permanent refusal outside the floor and a missing supply — a missing, unmapped, unknown
/// or withdrawn/ended right, and any other permanent refusal such as a pair no longer valid — is
/// `Rights`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefusedCause {
    Rights,
    NotSupplied,
    Floor,
}

impl RefusedCause {
    const fn of(refusal: &Refusal) -> Self {
        match refusal {
            Refusal::NotSupplied { .. } => Self::NotSupplied,
            Refusal::Floor { .. } | Refusal::FloorBroken => Self::Floor,
            _ => Self::Rights,
        }
    }

    const fn reason(self) -> &'static str {
        match self {
            Self::Rights => "rights",
            Self::NotSupplied => "not-supplied",
            Self::Floor => "floor",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Answer {
    Taken,
    /// The identifier is one this machine took before; only the peer can say so.
    AlreadyTaken,
    /// The receiver decided against it; `cause` names what refused it and `retry` says whether
    /// asking again later may pass.
    Refused {
        retry: Retry,
        cause: RefusedCause,
    },
    /// The receiving machine's product refused it; the sender drops the message and emits a
    /// refusal event.
    RefusedByProduct,
    Throttled {
        /// How long until the receiver's window turns or its in-flight budget has room, at least
        /// `MIN_THROTTLE_WAIT`.
        retry_after: Duration,
    },
    /// The frame was not one this build reads; nothing was taken.
    Unreadable,
    /// The receiver admitted the message and asks for its attachments on the same stream.
    Ready,
    /// The attachment at `index` could not be delivered; the sender keeps the message queued and
    /// emits a refusal event naming that file.
    AttachmentFailed {
        index: u32,
    },
}

impl Answer {
    pub(crate) fn encode(&self) -> Vec<u8> {
        wire::encode_answer(self)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, MessageError> {
        wire::decode_answer(bytes)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Delivery {
    /// The transport's attested peer: the author, taken from the connection.
    pub sender: Fingerprint,
    pub envelope: Envelope,
    /// The delivered JSON document, with every attachment path already rewritten.
    pub document: String,
    /// How the sender's count moved before this message, when it did not move by one.
    pub gap: Option<Gap>,
}

impl fmt::Debug for Delivery {
    /// The envelope and the document's length, never the document.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Delivery")
            .field("sender", &self.sender)
            .field("envelope", &self.envelope)
            .field("document_len", &self.document.len())
            .field("gap", &self.gap)
            .finish()
    }
}

/// How the sender's count moved before the message being delivered; a declaration, not a promise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Gap {
    Missing {
        count: u64,
    },
    /// The count did not move forward: the sender's queue was lost or restored.
    Rewound,
}

/// What the receiving product decided about one offered message.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Acceptance {
    /// The caller has it durably; the identifier is remembered and the sender is told `taken`.
    Taken,
    /// The caller's product refuses this message; the sender drops it and never offers it again.
    Refused,
}

/// Where a taken message goes. It runs with no lock held, so it may be slow.
pub trait Deliveries: Send + Sync {
    fn deliver(&self, delivery: Delivery) -> Acceptance;
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum QueueState {
    Empty,
    /// There is something queued, but no pair names it yet: neither this machine's binding nor the
    /// far side's claim; it waits here until the product drops or prunes it.
    WaitingForPair,
    Untrusted,
    Throttled {
        /// How long until the receiver's window turns, its in-flight budget has room, or a failed
        /// attachment may be retried, at least `MIN_THROTTLE_WAIT`; a relative wait, counted down
        /// to the moment `state` is called.
        retry_after: Duration,
    },
    /// There is something queued and it may be offered now; the receiver may still refuse it.
    Ready,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sweep {
    pub withdrawn: usize,
}

/// The message layer of one machine, built once per storage root over that root's queues.
pub struct Messages {
    pub(crate) rights: Rights,
    floor: Arc<dyn Floor>,
    moment: Arc<dyn Moment>,
    /// Where an inbound message goes; `None` on a machine that takes none.
    deliveries: Option<Arc<dyn Deliveries>>,
    /// Where a received message's attachments land; `None` on a machine that takes none.
    attachments_dir: Option<PathBuf>,
    runtime: Arc<dyn Runtime>,
    store: MessageStore,
    /// The sender's view of each receiver's throttle: when it may offer again.
    throttled: Mutex<BTreeMap<Fingerprint, Timestamp>>,
    /// The receiver's token buckets, one per peer, in memory only.
    windows: Windows,
    /// The bytes this peer holds in flight across every service, shared with the other layers.
    budget: Arc<Budget>,
    /// Attachment failures already reported to the sender's product, keyed by peer, message and
    /// attachment index, so a file that stays missing is named once rather than on every attempt.
    notified: Mutex<BTreeSet<(Fingerprint, EnvelopeId, u32)>>,
    /// When a message whose attachment failed may be offered again, by peer.
    attachment_retry: Mutex<BTreeMap<Fingerprint, (EnvelopeId, Timestamp)>>,
}

impl fmt::Debug for Messages {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Messages")
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

/// What one service's offer loop keeps between the rounds it retries.
#[derive(Default)]
pub(crate) struct Offering {
    swept: Due,
    /// Whether this waiting spell has already asked for a dial: asking again every round would turn
    /// the queue's poll into a dial per second. The flag clears when the queue is empty.
    asked: bool,
}

/// A delivery that failed; `took` says whether the product accepted the message before the failure,
/// so files it was handed stay where they were published.
struct DeliveryFailure {
    error: MessageError,
    took: bool,
}

impl DeliveryFailure {
    fn untook(error: MessageError) -> Self {
        Self { error, took: false }
    }
}

/// One handled plain offer: its answer (none when another writer holds the queue) and the claim
/// kept alive until the answer is written.
struct Handled {
    answer: Option<Answer>,
    claim: Option<Claim>,
}

impl Messages {
    /// Open the message layer over `root`. The root must exist and is never created: a bad root
    /// must fail loudly, not answer an empty queue. `messages/` is created on the first start, and
    /// a peer whose journal is missing beside its lock marker is refused as [`MessageError::Missing`].
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    #[expect(
        clippy::too_many_arguments,
        reason = "one supply per product surface, named at the one call site that wires them"
    )]
    pub(crate) fn open(
        root: &Path,
        records: RecordStore,
        floor: Arc<dyn Floor>,
        moment: Arc<dyn Moment>,
        deliveries: Option<Arc<dyn Deliveries>>,
        attachments_dir: Option<PathBuf>,
        runtime: Arc<dyn Runtime>,
        budget: Arc<Budget>,
        config: RightsConfig,
    ) -> Result<Self, MessageError> {
        Self::open_staged(
            root,
            records,
            floor,
            moment,
            deliveries,
            attachments_dir,
            runtime,
            budget,
            &Staging::sibling(),
            config,
        )
    }

    /// The same open, sweeping and publishing through `staging`.
    #[expect(
        clippy::too_many_arguments,
        reason = "one supply per product surface, named at the one call site that wires them"
    )]
    pub(crate) fn open_staged(
        root: &Path,
        records: RecordStore,
        floor: Arc<dyn Floor>,
        moment: Arc<dyn Moment>,
        deliveries: Option<Arc<dyn Deliveries>>,
        attachments_dir: Option<PathBuf>,
        runtime: Arc<dyn Runtime>,
        budget: Arc<Budget>,
        staging: &Staging,
        config: RightsConfig,
    ) -> Result<Self, MessageError> {
        let store = MessageStore::open_staged(root, staging)?;
        // The sink and the attachments folder serve receiving a message; `Rights` is built from
        // the same fields, so both agree.
        let supplies = Supplies::messages(deliveries.is_some(), attachments_dir.is_some());
        let rights = Rights::new(records, supplies, config, Arc::clone(&moment));
        Ok(Self {
            rights,
            floor,
            moment,
            deliveries,
            attachments_dir,
            runtime,
            store,
            throttled: Mutex::new(BTreeMap::new()),
            windows: Windows::new(),
            budget,
            notified: Mutex::new(BTreeSet::new()),
            attachment_retry: Mutex::new(BTreeMap::new()),
        })
    }

    pub(crate) fn take_sweep_failures(&self) -> Vec<crate::private::SweepFailure> {
        self.store.take_sweep_failures()
    }

    /// Compose a message document for `peer` and queue it. The record is re-read first, so a
    /// forgotten, untrusted or closed peer is refused before anything is written; the queue
    /// appends it, refusing an identifier already queued for that peer.
    pub(crate) fn send(
        &self,
        peer: &Fingerprint,
        draft: MessageDraft,
    ) -> Result<Envelope, MessageError> {
        if let Some(why) = self.rights.untrusted(peer)? {
            return Err(why.into());
        }
        let id = EnvelopeId::parse_uuid(&draft.id).ok_or(MessageError::Id {
            reason: MessageIdError::NotUuid,
        })?;
        let handed = draft
            .content
            .len()
            .saturating_add(draft.extra.as_deref().map_or(0, str::len));
        if handed > MAX_BODY_BYTES {
            return Err(MessageError::Body {
                bytes: handed,
                limit: MAX_BODY_BYTES,
            });
        }
        let extra = match draft.extra.as_deref() {
            None => String::new(),
            Some(text) => extra_members(text)?,
        };
        let attachments = draft_attachments(&draft.attachments)?;
        let document = Document {
            id_text: draft.id,
            id,
            content: draft.content,
            attachments,
            extra,
        }
        .encode();
        let now = self.moment.now();
        self.store.enqueue(peer, id, now, &document)
    }

    pub fn pending(&self, peer: &Fingerprint) -> Result<Vec<Envelope>, MessageError> {
        self.store.pending(peer)
    }

    /// Rewrite the queue under the next generation, as a write at the ceiling does.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn compact(&self, peer: &Fingerprint) -> Result<(), MessageError> {
        self.store.compact(peer)
    }
    /// Lower the live and file ceilings and the tombstone-record threshold for the workspace rig's
    /// cheap compaction witnesses; production keeps the derived constants.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn set_limits(&self, live_ceiling: u64, file_ceiling: u64, tombstone_records: u64) {
        self.store
            .set_limits(live_ceiling, file_ceiling, tombstone_records);
    }

    /// The identifiers this machine remembers taking from `peer`, oldest first.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn taken(&self, peer: &Fingerprint) -> Result<Vec<EnvelopeId>, MessageError> {
        self.store.taken(peer)
    }

    /// The next queued message for `peer`, document included.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn head(&self, peer: &Fingerprint) -> Result<Option<Message>, MessageError> {
        self.store.head(peer)
    }

    /// Drop one queued message for `peer` by its identifier: it leaves the queue, and an offer
    /// already in flight may still be taken by the far side. An identifier that is not queued
    /// succeeds and does nothing. The product's own queue is not gated by trust.
    pub fn drop_message(&self, peer: &Fingerprint, id: &EnvelopeId) -> Result<(), MessageError> {
        self.store.remove(peer, id)?;
        self.forget_message(peer, *id);
        Ok(())
    }

    /// Drop every queued message for `peer` that has waited longer than `older_than`, measured on
    /// this machine's clock from when it was queued. The product's own queue is not gated by
    /// trust. Returns how many messages were dropped.
    pub fn prune(&self, peer: &Fingerprint, older_than: Duration) -> Result<usize, MessageError> {
        let now = self.moment.now();
        let removed = self.store.prune(peer, now, older_than)?;
        for id in &removed {
            self.forget_message(peer, *id);
        }
        Ok(removed.len())
    }

    /// Every queued message for `peer`, in queue order, with how long it has waited: the wait is
    /// measured on this machine's clock from when it was queued, a relative wait and not an
    /// instant.
    pub fn waiting(&self, peer: &Fingerprint) -> Result<Vec<Waiting>, MessageError> {
        let now = self.moment.now();
        self.store.waiting(peer, now)
    }

    pub fn state(&self, peer: &Fingerprint) -> Result<QueueState, MessageError> {
        // The gate is read before the queue so a damaged record is reported even when nothing is
        // queued; "nothing to say" still outranks "not allowed".
        let now = self.moment.now();
        let writing = self.rights.writing(peer)?;
        let Some(head_id) = self.store.head_id(peer)? else {
            return Ok(QueueState::Empty);
        };
        Ok(match writing {
            Writing::Allowed(_) => {
                let throttled = self.throttled_until(peer).filter(|until| *until > now);
                let attachment = self
                    .attachment_retry_for(peer, head_id)
                    .filter(|until| *until > now);
                match throttled.into_iter().chain(attachment).max() {
                    Some(until) => QueueState::Throttled {
                        retry_after: until.remaining(now),
                    },
                    None => QueueState::Ready,
                }
            }
            Writing::Unbound => QueueState::WaitingForPair,
            Writing::Untrusted => QueueState::Untrusted,
        })
    }

    /// How many messages wait for `peer`, from one read of its queue, without building envelopes.
    pub(crate) fn pending_count(&self, peer: &Fingerprint) -> Result<usize, MessageError> {
        self.store.depth(peer)
    }

    /// Drop what belongs to a withdrawn peer and age out taken identifiers. Every queue is
    /// visited; one that cannot be swept does not stop the rest, and the first failure is
    /// returned.
    pub fn sweep(&self) -> Result<Sweep, MessageError> {
        let mut total = Sweep::default();
        let mut first = self.store.check_stores().err();
        for peer in self.store.peers()? {
            match self.sweep_peer(&peer) {
                Ok(sweep) => total.withdrawn += sweep.withdrawn,
                // Another writer holds that queue this instant: the next sweep has it.
                Err(MessageError::Busy { .. }) => {}
                Err(error) => {
                    if first.is_none() {
                        first = Some(error);
                    }
                }
            }
        }
        first.map_or(Ok(total), Err)
    }

    /// Offer `peer`'s queue over the pair's live connection, one message at a time. A round that
    /// took nothing off the queue waits `MESSAGE_POLL`, so a peer that resets each stream costs
    /// a round a second, not a spin. The binding exchange runs first, so the first stream is free.
    pub(crate) async fn offer_loop(
        self: Arc<Self>,
        connections: Arc<Connections>,
        endpoint: &Endpoint,
        peer: Fingerprint,
        kept: &mut Offering,
    ) -> Result<Infallible, MessageError> {
        loop {
            let now = self.moment.now();
            if kept.swept.due(now) {
                match self.sweep_peer(&peer) {
                    Ok(_) | Err(MessageError::Busy { .. }) => {}
                    Err(error) => return Err(error),
                }
            }
            let Some(traffic) = connections.traffic(&peer) else {
                // A waiting message is a reason to dial, paced by the pair's retry policy.
                let mut wait = MESSAGE_POLL;
                match self.store.depth(&peer) {
                    Ok(0) => kept.asked = false,
                    Ok(_) => {
                        if !kept.asked {
                            connections.hurry(&peer);
                            kept.asked = true;
                        }
                        let (_, refused) = connections.ensure(endpoint, &peer).await;
                        if matches!(refused, Some(ConnectFailure::NotTrusted { .. })) {
                            // A record that refuses trust is a decision, not a network state.
                            wait = TRUST_POLL;
                        }
                    }
                    Err(error) => return Err(error),
                }
                sleep(&*self.runtime, wait).await;
                continue;
            };
            // The gate before the queue: a pair that may not be spoken to pays for no head read.
            // A failed record read is paced with the pair's episode: the gate answers the fault
            // on file until the policy's wait is over, without reading the file again.
            let writing = match self.rights.writing(&peer) {
                Ok(writing) => writing,
                Err(RightsError::Paced(_)) => {
                    sleep(
                        &*self.runtime,
                        connections.record_pause(&peer, MESSAGE_POLL),
                    )
                    .await;
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            if !matches!(writing, Writing::Allowed(_)) {
                sleep(&*self.runtime, MESSAGE_POLL).await;
                continue;
            }
            if let Some(until) = self.throttled_until(&peer)
                && until > now
            {
                // One round at a time: the throttle is re-checked each round.
                sleep(&*self.runtime, MESSAGE_POLL).await;
                continue;
            }
            // A read takes no lock; `head` refreshes from the append-only journal, so this is its
            // state at the moment the offer starts. The identifier is read first so a failed
            // attachment's wait does not parse a large document every round.
            let Some(head_id) = self.store.head_id(&peer)? else {
                // Nothing is waiting any more, so the next message may ask for a dial.
                kept.asked = false;
                sleep(&*self.runtime, MESSAGE_POLL).await;
                continue;
            };
            if let Some(until) = self.attachment_retry_for(&peer, head_id)
                && until > now
            {
                sleep(&*self.runtime, MESSAGE_POLL).await;
                continue;
            }
            self.clear_stale_attachment_retry(&peer, head_id);
            let message = match self.store.head(&peer) {
                Ok(Some(message)) => message,
                Ok(None) => {
                    kept.asked = false;
                    sleep(&*self.runtime, MESSAGE_POLL).await;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let answer = {
                let _round = traffic.round();
                self.offer(&traffic, &message).await
            };
            let left = self.settle(&peer, &traffic, &message, answer)?;
            // A round that took nothing off the queue waits a round, so a resetting peer costs
            // a second, not a spin through this machine's queue files.
            if !left {
                sleep(&*self.runtime, MESSAGE_POLL).await;
            }
        }
    }

    /// The directory under `root` that holds the queues; [`crate::peer::paths::messages`] names it.
    #[must_use]
    pub(crate) fn dir_in(root: &Path) -> PathBuf {
        store::dir_in(root)
    }

    /// How many message queue files under `root` carry records, for the missing-key probe.
    pub(crate) fn state_in(root: &Path) -> io::Result<usize> {
        store::state_in(root)
    }

    /// The path of `peer`'s queue under `root`; [`crate::peer::paths::message_queue`] names it.
    #[must_use]
    pub(crate) fn path_for(root: &Path, peer: &Fingerprint) -> PathBuf {
        store::path_in(&Self::dir_in(root), peer)
    }

    /// The lock a writer of `peer`'s queue holds; [`crate::peer::paths::message_lock`] names it.
    #[must_use]
    pub(crate) fn lock_path_for(root: &Path, peer: &Fingerprint) -> PathBuf {
        store::lock_in(&Self::dir_in(root), peer)
    }

    /// Sweep one peer's queue: a withdrawn peer's messages are dropped, and taken identifiers age
    /// out.
    fn sweep_peer(&self, peer: &Fingerprint) -> Result<Sweep, MessageError> {
        let now = self.moment.now();
        let withdrawn = self
            .rights
            .reread(peer)?
            .is_some_and(|record| record.is_withdrawn());
        let mut sweep = Sweep::default();
        if withdrawn {
            let dropped = self.store.drop_queue(peer)?;
            for envelope in &dropped {
                self.forget_message(peer, envelope.id());
                event::message_dropped(peer, envelope.id(), envelope.count(), "trust_withdrawn");
            }
            sweep.withdrawn = dropped.len();
        }
        self.store.expire(peer, now)?;
        Ok(sweep)
    }

    /// Apply one offer's answer to the queue, answering whether the head left it. A queue that
    /// cannot be written is not a queue that lost the message, so that refusal goes to whoever
    /// started the service; a permanent refusal's event is emitted before the message leaves.
    fn settle(
        &self,
        peer: &Fingerprint,
        traffic: &Traffic,
        message: &Message,
        answer: Option<Answer>,
    ) -> Result<bool, MessageError> {
        let now = self.moment.now();
        let id = message.envelope().id();
        let count = message.envelope().count();
        let refusal = match answer {
            // The peer took it: the pair's use, and `AlreadyTaken` counts the same.
            Some(Answer::Taken | Answer::AlreadyTaken) => {
                traffic.took();
                None
            }
            // A refusal a retry may pass keeps the message queued; a permanent one drops and
            // emits a refusal event.
            Some(Answer::Refused { retry, .. }) if retry.possible() => {
                if let Some(wait) = retry.wait()
                    && !wait.is_zero()
                {
                    let until = now.plus(wait.clamp(MIN_THROTTLE_WAIT, MESSAGE_WINDOW));
                    self.throttled().insert(*peer, until);
                }
                return Ok(false);
            }
            Some(Answer::Refused { cause, .. }) => Some(cause.reason()),
            Some(Answer::RefusedByProduct) => Some("product"),
            // `Ready` belongs to the attachment handshake and is consumed there; reaching here
            // means the answer is not one this build reads.
            Some(Answer::Unreadable | Answer::Ready) => Some("unreadable"),
            // An attachment failed: the message stays queued and its product is told once which
            // file failed; it is offered again only after the retry wait. An answer naming no
            // attachment of the message is not one this build reads.
            Some(Answer::AttachmentFailed { index }) => {
                if self.note_attachment_failure(peer, message, index) {
                    self.attachment_retry()
                        .insert(*peer, (id, now.plus(ATTACHMENT_RETRY)));
                    return Ok(false);
                }
                Some("unreadable")
            }
            // Nothing left the queue: the peer asked this machine to wait, or no answer came.
            Some(Answer::Throttled { retry_after }) => {
                let until = now.plus(retry_after);
                self.throttled().insert(*peer, until);
                return Ok(false);
            }
            None => return Ok(false),
        };
        if let Some(reason) = refusal {
            event::message_refused(peer, id, count, reason, None);
        }
        match self.store.remove_offered(peer, &id, count) {
            Ok(true) => {
                self.forget_message(peer, id);
                Ok(true)
            }
            Ok(false) | Err(MessageError::Busy { .. }) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Emit one attachment refusal naming the file at `index`, once for that message and file;
    /// answers false when the answer named no attachment of the message.
    fn note_attachment_failure(&self, peer: &Fingerprint, message: &Message, index: u32) -> bool {
        let Some(attachment) = message.attachments().get(index as usize) else {
            return false;
        };
        let key = (*peer, message.envelope().id(), index);
        let fresh = self
            .notified
            .lock()
            .expect("the attachment notices are not poisoned")
            .insert(key);
        if fresh {
            event::message_refused(
                peer,
                message.envelope().id(),
                message.envelope().count(),
                "attachment",
                Some(&attachment.path),
            );
        }
        true
    }

    fn forget_message(&self, peer: &Fingerprint, id: EnvelopeId) {
        self.notified
            .lock()
            .expect("the attachment notices are not poisoned")
            .retain(|(each_peer, each_id, _)| !(each_peer == peer && *each_id == id));
        let mut retry = self.attachment_retry();
        if retry
            .get(peer)
            .is_some_and(|(failed_id, _)| *failed_id == id)
        {
            retry.remove(peer);
        }
    }

    /// The retry wait a failed attachment left for `id`, read without changing the map so a state
    /// projection stays read-only.
    fn attachment_retry_for(&self, peer: &Fingerprint, id: EnvelopeId) -> Option<Timestamp> {
        let retry = self.attachment_retry();
        match retry.get(peer) {
            Some((failed_id, until)) if *failed_id == id => Some(*until),
            _ => None,
        }
    }

    /// Drop a retry wait that belongs to a message no longer at the head, keeping the map bounded.
    fn clear_stale_attachment_retry(&self, peer: &Fingerprint, id: EnvelopeId) {
        let mut retry = self.attachment_retry();
        if retry
            .get(peer)
            .is_some_and(|(failed_id, _)| *failed_id != id)
        {
            retry.remove(peer);
        }
    }

    fn attachment_retry(&self) -> MutexGuard<'_, BTreeMap<Fingerprint, (EnvelopeId, Timestamp)>> {
        self.attachment_retry
            .lock()
            .expect("the attachment retry map is not poisoned")
    }

    /// Answer one offer without attachments whose right and floor are already settled; no answer
    /// means the sender keeps its copy and offers again. The claim, when one was taken, travels
    /// with the answer so a concurrent offer of the same identifier waits until it is written.
    fn handle(
        &self,
        peer: &Fingerprint,
        message: Message,
        (pair, right): (Pair, Right),
        now: Timestamp,
    ) -> Result<Handled, MessageError> {
        let Message {
            envelope, document, ..
        } = message;
        let claim = match self.store.begin(peer, envelope.id())? {
            Begin::AlreadyTaken => {
                return Ok(Handled {
                    answer: Some(Answer::AlreadyTaken),
                    claim: None,
                });
            }
            Begin::Busy => {
                return Ok(Handled {
                    answer: None,
                    claim: None,
                });
            }
            Begin::Claimed(claim) => claim,
        };
        let accepted = self.deliver_document(&claim, peer, envelope, document, now);
        let answer = match accepted {
            Ok(Outcome::Accepted) => Some(Answer::Taken),
            Ok(Outcome::AlreadyTaken) => Some(Answer::AlreadyTaken),
            Ok(Outcome::Refused) => {
                self.refuse_by_product(peer, &pair, &right, envelope.count())?
            }
            Err(DeliveryFailure {
                error: MessageError::Busy { .. },
                ..
            }) => None,
            Err(DeliveryFailure { error, .. }) => return Err(error),
        };
        Ok(Handled {
            answer,
            claim: Some(claim),
        })
    }

    /// Emit the product's refusal event and note the refusal in the queue; `Ok(None)` when another
    /// writer holds the queue, so the caller answers nothing and the sender offers again.
    fn refuse_by_product(
        &self,
        peer: &Fingerprint,
        pair: &Pair,
        right: &Right,
        count: u64,
    ) -> Result<Option<Answer>, MessageError> {
        event::refused(
            pair,
            Some(right.name()),
            Operation::ReceiveMessage,
            &Refusal::Product,
            None,
        );
        match self.store.note_refused(peer, count) {
            Ok(()) => Ok(Some(Answer::RefusedByProduct)),
            Err(MessageError::Busy { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Hand one offered document to the product's delivery handler, answering its outcome. A
    /// panicking handler is an error that ends the service.
    fn deliver_document(
        &self,
        claim: &Claim,
        peer: &Fingerprint,
        envelope: Envelope,
        document: String,
        now: Timestamp,
    ) -> Result<Outcome, DeliveryFailure> {
        let deliveries = self
            .deliveries
            .as_ref()
            .expect("an allowed take has a delivery sink");
        let panicked = Cell::new(false);
        let took = Cell::new(false);
        let accepted = self
            .store
            .accept(claim, peer, envelope, document, now, |delivery| {
                let answer =
                    stream::caught_option(|| deliveries.deliver(delivery)).unwrap_or_else(|| {
                        panicked.set(true);
                        Acceptance::Refused
                    });
                if answer == Acceptance::Taken {
                    took.set(true);
                }
                answer
            });
        if panicked.get() {
            return Err(DeliveryFailure::untook(MessageError::Delivery {
                peer: *peer,
            }));
        }
        accepted.map_err(|error| DeliveryFailure {
            error,
            took: took.get(),
        })
    }

    fn throttled_until(&self, peer: &Fingerprint) -> Option<Timestamp> {
        self.throttled().get(peer).copied()
    }

    fn throttled(&self) -> MutexGuard<'_, BTreeMap<Fingerprint, Timestamp>> {
        self.throttled
            .lock()
            .expect("the throttle map is not poisoned")
    }
}

impl Messages {
    /// Answer one offer on `send`/`recv`, whose first bytes are `prefix`. The offer is counted
    /// against the peer's window before its frame is read, so a peer that stalls still spends one;
    /// a frame this build cannot read is answered unreadable.
    #[expect(
        clippy::too_many_lines,
        reason = "one offer's read, admission and dispatch stay in one place so their order is visible"
    )]
    pub(crate) async fn receive(
        &self,
        peer: Fingerprint,
        mut send: SendStream,
        mut recv: RecvStream,
        prefix: Vec<u8>,
    ) -> Result<(), MessageError> {
        let now = self.moment.now();
        let deadline = self.runtime.now() + MESSAGE_BUDGET;
        if let Some(retry_after) =
            self.windows
                .admit(&peer, now, MESSAGE_WINDOW, MAX_OFFERS_PER_WINDOW)
        {
            return reply(
                &*self.runtime,
                &mut send,
                &Answer::Throttled { retry_after },
                deadline,
            )
            .await;
        }
        let head = match stream::read_frame_head(
            &*self.runtime,
            &mut recv,
            wire::MESSAGE_MAGIC,
            MAX_MESSAGE_BYTES,
            prefix,
            deadline,
        )
        .await
        {
            Ok(head) => head,
            // A frame whose bytes this build does not read is answered `unreadable`; a stream
            // that was lost or stalled is left unanswered, so the sender keeps its copy.
            Err(stream::FrameFault::Malformed) => {
                return reply(&*self.runtime, &mut send, &Answer::Unreadable, deadline).await;
            }
            Err(stream::FrameFault::Lost | stream::FrameFault::NotReached) => return Ok(()),
        };
        // The right and the floor are settled before the budget, so a peer without the right the
        // product mapped to receiving a message gets the ordinary refusal whatever the budget
        // holds.
        let Some(allowed) = self
            .admit(
                self.rights.may_take_message(&peer, &*self.floor, now),
                &*self.runtime,
                &mut send,
                deadline,
            )
            .await?
        else {
            return Ok(());
        };
        let Some(_charge) = self.budget.charge(&peer, Direction::Inbound, head.total) else {
            return reply(
                &*self.runtime,
                &mut send,
                &Answer::Throttled {
                    retry_after: BUDGET_RETRY,
                },
                deadline,
            )
            .await;
        };
        let bytes = match stream::read_frame_body(
            &*self.runtime,
            &mut recv,
            head.bytes,
            head.total,
            deadline,
        )
        .await
        {
            Ok(bytes) => bytes,
            Err(stream::FrameFault::Malformed) => {
                return reply(&*self.runtime, &mut send, &Answer::Unreadable, deadline).await;
            }
            Err(stream::FrameFault::Lost | stream::FrameFault::NotReached) => return Ok(()),
        };
        let Ok((message, parsed)) = Message::decode(&bytes) else {
            return reply(&*self.runtime, &mut send, &Answer::Unreadable, deadline).await;
        };
        drop(bytes);
        if message.attachments().is_empty() {
            let handled = self.handle(&peer, message, allowed, now)?;
            if let Some(answer) = handled.answer {
                let _ = reply(&*self.runtime, &mut send, &answer, deadline).await;
            }
            drop(handled.claim);
            return Ok(());
        }
        // An identifier the receiver already took is answered as taken before the attachments
        // operation is admitted: the id is the message's identity, and a later withdrawal of the
        // attachments right does not make a message the product already took new. Any hidden files
        // a crashed earlier attempt left for it are removed, leaving published files alone.
        let claim = match self.store.begin(&peer, message.envelope().id())? {
            Begin::AlreadyTaken => {
                self.clear_attachment_hidden(&peer, &message);
                return reply(&*self.runtime, &mut send, &Answer::AlreadyTaken, deadline).await;
            }
            Begin::Busy => return Ok(()),
            Begin::Claimed(claim) => claim,
        };
        // A message with attachments needs the attachments operation too, admitted before any
        // attachment byte moves.
        if self
            .admit(
                self.rights.may_take_attachments(&peer, &*self.floor, now),
                &*self.runtime,
                &mut send,
                deadline,
            )
            .await?
            .is_none()
        {
            return Ok(());
        }
        self.receive_attachments(
            &peer, &message, parsed, allowed, now, deadline, claim, send, recv,
        )
        .await
    }

    /// Remove the hidden files of a message the receiver already took, leaving any published file
    /// the product owns.
    fn clear_attachment_hidden(&self, peer: &Fingerprint, message: &Message) {
        let Some(dir) = self.attachments_dir.as_deref() else {
            return;
        };
        let slots = attachment_slots(message.attachments());
        for index in slots.indices {
            let place = files::attachment_place(dir, peer, message.envelope().id(), index);
            let _ = files::remove_place(&place);
        }
    }

    /// Admit one guarded receive operation, answering a refusal or unbound on the stream; `None`
    /// means the stream was answered (or unbound) and the caller should stop.
    async fn admit(
        &self,
        admission: Result<Admission, RightsError>,
        runtime: &dyn Runtime,
        send: &mut SendStream,
        deadline: std::time::Instant,
    ) -> Result<Option<(Pair, Right)>, MessageError> {
        match admission {
            Ok(Admission::Allowed { pair, right, .. }) => Ok(Some((pair, right))),
            Ok(Admission::Refused(refusal)) => {
                reply(
                    runtime,
                    send,
                    &Answer::Refused {
                        retry: refusal.retry(),
                        cause: RefusedCause::of(&refusal),
                    },
                    deadline,
                )
                .await?;
                Ok(None)
            }
            Ok(Admission::Unbound) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Receive one message with attachments on `send`/`recv`: admit, plan, resume and receive the
    /// files, verify and publish them, rewrite the document and hand it to the product.
    #[expect(
        clippy::too_many_arguments,
        reason = "one supply per exchange the handler carries, named at its one call site"
    )]
    async fn receive_attachments(
        &self,
        peer: &Fingerprint,
        message: &Message,
        parsed: Document,
        (pair, right): (Pair, Right),
        now: Timestamp,
        deadline: std::time::Instant,
        claim: Claim,
        mut send: SendStream,
        mut recv: RecvStream,
    ) -> Result<(), MessageError> {
        let runtime = &*self.runtime;
        let envelope = *message.envelope();
        let left = deadline.saturating_duration_since(runtime.now());
        if !stream::write_whole(runtime, &mut send, &Answer::Ready.encode(), left).await {
            return Ok(());
        }
        let attachments = message.attachments();
        let plan = match read_plan(runtime, &mut recv, attachments, deadline).await {
            None => return Ok(()),
            Some(Err(answer)) => {
                resume_failure(runtime, &mut send, &answer, deadline).await;
                return Ok(());
            }
            Some(Ok(plan)) => plan,
        };
        // The supplies refuse an attachments take when no folder is configured.
        let dir = self
            .attachments_dir
            .as_deref()
            .expect("an admitted attachments take has an attachments directory");
        let (partials, finals, delivered) = match receive_files(
            runtime, dir, peer, message, &plan, &mut send, &mut recv, deadline,
        )
        .await
        {
            FilesOutcome::Ready {
                partials,
                finals,
                delivered,
            } => (partials, finals, delivered),
            FilesOutcome::Lost => return Ok(()),
            FilesOutcome::Failed {
                answer,
                resume_slot,
            } => {
                if resume_slot {
                    resume_failure(runtime, &mut send, &answer, deadline).await;
                } else {
                    let _ = final_answer(runtime, &mut send, &answer, deadline).await;
                }
                return Ok(());
            }
        };
        let Some(document) = rewritten_document(parsed, delivered) else {
            discard(&partials, &finals);
            let _ = final_answer(runtime, &mut send, &Answer::Unreadable, deadline).await;
            return Ok(());
        };
        let answer = match self.deliver_document(&claim, peer, envelope, document, now) {
            Ok(Outcome::Accepted) => {
                remove_partials(&partials);
                Answer::Taken
            }
            Ok(Outcome::AlreadyTaken) => {
                discard(&partials, &finals);
                Answer::AlreadyTaken
            }
            Ok(Outcome::Refused) => {
                remove_created_finals(&finals);
                match self.refuse_by_product(peer, &pair, &right, envelope.count())? {
                    Some(answer) => {
                        remove_partials(&partials);
                        answer
                    }
                    // Another writer holds the queue: answer nothing and keep the verified
                    // partials, as in the busy case below, so the next offer resumes.
                    None => return Ok(()),
                }
            }
            // Another writer holds the queue: answer nothing, as the plain path does, and let the
            // sender offer again. Files the product took stay published (at-least-once); when it
            // took nothing, the verified partials stay so the next offer resumes from their end,
            // and only the files this attempt created are removed.
            Err(DeliveryFailure {
                error: MessageError::Busy { .. },
                took,
            }) => {
                clean_after_failure(&partials, &finals, took);
                return Ok(());
            }
            Err(DeliveryFailure { error, took }) => {
                clean_after_failure(&partials, &finals, took);
                return Err(error);
            }
        };
        let _ = final_answer(runtime, &mut send, &answer, deadline).await;
        Ok(())
    }

    /// Offer one queued message: the plain offer frame, or the attachment exchange on the same
    /// stream. `None` on any lost connection; a local attachment failure is answered as
    /// [`Answer::AttachmentFailed`] without a wire answer.
    async fn offer(&self, traffic: &Traffic, message: &Message) -> Option<Answer> {
        let runtime = &*self.runtime;
        let connection = traffic.connection();
        if message.attachments().is_empty() {
            let bytes = message.encode().ok()?;
            return offer_plain(runtime, connection, &bytes).await;
        }
        let files = match files::validate_sender(message.attachments()) {
            Ok(files) => files,
            Err(index) => return Some(attachment_failure(index)),
        };
        let bytes = message.encode().ok()?;
        let deadline = runtime.now() + MESSAGE_BUDGET;
        let left = deadline.saturating_duration_since(runtime.now());
        let (mut send, mut recv) = timeout(runtime, left, connection.open_bi()).await?.ok()?;
        let left = deadline.saturating_duration_since(runtime.now());
        if !stream::write_whole(runtime, &mut send, &bytes, left).await {
            let _ = send.reset(VarInt::from_u32(MESSAGE_STOP_CODE));
            return courtesy_answer(runtime, &mut recv, deadline).await;
        }
        let answer = read_answer(runtime, &mut recv, deadline).await?;
        if answer != Answer::Ready {
            let _ = send.finish();
            return Some(answer);
        }
        // The receiver asked for the attachments: only now is hashing their bytes worth doing.
        let slots = attachment_slots(message.attachments());
        let mut digests: HashMap<usize, Digest> = HashMap::new();
        let mut plan_entries = Vec::with_capacity(files.len());
        for (index, file) in files.iter().enumerate() {
            let first = slots.first_of[index];
            let digest = if let Some(digest) = digests.get(&first) {
                *digest
            } else if let Ok(digest) = files::digest_file(file) {
                digests.insert(first, digest);
                digest
            } else {
                let _ = send.reset(VarInt::from_u32(MESSAGE_STOP_CODE));
                return Some(attachment_failure(first));
            };
            plan_entries.push((digest, file.size));
        }
        let plan = wire::encode_plan(&plan_entries);
        let left = deadline.saturating_duration_since(runtime.now());
        if !stream::write_whole(runtime, &mut send, &plan, left).await {
            let _ = send.reset(VarInt::from_u32(MESSAGE_STOP_CODE));
            return None;
        }
        let resume_bytes = stream::read_frame(
            runtime,
            &mut recv,
            wire::RESUME_MAGIC,
            wire::CONTROL_CAP,
            Vec::new(),
            deadline,
        )
        .await
        .ok()?;
        let offsets = match wire::decode_resume(&resume_bytes).ok()? {
            wire::ResumeReply::Offsets(offsets) => offsets,
            wire::ResumeReply::Answer(answer) => {
                let _ = send.finish();
                return Some(answer);
            }
        };
        if offsets.len() != files.len()
            || offsets
                .iter()
                .zip(files.iter())
                .any(|(offset, file)| *offset > file.size)
        {
            let _ = send.reset(VarInt::from_u32(MESSAGE_STOP_CODE));
            return None;
        }
        for (index, (file, offset)) in files.iter().zip(offsets.iter()).enumerate() {
            if slots.first_of[index] != index {
                continue;
            }
            match send_file(runtime, &mut send, &file.path, *offset, file.size, deadline).await {
                Ok(()) => {}
                Err(SendFileFault::Local) => {
                    let _ = send.reset(VarInt::from_u32(MESSAGE_STOP_CODE));
                    return Some(attachment_failure(index));
                }
                Err(SendFileFault::Lost) => {
                    return courtesy_answer(runtime, &mut recv, deadline).await;
                }
            }
        }
        let _ = send.finish();
        read_answer(runtime, &mut recv, deadline).await
    }
}

const MESSAGE_STOP_CODE: u32 = 1;

enum ReceiveFault {
    Done,
    Write,
    Lost,
}

async fn receive_bytes(
    runtime: &dyn Runtime,
    recv: &mut RecvStream,
    partial: &mut files::Partial,
    deadline: std::time::Instant,
) -> ReceiveFault {
    let Ok(mut file) = partial.open_for_write() else {
        return ReceiveFault::Write;
    };
    let deadline = deadline.min(runtime.now() + FILE_WAIT);
    let mut buffer = vec![0u8; FILE_CHUNK];
    while partial.offset < partial.size {
        let left = deadline.saturating_duration_since(runtime.now());
        if left.is_zero() {
            return ReceiveFault::Lost;
        }
        let room = usize::try_from(partial.size - partial.offset)
            .unwrap_or(FILE_CHUNK)
            .min(FILE_CHUNK);
        let read = timeout(
            runtime,
            left.min(FILE_STALL),
            recv.read(&mut buffer[..room]),
        )
        .await;
        match read {
            Some(Ok(Some(count))) if count > 0 => {
                if partial.write(&mut file, &buffer[..count]).is_err() {
                    return ReceiveFault::Write;
                }
            }
            _ => return ReceiveFault::Lost,
        }
    }
    if file.sync_all().is_err() {
        return ReceiveFault::Write;
    }
    ReceiveFault::Done
}

enum SendFileFault {
    Local,
    Lost,
}

async fn send_file(
    runtime: &dyn Runtime,
    send: &mut SendStream,
    path: &Path,
    offset: u64,
    size: u64,
    deadline: std::time::Instant,
) -> Result<(), SendFileFault> {
    let mut file = crate::durable::open_no_follow(path).map_err(|_| SendFileFault::Local)?;
    let metadata = crate::durable::ordinary_metadata(&file).ok_or(SendFileFault::Local)?;
    if metadata.len() != size {
        return Err(SendFileFault::Local);
    }
    file.seek(SeekFrom::Start(offset))
        .map_err(|_| SendFileFault::Local)?;
    let deadline = deadline.min(runtime.now() + FILE_WAIT);
    let mut remaining = size - offset;
    let mut buffer = vec![0u8; FILE_CHUNK];
    while remaining > 0 {
        let left = deadline.saturating_duration_since(runtime.now());
        if left.is_zero() {
            return Err(SendFileFault::Lost);
        }
        let room = usize::try_from(remaining)
            .unwrap_or(FILE_CHUNK)
            .min(FILE_CHUNK);
        let count = file
            .read(&mut buffer[..room])
            .map_err(|_| SendFileFault::Local)?;
        if count == 0 {
            return Err(SendFileFault::Local);
        }
        if !stream::write_whole(runtime, send, &buffer[..count], left.min(FILE_STALL)).await {
            return Err(SendFileFault::Lost);
        }
        remaining -= u64::try_from(count).expect("a chunk fits a u64");
    }
    Ok(())
}

async fn final_answer(
    runtime: &dyn Runtime,
    send: &mut SendStream,
    answer: &Answer,
    deadline: std::time::Instant,
) -> bool {
    let left = deadline.saturating_duration_since(runtime.now());
    if !stream::write_whole(runtime, send, &answer.encode(), left).await {
        return false;
    }
    let _ = send.finish();
    true
}

fn attachment_failure(index: usize) -> Answer {
    Answer::AttachmentFailed {
        index: u32::try_from(index).unwrap_or(u32::MAX),
    }
}

/// Read the sender's attachment plan and check it names the document's attachments: the same
/// count, each recorded size, matching size and digest for entries naming one path, and a total at
/// most one gibibyte. `None` when the stream was lost; `Err` is the plan-stage answer to send.
async fn read_plan(
    runtime: &dyn Runtime,
    recv: &mut RecvStream,
    attachments: &[Attachment],
    deadline: std::time::Instant,
) -> Option<Result<Vec<(Digest, u64)>, Answer>> {
    let bytes = match stream::read_frame(
        runtime,
        recv,
        wire::PLAN_MAGIC,
        wire::CONTROL_CAP,
        Vec::new(),
        deadline,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(stream::FrameFault::Malformed) => return Some(Err(Answer::Unreadable)),
        Err(stream::FrameFault::Lost | stream::FrameFault::NotReached) => return None,
    };
    let Ok(plan) = wire::decode_plan(&bytes) else {
        return Some(Err(Answer::Unreadable));
    };
    if plan.len() != attachments.len() {
        return Some(Err(Answer::Unreadable));
    }
    let slots = attachment_slots(attachments);
    for (index, ((digest, size), attachment)) in plan.iter().zip(attachments).enumerate() {
        if *size != attachment.size {
            return Some(Err(attachment_failure(index)));
        }
        let first = slots.first_of[index];
        if first != index && plan[first] != (*digest, *size) {
            return Some(Err(Answer::Unreadable));
        }
    }
    let mut total = 0u64;
    for (index, (_, size)) in plan.iter().enumerate() {
        total = match total.checked_add(*size) {
            Some(next) if next <= MAX_FILE_BYTES => next,
            _ => return Some(Err(attachment_failure(index))),
        };
    }
    Some(Ok(plan))
}

/// How attachment entries naming the same sender path share one transfer, partial and published
/// file: each duplicate points at its first occurrence.
struct AttachmentSlots {
    first_of: Vec<usize>,
    slot_of: Vec<usize>,
    indices: Vec<usize>,
}

fn attachment_slots(attachments: &[Attachment]) -> AttachmentSlots {
    let mut first_of = Vec::with_capacity(attachments.len());
    let mut slot_of = Vec::with_capacity(attachments.len());
    let mut indices = Vec::new();
    let mut first_by_path: HashMap<&str, (usize, usize)> = HashMap::new();
    for (index, attachment) in attachments.iter().enumerate() {
        if let Some(&(first, slot)) = first_by_path.get(attachment.path.as_str()) {
            first_of.push(first);
            slot_of.push(slot);
        } else {
            let slot = indices.len();
            first_by_path.insert(attachment.path.as_str(), (index, slot));
            first_of.push(index);
            slot_of.push(slot);
            indices.push(index);
        }
    }
    AttachmentSlots {
        first_of,
        slot_of,
        indices,
    }
}

fn open_partials(
    dir: &Path,
    peer: &Fingerprint,
    id: EnvelopeId,
    plan: &[(Digest, u64)],
    indices: &[usize],
) -> Result<Vec<files::Partial>, usize> {
    let mut partials = Vec::with_capacity(indices.len());
    for &index in indices {
        let (digest, size) = plan[index];
        partials.push(files::open_partial(dir, peer, id, index, digest, size).map_err(|_| index)?);
    }
    Ok(partials)
}

/// Verify each slot's source: an intact recorded copy of an earlier attempt (verified by its
/// recorded identity, size and digest) or the partial itself. On a digest failure remove that
/// partial and answer its index.
fn verify_sources(
    dir: &Path,
    partials: &[files::Partial],
    attachments: &[Attachment],
    slots: &AttachmentSlots,
) -> Result<Vec<Option<files::Published>>, usize> {
    let mut reused = Vec::with_capacity(partials.len());
    for (slot, partial) in partials.iter().enumerate() {
        let index = slots.indices[slot];
        if let Some(published) = partial.reuse(dir, &attachments[index].name) {
            reused.push(Some(published));
            continue;
        }
        if !partial.verify() {
            let _ = partial.remove();
            return Err(index);
        }
        reused.push(None);
    }
    Ok(reused)
}

/// Publish every verified partial into `dir` (or reuse its recorded copy), keeping the published
/// files in `finals`; on failure remove what this attempt published and answer the failed
/// attachment's index.
fn publish_partials(
    dir: &Path,
    partials: &[files::Partial],
    attachments: &[Attachment],
    slots: &AttachmentSlots,
    reused: &mut [Option<files::Published>],
    finals: &mut Vec<files::Published>,
) -> Result<Vec<(String, String)>, usize> {
    let mut delivered: Vec<(String, String)> = Vec::with_capacity(attachments.len());
    for (index, attachment) in attachments.iter().enumerate() {
        // A document naming the same sender path twice delivers one file and both attachment
        // entries name it.
        if slots.first_of[index] != index {
            delivered.push(delivered[slots.first_of[index]].clone());
            continue;
        }
        let slot = slots.slot_of[index];
        let published = if let Some(published) = reused[slot].take() {
            published
        } else {
            let Ok(published) = partials[slot].publish(dir, &attachment.name) else {
                remove_created_finals(finals);
                return Err(index);
            };
            published
        };
        let Some(text) = files::path_text(&published.path) else {
            let _ = published.remove_created();
            remove_created_finals(finals);
            return Err(index);
        };
        let name = published.name.clone();
        finals.push(published);
        delivered.push((text, name));
    }
    Ok(delivered)
}

/// The delivered document with every attachment path rewritten, or `None` when it would exceed
/// the document ceiling.
fn rewritten_document(parsed: Document, delivered: Vec<(String, String)>) -> Option<String> {
    let replacements: Vec<(&str, &str)> = parsed
        .attachments
        .iter()
        .zip(&delivered)
        .map(|(attachment, (path, _))| (attachment.path.as_str(), path.as_str()))
        .collect();
    let content = document::rewrite_paths(&parsed.content, &replacements, MAX_DOCUMENT_BYTES)?;
    let new_attachments = parsed
        .attachments
        .iter()
        .zip(delivered)
        .map(|(attachment, (path, name))| Attachment {
            path,
            name,
            size: attachment.size,
        })
        .collect();
    let document = parsed.rewritten(content, new_attachments).encode();
    (document.len() <= MAX_DOCUMENT_BYTES).then_some(document)
}

/// The outcome of receiving, verifying and publishing one message's attachments after its plan.
enum FilesOutcome {
    /// Every attachment is published; the partials and finals remain for the delivery outcome.
    Ready {
        partials: Vec<files::Partial>,
        finals: Vec<files::Published>,
        delivered: Vec<(String, String)>,
    },
    /// The stream was lost; nothing is answered.
    Lost,
    /// A failure ended the exchange with `answer`; `resume_slot` sends it in the plan-stage resume
    /// frame instead of as a final answer.
    Failed { answer: Answer, resume_slot: bool },
}

#[expect(
    clippy::too_many_arguments,
    reason = "one supply per exchange step, named at its one call site"
)]
async fn receive_files(
    runtime: &dyn Runtime,
    dir: &Path,
    peer: &Fingerprint,
    message: &Message,
    plan: &[(Digest, u64)],
    send: &mut SendStream,
    recv: &mut RecvStream,
    deadline: std::time::Instant,
) -> FilesOutcome {
    let id = message.envelope().id();
    let attachments = message.attachments();
    let slots = attachment_slots(attachments);
    let mut partials = match open_partials(dir, peer, id, plan, &slots.indices) {
        Ok(partials) => partials,
        Err(index) => {
            return FilesOutcome::Failed {
                answer: attachment_failure(index),
                resume_slot: true,
            };
        }
    };
    let slot_offsets: Vec<u64> = partials.iter().map(|partial| partial.offset).collect();
    // The sender's plan has one entry per attachment; a duplicate path repeats its first slot's
    // offset and its bytes travel once.
    let offsets: Vec<u64> = slots
        .slot_of
        .iter()
        .map(|slot| slot_offsets[*slot])
        .collect();
    let left = deadline.saturating_duration_since(runtime.now());
    if !stream::write_whole(runtime, send, &wire::encode_resume(&offsets), left).await {
        return FilesOutcome::Lost;
    }
    for (slot, partial) in partials.iter_mut().enumerate() {
        match receive_bytes(runtime, recv, partial, deadline).await {
            ReceiveFault::Done => {}
            ReceiveFault::Write => {
                let _ = recv.stop(VarInt::from_u32(MESSAGE_STOP_CODE));
                return FilesOutcome::Failed {
                    answer: attachment_failure(slots.indices[slot]),
                    resume_slot: false,
                };
            }
            ReceiveFault::Lost => return FilesOutcome::Lost,
        }
    }
    let mut reused = match verify_sources(dir, &partials, attachments, &slots) {
        Ok(reused) => reused,
        Err(index) => {
            return FilesOutcome::Failed {
                answer: attachment_failure(index),
                resume_slot: false,
            };
        }
    };
    let mut finals = Vec::with_capacity(partials.len());
    let delivered = match publish_partials(
        dir,
        &partials,
        attachments,
        &slots,
        &mut reused,
        &mut finals,
    ) {
        Ok(delivered) => delivered,
        Err(index) => {
            return FilesOutcome::Failed {
                answer: attachment_failure(index),
                resume_slot: false,
            };
        }
    };
    FilesOutcome::Ready {
        partials,
        finals,
        delivered,
    }
}

/// Remove every hidden file one message's attempt left behind: its partials, state, copies and
/// publish markers.
fn remove_partials(partials: &[files::Partial]) {
    for partial in partials {
        let _ = partial.remove();
    }
}

/// Remove the published files this attempt created, leaving any file the product may already own.
fn remove_created_finals(finals: &[files::Published]) {
    for final_file in finals {
        let _ = final_file.remove_created();
    }
}

/// Remove the files this attempt published and its partials, leaving any reused earlier copy,
/// which may already belong to the product.
fn discard(partials: &[files::Partial], finals: &[files::Published]) {
    remove_created_finals(finals);
    remove_partials(partials);
}

/// After a delivery failure, files the product took stay published and the hidden partials are
/// removed; when it took nothing, only the files this attempt created are removed and the
/// verified partials stay so the next offer resumes from them.
fn clean_after_failure(partials: &[files::Partial], finals: &[files::Published], took: bool) {
    if took {
        remove_partials(partials);
    } else {
        remove_created_finals(finals);
    }
}

/// Answer at the plan stage in the resume slot the sender is reading.
async fn resume_failure(
    runtime: &dyn Runtime,
    send: &mut SendStream,
    answer: &Answer,
    deadline: std::time::Instant,
) {
    let bytes = wire::encode_resume_failure(answer);
    let left = deadline.saturating_duration_since(runtime.now());
    if stream::write_whole(runtime, send, &bytes, left).await {
        let _ = send.finish();
    }
}

async fn offer_plain(
    runtime: &dyn Runtime,
    connection: &Connection,
    bytes: &[u8],
) -> Option<Answer> {
    let deadline = runtime.now() + MESSAGE_BUDGET;
    let (mut send, mut recv) = timeout(runtime, MESSAGE_BUDGET, connection.open_bi())
        .await?
        .ok()?;
    let left = deadline.saturating_duration_since(runtime.now());
    if !stream::write_whole(runtime, &mut send, bytes, left).await {
        return courtesy_answer(runtime, &mut recv, deadline).await;
    }
    let _ = send.finish();
    read_answer(runtime, &mut recv, deadline).await
}

/// Read an answer after a write failed: the receiver may have answered the opening it saw before
/// the whole body could be written. Bounded by what is left of the exchange and at most one
/// request budget, as `stream::exchange` does.
async fn courtesy_answer(
    runtime: &dyn Runtime,
    recv: &mut RecvStream,
    deadline: std::time::Instant,
) -> Option<Answer> {
    let left = deadline
        .saturating_duration_since(runtime.now())
        .min(REQUEST_BUDGET);
    read_answer(runtime, recv, runtime.now() + left).await
}

async fn read_answer(
    runtime: &dyn Runtime,
    recv: &mut RecvStream,
    deadline: std::time::Instant,
) -> Option<Answer> {
    let bytes = stream::read_frame(
        runtime,
        recv,
        wire::ANSWER_MAGIC,
        ANSWER_WIRE_BYTES,
        Vec::new(),
        deadline,
    )
    .await
    .ok()?;
    Answer::decode(&bytes).ok()
}

/// Write one answer back, bounded like every other wait this crate makes. Always answers `Ok(())`,
/// so a caller can tail-return the call.
async fn reply(
    runtime: &dyn Runtime,
    send: &mut SendStream,
    answer: &Answer,
    deadline: std::time::Instant,
) -> Result<(), MessageError> {
    let left = deadline.saturating_duration_since(runtime.now());
    if stream::write_whole(runtime, send, &answer.encode(), left).await {
        let _ = send.finish();
    }
    Ok(())
}

/// Which refusal names a record `trusted` rejects: `trusted` decides, this only names the reason.
impl From<Untrusted> for MessageError {
    fn from(why: Untrusted) -> Self {
        Self::Refused(why.into())
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum MessageError {
    RootMissing {
        path: PathBuf,
    },
    Io {
        path: PathBuf,
        source: io::Error,
    },
    Insecure {
        path: PathBuf,
        reason: Insecurity,
    },
    /// The bytes of a file in `messages/` are not a queue: its own faults plus the framing's.
    Malformed {
        path: PathBuf,
        reason: MessageMalformed,
    },
    /// The queue was created, its journal disappeared and its lock marker remains: damage, not a
    /// fresh queue.
    Missing {
        journal: PathBuf,
        lock: PathBuf,
    },
    /// The queue would be larger than its bound.
    TooLarge {
        path: PathBuf,
        bytes: u64,
    },
    Full {
        peer: Fingerprint,
        limit: usize,
    },
    /// The pair is not working: not paired, trust withdrawn, closed, or a floor refusal.
    Refused(Refusal),
    Body {
        bytes: usize,
        limit: usize,
    },
    /// Another writer holds this peer's queue; nothing changed, so the call is worth repeating.
    Busy {
        peer: Fingerprint,
    },
    /// The caller's [`Deliveries::deliver`] panicked; the message stays queued, the service stops.
    Delivery {
        peer: Fingerprint,
    },
    /// The peer's record refused, in its own words: a record that cannot be parsed keeps its cause.
    Record(RecordError),
    Rights(RightsError),
    /// The bytes are not a frame this layer writes; a frame's refusal is the sender's to mend.
    Frame {
        reason: FramingFault,
    },
    /// The product's identifier is not a UUID in its standard hyphenated text form.
    Id {
        reason: MessageIdError,
    },
    /// Another message with this identifier is already queued for the peer.
    DuplicateId {
        id: EnvelopeId,
    },
    /// The product's extra fields are not a JSON object or use a reserved key.
    Extra {
        reason: ExtraFieldsError,
    },
    /// An attachment the product named could not be queued.
    Attachment {
        reason: AttachmentError,
    },
    /// The bytes are not a message document this build can read.
    Document {
        detail: String,
    },
}

/// Why a message identifier was refused at send.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageIdError {
    NotUuid,
}

impl MessageIdError {
    #[must_use]
    pub const fn retry(&self) -> Retry {
        Retry::Never
    }

    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        false
    }
}

impl fmt::Display for MessageIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotUuid => f.write_str("a message id must be a UUID in hyphenated text form"),
        }
    }
}

impl std::error::Error for MessageIdError {}

/// Why the product's extra fields were refused at send.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExtraFieldsError {
    NotJson,
    NotObject,
    ReservedKey { key: String },
}

impl ExtraFieldsError {
    #[must_use]
    pub const fn retry(&self) -> Retry {
        Retry::Never
    }

    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        false
    }
}

impl fmt::Display for ExtraFieldsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotJson => f.write_str("the extra fields are not JSON"),
            Self::NotObject => f.write_str("the extra fields are not a JSON object"),
            Self::ReservedKey { key } => {
                write!(f, "the extra fields use the reserved key `{key}`")
            }
        }
    }
}

impl std::error::Error for ExtraFieldsError {}

/// Why an attachment the product named was refused at send.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttachmentError {
    /// The path is not absolute.
    Relative { path: PathBuf },
    /// No file exists at the path.
    Missing { path: PathBuf },
    /// The path's metadata could not be read.
    Unreadable { path: PathBuf },
    /// The path is not an ordinary file.
    NotFile { path: PathBuf },
    /// The path is not UTF-8 text.
    NotUtf8 { path: PathBuf },
    /// The file's name is not one ordinary `FolderPath` component.
    InvalidName { path: PathBuf },
    /// The attached files' total size is more than one gibibyte.
    TotalTooLarge { bytes: u64, limit: u64 },
    /// The encoded attachment metadata is more than the metadata ceiling.
    MetadataTooLarge { bytes: usize, limit: usize },
}

impl AttachmentError {
    #[must_use]
    pub const fn retry(&self) -> Retry {
        Retry::Never
    }

    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        false
    }
}

impl fmt::Display for AttachmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Relative { path } => {
                write!(f, "{}: an attachment path must be absolute", path.display())
            }
            Self::Missing { path } => {
                write!(f, "{}: the attachment does not exist", path.display())
            }
            Self::Unreadable { path } => {
                write!(f, "{}: the attachment could not be read", path.display())
            }
            Self::NotFile { path } => write!(
                f,
                "{}: the attachment is not an ordinary file",
                path.display()
            ),
            Self::NotUtf8 { path } => write!(
                f,
                "{}: the attachment path is not UTF-8 text",
                path.display()
            ),
            Self::InvalidName { path } => write!(
                f,
                "{}: the attachment has no ordinary file name",
                path.display()
            ),
            Self::TotalTooLarge { bytes, limit } => {
                write!(f, "the attachments total {bytes} bytes, more than {limit}")
            }
            Self::MetadataTooLarge { bytes, limit } => write!(
                f,
                "the attachment metadata is {bytes} bytes, more than {limit}"
            ),
        }
    }
}

impl std::error::Error for AttachmentError {}

impl From<AttachmentError> for MessageError {
    fn from(reason: AttachmentError) -> Self {
        Self::Attachment { reason }
    }
}

impl MessageError {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::Io { source, .. } => io_retry(source),
            Self::Insecure { reason, .. } => reason.retry(),
            Self::Full { .. } | Self::Delivery { .. } => Retry::Later,
            Self::Refused(refusal) => refusal.retry(),
            Self::Busy { .. } => Retry::Now,
            Self::Record(error) => error.retry(),
            Self::Rights(error) => error.retry(),
            Self::RootMissing { .. }
            | Self::Malformed { .. }
            | Self::Missing { .. }
            | Self::TooLarge { .. }
            | Self::Body { .. }
            | Self::Frame { .. }
            | Self::Id { .. }
            | Self::DuplicateId { .. }
            | Self::Extra { .. }
            | Self::Attachment { .. }
            | Self::Document { .. } => Retry::Never,
        }
    }

    /// Whether this is a fault of the moment another attempt may pass: a path unreachable this
    /// instant, a queue another writer holds, a retryable refusal, and each carried error's rule.
    /// Not a mistyped root.
    #[must_use]
    pub(crate) fn deferrable(&self) -> bool {
        match self {
            Self::Io { .. } | Self::Busy { .. } => true,
            Self::Record(error) => error.deferrable(),
            Self::Rights(error) => error.deferrable(),
            Self::Refused(refusal) => refusal.retry().possible(),
            Self::Insecure { reason, .. } => !reason.person_can_help(),
            Self::Malformed { .. }
            | Self::Missing { .. }
            | Self::TooLarge { .. }
            | Self::Full { .. }
            | Self::RootMissing { .. }
            | Self::Body { .. }
            | Self::Delivery { .. }
            | Self::Frame { .. }
            | Self::Id { .. }
            | Self::DuplicateId { .. }
            | Self::Extra { .. }
            | Self::Attachment { .. }
            | Self::Document { .. } => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MessageMalformed {
    /// The file is empty: a write that never landed.
    Empty,
    TooLarge {
        bytes: u64,
    },
    /// The file name is not a queue name.
    Name {
        name: String,
    },
    /// A fault of the bytes themselves, in the framing's own vocabulary.
    Framing(FramingFault),
    /// A record body is not a valid message document.
    Document {
        detail: String,
    },
}

/// The framing's faults, re-exported from `crate::peer::tlv`, the one vocabulary for both formats.
pub use crate::peer::tlv::FramingFault;

impl fmt::Display for MessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootMissing { path } => write!(
                f,
                "{}: the storage root does not exist or is not a directory; it is never created",
                path.display()
            ),
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Insecure { path, reason } => reason.write_finding(f, path),
            Self::Malformed { path, reason } => {
                write!(
                    f,
                    "{} is not a message queue: {reason}; deleting the whole store (the journal \
                     and its lock) forgets its queued messages and taken identifiers",
                    path.display()
                )
            }
            Self::Missing { journal, lock } => write!(
                f,
                "the message queue at {} was created and its journal disappeared while its lock \
                 {} remains; delete the whole store (both {} and {}) to forget its queued \
                 messages and taken identifiers, or restore the journal",
                journal.display(),
                lock.display(),
                journal.display(),
                lock.display()
            ),
            Self::TooLarge { path, bytes } => write!(
                f,
                "{}: the queue would be {bytes} bytes, more than the queue allows; it was not written",
                path.display()
            ),
            Self::Full { peer, limit } => {
                write!(f, "the queue for {peer} already holds {limit} messages")
            }
            Self::Refused(refusal) => refusal.fmt(f),
            Self::Body { bytes, limit } => {
                write!(
                    f,
                    "the content and extra fields together are {bytes} bytes, more than {limit}"
                )
            }
            Self::Busy { peer } => write!(
                f,
                "another writer holds the queue for {peer} this instant; try again"
            ),
            Self::Frame { reason } => {
                write!(f, "the bytes are not what this layer writes: {reason}")
            }
            Self::Delivery { peer } => write!(
                f,
                "the caller's delivery panicked, so the service stopped taking messages from {peer}"
            ),
            Self::Record(error) => write!(f, "the peer's record: {error}"),
            Self::Rights(error) => write!(f, "the decision: {error}"),
            Self::Id { reason } => reason.fmt(f),
            Self::DuplicateId { id } => {
                write!(f, "the message id {id} is already queued for the peer")
            }
            Self::Extra { reason } => reason.fmt(f),
            Self::Attachment { reason } => reason.fmt(f),
            Self::Document { detail } => {
                write!(f, "the message document is not valid: {detail}")
            }
        }
    }
}

impl std::error::Error for MessageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Record(error) => Some(error),
            Self::Rights(error) => Some(error),
            Self::RootMissing { .. }
            | Self::Insecure { .. }
            | Self::Malformed { .. }
            | Self::Missing { .. }
            | Self::TooLarge { .. }
            | Self::Full { .. }
            | Self::Refused(_)
            | Self::Body { .. }
            | Self::Busy { .. }
            | Self::Delivery { .. }
            | Self::Frame { .. }
            | Self::Id { .. }
            | Self::DuplicateId { .. }
            | Self::Extra { .. }
            | Self::Attachment { .. }
            | Self::Document { .. } => None,
        }
    }
}

impl fmt::Display for MessageMalformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("the file is empty"),
            Self::TooLarge { bytes } => write!(
                f,
                "the file is {bytes} bytes, more than {MAX_QUEUE_FILE_BYTES}"
            ),
            Self::Name { name } => write!(
                f,
                "`{name}` is not a message name: 64 lowercase hex characters"
            ),
            Self::Framing(reason) => reason.fmt(f),
            Self::Document { detail } => {
                write!(f, "a record body is not a message document: {detail}")
            }
        }
    }
}

impl From<RecordError> for MessageError {
    /// A record's refusal keeps its own words: shared classes are mapped, the rest carried typed.
    fn from(error: RecordError) -> Self {
        match error {
            RecordError::RootMissing { path } => Self::RootMissing { path },
            RecordError::Io { path, source } => Self::Io { path, source },
            RecordError::Insecure { path, reason } => Self::Insecure { path, reason },
            other => Self::Record(other),
        }
    }
}

impl From<RightsError> for MessageError {
    fn from(error: RightsError) -> Self {
        match error {
            RightsError::Record(error) => error.into(),
            RightsError::Refused(refusal) => Self::Refused(refusal),
            other => Self::Rights(other),
        }
    }
}

impl MessageError {
    /// Whether a person's act can change this: a carried refusal's or malformation's rule. A
    /// permission, read-only, full-disk or wrong-kind I/O fault is a person's to repair, a busy or
    /// temporary one is not, a frame is the sender's to mend, and a missing root, an oversized body,
    /// a panicked delivery and a bad document are not a person's to repair.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Refused(refusal) => refusal.person_can_help(),
            Self::Record(error) => error.person_can_help(),
            Self::Rights(error) => error.person_can_help(),
            Self::Insecure { reason, .. } => reason.person_can_help(),
            Self::Malformed { reason, .. } => reason.person_can_help(),
            Self::Missing { .. }
            | Self::TooLarge { .. }
            | Self::Full { .. }
            | Self::Busy { .. } => true,
            Self::Io { .. } => matches!(self.retry(), Retry::Never),
            Self::Frame { .. }
            | Self::Delivery { .. }
            | Self::RootMissing { .. }
            | Self::Body { .. }
            | Self::Id { .. }
            | Self::DuplicateId { .. }
            | Self::Extra { .. }
            | Self::Attachment { .. }
            | Self::Document { .. } => false,
        }
    }
}

impl MessageMalformed {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed:
    /// a fault of a queue's bytes stays a fault.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        Retry::Never
    }

    /// Whether a person's act can change this: every fault of a queue's bytes is a person's.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        true
    }
}
