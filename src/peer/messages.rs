//! A message one machine sends another: the product's reference, the fields the product supplies
//! for it when it is offered, the JSON document those fields become and what happens to
//! attachments on the way.
//!
//! One record per queued message, one metadata record and sixty-four taken-identifier buckets per
//! peer sit under the message keys of [`crate::peer::keys`]. The product keeps its own message
//! body: it queues an opaque reference up to [`MAX_REFERENCE_BYTES`] and a [`MessageProvider`]
//! supplies the fields when the message is about to be offered, on every attempt. The library
//! never drops a queued message by age on its own: the product decides a queued message's lifetime
//! with [`Messages::drop_message`] and [`Messages::prune`], and [`Messages::waiting`] reports how
//! long each has waited; `TAKEN_RETENTION` ages taken identifiers as the backstop that keeps
//! at-least-once delivery bounded. A message is delivered at least once: `Deliveries::deliver` runs
//! before the identifier is recorded; only a remembered one suppresses, and a permanent refusal,
//! an unfillable reference, invalid fields or exhausted attachment retries drop the message while
//! a refusal a retry may pass keeps it queued: each terminal outcome is recorded on the queue
//! record, reported through the product's [`Outcomes`] callback and a tracing event, and then
//! removed. The message right and the floor are settled before the budget; an offered document is
//! then charged to the peer's shared in-flight budget by its size before it is read, and a document
//! the budget cannot hold is answered `Throttled` with the shortest retry wait. A message with
//! attachments settles its attachments operation once the document names them, before any
//! attachment byte moves, and streams the files on the same stream after the document, resuming
//! from the receiver's offsets, verifying a partial or a previously published copy by digest and
//! reusing a copy only when its recorded identity, size and digest still match.

pub(crate) mod document;
pub(crate) mod files;
pub(crate) mod store;
mod wire;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::convert::Infallible;
use std::fmt;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use quinn::{Connection, Endpoint, RecvStream, Runtime, SendStream, VarInt};

use crate::beacon::{sleep, timeout};
use crate::hex;
use crate::identity::Fingerprint;
use crate::peer::MIN_THROTTLE_WAIT;
use crate::peer::access::{Pair, Right};
use crate::peer::budget::{BUDGET_RETRY, Budget, Direction};
use crate::peer::connect::{Connections, TRUST_POLL, Traffic};
use crate::peer::event;
use crate::peer::file::{Digest, FILE_CHUNK, FILE_STALL, FILE_WAIT, MAX_FILE_BYTES};
use crate::peer::forget::{Epoch, Stale};
use crate::peer::messages::document::{Attachment, Document};
use crate::peer::messages::store::{
    Begin, Claim, Enqueue, MessageStore, Queued, Recorded, RecordedMark,
};
use crate::peer::moment::Moment;
use crate::peer::record::{RecordError, RecordStore, Timestamp, Untrusted};
use crate::peer::recovery::ConnectFailure;
use crate::peer::rights::{
    Admission, Floor, Operation, Refusal, Rights, RightsConfig, RightsError, Supplies, Writing,
};
use crate::peer::storage::{Storage, StorageError};
use crate::peer::store::Damage;
use crate::peer::stream;
use crate::peer::stream::REQUEST_BUDGET;
use crate::peer::sweep::Due;
use crate::peer::window::Windows;
use crate::retry::Retry;

/// The most bytes the product's text and metadata together may have, as the provider hands them
/// over before the document is encoded as JSON.
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// The most bytes the document's attachments array may have.
pub const MAX_ATTACHMENT_METADATA_BYTES: usize = 1024 * 1024;

/// The most bytes a product's message reference may have: an opaque text the product chooses.
pub const MAX_REFERENCE_BYTES: usize = 1024;

/// The smallest attachment object and its separating comma in the metadata array: `path` and
/// `name` are non-empty, so `{"path":"/","name":"a","size":0},` is 33 bytes.
const MIN_ATTACHMENT_ENTRY_BYTES: usize = 33;

/// The most attachments the metadata bound can hold.
pub(crate) const MAX_ATTACHMENTS_BY_METADATA: usize =
    (MAX_ATTACHMENT_METADATA_BYTES - 1) / MIN_ATTACHMENT_ENTRY_BYTES;

/// The most bytes one message document may have: the worst JSON escaping of the text and
/// metadata, the attachment metadata and the fixed fields around them.
pub const MAX_DOCUMENT_BYTES: usize = 6 * MAX_BODY_BYTES + MAX_ATTACHMENT_METADATA_BYTES + 256;

/// The bytes in an envelope's identifier.
pub(crate) const ENVELOPE_ID_BYTES: usize = 16;

pub const MAX_QUEUE: usize = 1024;

/// How many taken identifiers one peer's memory keeps: the newest, oldest forgotten first.
pub const MAX_TAKEN: usize = 65_536;

/// How long a taken identifier is remembered; past it the same message can be delivered again.
pub const TAKEN_RETENTION: Duration = Duration::from_hours(7 * 24);

pub const MESSAGE_WINDOW: Duration = Duration::from_secs(60);

pub const MAX_OFFERS_PER_WINDOW: u32 = 1024;

/// How long the service waits between rounds when there is nothing to offer.
pub(crate) const MESSAGE_POLL: Duration = Duration::from_secs(1);

/// How many times a message whose attachment failed is offered again before it is dropped: the
/// first failed offer plus this many retries.
pub const ATTACHMENT_RETRIES: u32 = 5;

/// How long a message waits after its first attachment failure before it is offered again.
pub const ATTACHMENT_RETRY_FIRST: Duration = Duration::from_secs(5);

/// How much the attachment retry wait grows after each further failure.
pub const ATTACHMENT_RETRY_GROWTH: u32 = 2;

/// The longest wait between two offers of a message whose attachment keeps failing.
pub const ATTACHMENT_RETRY_MAX: Duration = Duration::from_secs(60);

/// The wait after `failures` consecutive attachment failures: the first wait, grown for each
/// further failure, capped at the maximum.
fn attachment_retry_wait(failures: u32) -> Duration {
    ATTACHMENT_RETRY_FIRST
        .saturating_mul(ATTACHMENT_RETRY_GROWTH.saturating_pow(failures.saturating_sub(1)))
        .min(ATTACHMENT_RETRY_MAX)
}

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

/// How many wire identifiers one send may mint before it gives up.
const MINT_ATTEMPTS: usize = 4;

/// The name of an envelope: the 16 bytes of the wire id's UUID text, which a receiver
/// deduplicates on.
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

    /// The wire id's text: the standard lowercase hyphenated UUID form of its bytes, the spelling
    /// the document carries.
    #[must_use]
    pub fn uuid_text(&self) -> String {
        document::uuid_text(self)
    }
}

/// The 32-hex spelling the tracing events carry.
impl fmt::Display for EnvelopeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex::write(f, &self.0)
    }
}

impl fmt::Debug for EnvelopeId {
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

    /// The message's wire id as standard lowercase hyphenated UUID text.
    #[must_use]
    pub fn wire_id(&self) -> String {
        self.id.uuid_text()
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

/// One message as it travels: its envelope, its JSON document and its attachment metadata. The
/// text and metadata are read from the document only when a delivery rewrites its text.
#[derive(Clone, PartialEq, Eq)]
pub struct Message {
    envelope: Envelope,
    document: String,
    attachments: Arc<[Attachment]>,
}

/// The fields a product supplies for one queued message when the message is about to be offered:
/// its text, the absolute paths of its attached files and its optional metadata object as JSON
/// text.
#[derive(Clone, PartialEq, Eq)]
pub struct MessageFields {
    /// The message's text.
    pub text: String,
    /// The files attached to the message, in the order the receiver gets them.
    pub attachments: Vec<PathBuf>,
    /// The product's metadata object as text; it must be one JSON object, crosses the wire
    /// byte-for-byte and is never interpreted by the library.
    pub metadata: Option<String>,
}

impl fmt::Debug for MessageFields {
    /// The lengths, never the text or metadata.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageFields")
            .field("text_len", &self.text.len())
            .field("attachments", &self.attachments.len())
            .field(
                "metadata_len",
                &self.metadata.as_deref().map_or(0, str::len),
            )
            .finish_non_exhaustive()
    }
}

/// The product's message-fields provider: given a queued message's reference, it answers the
/// message's fields as the product's own row holds them now, or `None` when the product can no
/// longer fill that reference. It is called inline when the message is about to be offered and
/// again on every attempt, with no library lock held, on whatever thread is running that work; it
/// may be called concurrently from several threads and must synchronize its own state, and must
/// not block the runtime that drives the machine (blocking on the host's own worker thread is
/// fine).
pub trait MessageProvider: Send + Sync {
    fn fields(&self, reference: &str) -> Option<MessageFields>;
}

/// The product's outcomes callback: each terminal outcome of a queued message that was not taken
/// is reported once with the message's reference and cause, before the queue record is removed.
/// It runs inline on whatever thread is deciding the outcome, with no library lock held, may be
/// called concurrently from several threads and must synchronize its own state, and must not block
/// the runtime driving the machine (blocking on the host's own worker thread is fine); a crash
/// between the report and the removal reports the same outcome again after restart.
pub trait Outcomes: Send + Sync {
    fn outcome(&self, outcome: MessageOutcome);
}

/// One terminal outcome of a queued message that was not taken: its peer, its wire id, the
/// product's reference and the cause.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageOutcome {
    /// The peer the message was queued for.
    pub peer: Fingerprint,
    /// The message's wire id; `id.uuid_text()` is the envelope's wire spelling.
    pub id: EnvelopeId,
    /// The product's reference for the message.
    pub reference: String,
    /// Why the message was refused or dropped.
    pub reason: MessageOutcomeReason,
}

/// Whether an outcome was the receiver's refusal or the sender's drop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MessageOutcomeKind {
    /// The receiver decided against the message: its product refused it, its rights, floor or a
    /// missing supply refused it, or the message was unreadable there.
    Refused,
    /// The message could not go out: the peer's queue was dropped after trust was withdrawn or the
    /// pair was forgotten, the product could no longer fill its reference, its fields failed
    /// validation, or its attachment retries ran out.
    Dropped,
}

/// Why a queued message ended without being taken, in the same vocabulary as the tracing events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MessageOutcomeReason {
    /// The receiving product refused the message.
    Product,
    /// The receiver's rights refused it: a missing, unmapped, unknown, withdrawn or ended right.
    Rights,
    /// The receiver has no supply for the operation: no delivery sink or attachments folder.
    NotSupplied,
    /// The receiver's policy floor refused it.
    Floor,
    /// The receiver could not read the message.
    Unreadable,
    /// The peer's queued messages were dropped after trust was withdrawn.
    TrustWithdrawn,
    /// The product can no longer fill the message's reference.
    Unfillable,
    /// The fields the provider returned failed validation.
    Invalid,
    /// The message's attachment failures used up their bounded retries.
    Attachment,
    /// The pair was forgotten, so a queued message with no recorded decision was dropped.
    /// In-process only: it is never stored or carried on the wire.
    Forgotten,
}

impl MessageOutcomeReason {
    /// Whether the receiver refused the message or the sender dropped it.
    #[must_use]
    pub const fn kind(self) -> MessageOutcomeKind {
        match self {
            Self::Product | Self::Rights | Self::NotSupplied | Self::Floor | Self::Unreadable => {
                MessageOutcomeKind::Refused
            }
            Self::TrustWithdrawn
            | Self::Unfillable
            | Self::Invalid
            | Self::Attachment
            | Self::Forgotten => MessageOutcomeKind::Dropped,
        }
    }

    /// The reason's spelling in the tracing events.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Product => "product",
            Self::Rights => "rights",
            Self::NotSupplied => "not-supplied",
            Self::Floor => "floor",
            Self::Unreadable => "unreadable",
            Self::TrustWithdrawn => "trust_withdrawn",
            Self::Unfillable => "unfillable",
            Self::Invalid => "invalid",
            Self::Attachment => "attachment",
            Self::Forgotten => "forgotten",
        }
    }

    /// Whether a person's act can change this: every cause but the receiving product's own
    /// refusal and a message the receiver could not read.
    #[must_use]
    pub const fn person_can_help(self) -> bool {
        !matches!(self, Self::Product | Self::Unreadable)
    }

    /// Trying the same message again never succeeds: a terminal outcome ends the message.
    #[must_use]
    pub const fn retry(self) -> Retry {
        Retry::Never
    }

    /// The byte a queued record carries for this reason; `None` for the in-process-only reason
    /// that is never stored.
    const fn code(self) -> Option<u8> {
        Some(match self {
            Self::Product => 1,
            Self::Rights => 2,
            Self::NotSupplied => 3,
            Self::Floor => 4,
            Self::Unreadable => 5,
            Self::TrustWithdrawn => 6,
            Self::Unfillable => 7,
            Self::Invalid => 8,
            Self::Attachment => 9,
            Self::Forgotten => return None,
        })
    }

    pub(crate) const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Product,
            2 => Self::Rights,
            3 => Self::NotSupplied,
            4 => Self::Floor,
            5 => Self::Unreadable,
            6 => Self::TrustWithdrawn,
            7 => Self::Unfillable,
            8 => Self::Invalid,
            9 => Self::Attachment,
            _ => return None,
        })
    }
}

impl fmt::Display for MessageOutcomeReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A structural fault of the provider's fields, or the first attachment whose file on this disk
/// failed, with its sender path.
enum FieldsFault {
    Invalid,
    Attachment { path: String },
}

/// The fields' shape judged without the disk: the text, metadata and each attached path's text
/// and base name.
struct FieldsShape {
    text: String,
    metadata: Option<String>,
    attachments: Vec<(String, String, PathBuf)>,
}

/// Check everything about the provider's fields that the files on disk are not needed for.
fn shape_fields(fields: MessageFields) -> Result<FieldsShape, FieldsFault> {
    let metadata_len = fields.metadata.as_deref().map_or(0, str::len);
    if fields.text.len().saturating_add(metadata_len) > MAX_BODY_BYTES
        || fields.attachments.len() > MAX_ATTACHMENTS_BY_METADATA
    {
        return Err(FieldsFault::Invalid);
    }
    if let Some(metadata) = &fields.metadata
        && !document::metadata_object(metadata)
    {
        return Err(FieldsFault::Invalid);
    }
    let mut attachments = Vec::with_capacity(fields.attachments.len());
    for path in fields.attachments {
        if !path.is_absolute() {
            return Err(FieldsFault::Invalid);
        }
        let path_text = path.to_str().ok_or(FieldsFault::Invalid)?.to_owned();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| document::bare_name(name))
            .ok_or(FieldsFault::Invalid)?
            .to_owned();
        attachments.push((path_text, name, path));
    }
    Ok(FieldsShape {
        text: fields.text,
        metadata: fields.metadata,
        attachments,
    })
}

/// Build one message's document and wire message from the fields the provider returned. A
/// structural fault answers `Invalid`, judged even beside a failed file; a file that is missing,
/// unreadable or not an ordinary file answers the first failed attachment's path.
fn fields_message(envelope: &Envelope, fields: MessageFields) -> Result<Message, FieldsFault> {
    let shape = shape_fields(fields)?;
    let mut attachments = Vec::with_capacity(shape.attachments.len());
    let mut first_failure = None;
    let mut total = 0u64;
    for (path_text, name, path) in shape.attachments {
        let size = crate::durable::open_no_follow(&path)
            .ok()
            .and_then(|handle| crate::durable::ordinary_metadata(&handle).map(|m| m.len()));
        let size = if let Some(size) = size {
            total = total.saturating_add(size);
            size
        } else {
            // A failed file still contributes its path and name; a zero size is a lower bound
            // on the metadata it would have added and lets the structural ceilings be judged
            // before the attachment failure is reported.
            if first_failure.is_none() {
                first_failure = Some(FieldsFault::Attachment {
                    path: path_text.clone(),
                });
            }
            0
        };
        attachments.push(Attachment {
            path: path_text,
            name,
            size,
        });
    }
    if total > MAX_FILE_BYTES
        || (!attachments.is_empty()
            && document::attachments_len(&attachments) > MAX_ATTACHMENT_METADATA_BYTES)
    {
        return Err(FieldsFault::Invalid);
    }
    if let Some(failure) = first_failure {
        return Err(failure);
    }
    let document = Document {
        id_text: document::uuid_text(&envelope.id()),
        id: envelope.id(),
        text: shape.text,
        attachments: attachments.clone(),
        metadata: shape.metadata,
    }
    .encode();
    Ok(Message {
        envelope: *envelope,
        document,
        attachments: attachments.into(),
    })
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
}

impl From<RefusedCause> for MessageOutcomeReason {
    fn from(cause: RefusedCause) -> Self {
        match cause {
            RefusedCause::Rights => Self::Rights,
            RefusedCause::NotSupplied => Self::NotSupplied,
            RefusedCause::Floor => Self::Floor,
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
    /// The attachment at `index` could not be delivered; the sender keeps the message queued,
    /// emits a refusal event naming that file and counts a retry, dropping the message once its
    /// bounded retries run out.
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

/// One attachment of a delivered message as the receiver holds it: the sender's file name, the
/// name it was published under in the attachments directory (carrying a collision suffix when
/// one was needed), its size, its SHA-256 digest and the absolute path it was published at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveredAttachment {
    pub name: String,
    pub published: String,
    pub size: u64,
    pub digest: Digest,
    pub path: PathBuf,
}

/// One received message's typed fields before they are handed to the product's delivery sink.
pub(crate) struct Delivered {
    pub text: String,
    pub attachments: Vec<DeliveredAttachment>,
    pub metadata: Option<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Delivery {
    /// The transport's attested peer: the author, taken from the connection.
    pub sender: Fingerprint,
    pub envelope: Envelope,
    /// The message's text, with every attachment path already rewritten for this machine.
    pub text: String,
    /// The message's attachments in the sender's order, published in the attachments directory;
    /// empty when the message names none.
    pub attachments: Vec<DeliveredAttachment>,
    /// The product's metadata object exactly as the sender supplied it, when present.
    pub metadata: Option<String>,
    /// How the sender's count moved before this message, when it did not move by one.
    pub gap: Option<Gap>,
}

impl fmt::Debug for Delivery {
    /// The envelope and the lengths, never the text or metadata.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Delivery")
            .field("sender", &self.sender)
            .field("envelope", &self.envelope)
            .field("text_len", &self.text.len())
            .field("attachments", &self.attachments.len())
            .field(
                "metadata_len",
                &self.metadata.as_deref().map_or(0, str::len),
            )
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

/// Where a taken message goes. It runs inline with no library lock held, on whatever thread is
/// receiving the message; it may be called concurrently from several threads and must synchronize
/// its own state, and must not block the runtime driving the machine (blocking on the host's own
/// worker thread is fine).
pub trait Deliveries: Send + Sync {
    fn deliver(&self, delivery: Delivery) -> Acceptance;
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum QueueState {
    /// No queue record is held for this peer.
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
    /// At least one queue record exists and no gate or throttle holds it back; the receiver may
    /// still refuse it. A damaged queued record still counts as queued here and is skipped by
    /// offering, with its damage reported through the trouble surface until the record is deleted.
    Ready,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sweep {
    pub withdrawn: usize,
}

/// The message layer of one machine, built once over the machine's durable storage.
pub struct Messages {
    pub(crate) rights: Rights,
    floor: Arc<dyn Floor>,
    moment: Arc<dyn Moment>,
    /// Where an inbound message goes; `None` on a machine that takes none.
    deliveries: Option<Arc<dyn Deliveries>>,
    /// Where a terminal outcome of a queued message goes; `None` leaves outcomes to the tracing
    /// events.
    outcomes: Option<Arc<dyn Outcomes>>,
    /// Where a message's fields come from when it is about to be offered; `None` on a machine
    /// that sends nothing.
    provider: Option<Arc<dyn MessageProvider>>,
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
    /// failing sender path, so a file that stays missing is named once rather than on every
    /// attempt while an edited path still gets its own notice.
    notified: Mutex<BTreeSet<(Fingerprint, EnvelopeId, String)>>,
    /// The head message's attachment failures, in memory only: each restart begins the bounded
    /// retries afresh.
    attachment_retry: Mutex<BTreeMap<Fingerprint, AttachmentRetry>>,
}

/// One message's consecutive attachment failures and when it may be offered again.
#[derive(Clone, Copy)]
struct AttachmentRetry {
    id: EnvelopeId,
    failures: u32,
    until: Timestamp,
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
    /// Open the message layer over `storage`; every message record lives there and no path is
    /// opened or created.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    #[expect(
        clippy::too_many_arguments,
        reason = "one supply per product surface, named at the one call site that wires them"
    )]
    pub(crate) fn open(
        storage: Arc<dyn Storage>,
        records: RecordStore,
        floor: Arc<dyn Floor>,
        moment: Arc<dyn Moment>,
        deliveries: Option<Arc<dyn Deliveries>>,
        outcomes: Option<Arc<dyn Outcomes>>,
        provider: Option<Arc<dyn MessageProvider>>,
        attachments_dir: Option<PathBuf>,
        runtime: Arc<dyn Runtime>,
        budget: Arc<Budget>,
        config: RightsConfig,
    ) -> Self {
        let store = MessageStore::open(storage);
        // The sink and the attachments folder serve receiving a message; `Rights` is built from
        // the same fields, so both agree.
        let supplies = Supplies::messages(deliveries.is_some(), attachments_dir.is_some());
        let rights = Rights::new(records, supplies, config, Arc::clone(&moment));
        Self {
            rights,
            floor,
            moment,
            deliveries,
            outcomes,
            provider,
            attachments_dir,
            runtime,
            store,
            throttled: Mutex::new(BTreeMap::new()),
            windows: Windows::new(),
            budget,
            notified: Mutex::new(BTreeSet::new()),
            attachment_retry: Mutex::new(BTreeMap::new()),
        }
    }

    /// One damage report per damaged message record, naming its key, for the state's trouble
    /// projections: a peer-owned record on its peer's trouble, any other at the machine level.
    pub(crate) fn damage(&self) -> Result<Vec<Damage>, MessageError> {
        self.store.damage()
    }

    /// One damage report per damaged message record belonging to `peer`, naming its key.
    pub(crate) fn damage_for(&self, peer: &Fingerprint) -> Result<Vec<Damage>, MessageError> {
        self.store.damage_for(peer)
    }

    /// Erase every message-family record and in-memory trace of `peer`, reporting each queued
    /// message's outcome (or stored decision) before its key is deleted; a panicking outcome
    /// callback returns an error and leaves the keys for a retry.
    pub(crate) fn forget(&self, peer: &Fingerprint) -> Result<bool, MessageError> {
        let (readings, had_keys) = self.store.forget_survey(peer)?;
        let mut found = had_keys;
        if self.throttled().remove(peer).is_some() {
            found = true;
        }
        {
            let mut notified = self
                .notified
                .lock()
                .expect("the attachment notices are not poisoned");
            let before = notified.len();
            notified.retain(|(each, _, _)| each != peer);
            if notified.len() != before {
                found = true;
            }
        }
        if self.attachment_retry().remove(peer).is_some() {
            found = true;
        }
        if self.windows.forget(peer) {
            found = true;
        }
        for reading in readings {
            let reason = reading.decision.unwrap_or(MessageOutcomeReason::Forgotten);
            match reading.reference {
                Some(reference) => {
                    self.report_outcome(peer, reading.envelope, &reference, reason)?;
                }
                None => {
                    event::message_dropped(
                        peer,
                        reading.envelope.id(),
                        reading.envelope.count(),
                        reason.as_str(),
                    );
                }
            }
        }
        if self.store.forget_erase(peer)? {
            found = true;
        }
        Ok(found)
    }

    /// Record one identifier as taken, for the rig to exercise the cap without a wire.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn record_taken(
        &self,
        sender: &Fingerprint,
        id: EnvelopeId,
        count: u64,
        now: Timestamp,
    ) -> Result<bool, MessageError> {
        let epoch = self.rights.epoch(sender);
        match self.store.record(id, count, now, &epoch)? {
            RecordedMark::Stored { already } => Ok(already),
            RecordedMark::Forgotten => Err(MessageError::Refused(Refusal::NotPaired)),
        }
    }

    /// Queue one message for `peer` by the product's reference and answer its envelope. The record
    /// is re-read first, so a forgotten, untrusted or closed peer is refused before anything is
    /// written; queuing needs a message-fields provider and a reference at most
    /// [`MAX_REFERENCE_BYTES`] bytes. The wire id is minted here; the fields are read from the
    /// provider only when the message is about to be offered.
    pub(crate) fn send(
        &self,
        peer: &Fingerprint,
        reference: impl Into<String>,
    ) -> Result<Envelope, MessageError> {
        let epoch = self.rights.epoch(peer);
        if let Some(why) = self.rights.untrusted(peer)? {
            return Err(why.into());
        }
        if self.provider.is_none() {
            return Err(MessageError::NoProvider { peer: *peer });
        }
        let reference = reference.into();
        if reference.len() > MAX_REFERENCE_BYTES {
            return Err(MessageError::Reference {
                bytes: reference.len(),
                limit: MAX_REFERENCE_BYTES,
            });
        }
        let now = self.moment.now();
        for _ in 0..MINT_ATTEMPTS {
            let Some(id) = document::mint_id() else {
                return Err(MessageError::WireId { peer: *peer });
            };
            match self.store.enqueue(id, now, &reference, &epoch)? {
                Enqueue::Enqueued(envelope) => return Ok(envelope),
                Enqueue::Duplicate => {}
            }
        }
        Err(MessageError::WireId { peer: *peer })
    }

    pub fn pending(&self, peer: &Fingerprint) -> Result<Vec<Envelope>, MessageError> {
        self.store.pending(peer)
    }

    /// The identifiers this machine remembers taking from `peer`, oldest first.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn taken(&self, peer: &Fingerprint) -> Result<Vec<EnvelopeId>, MessageError> {
        self.store.taken(peer)
    }

    /// The next queued message for `peer`: its envelope, the product's reference and any stored
    /// decision.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn head(&self, peer: &Fingerprint) -> Result<Option<Queued>, MessageError> {
        self.store.head(peer)
    }

    /// Drop one queued message for `peer` by its identifier: it leaves the queue, and an offer
    /// already in flight may still be taken by the far side. An identifier that is not queued
    /// succeeds and does nothing. The product's own queue is not gated by trust.
    pub fn drop_message(&self, peer: &Fingerprint, id: &EnvelopeId) -> Result<(), MessageError> {
        let epoch = self.rights.epoch(peer);
        self.store.remove(id, &epoch)?;
        self.forget_message(peer, *id);
        Ok(())
    }

    /// Drop every queued message for `peer` that has waited longer than `older_than`, measured on
    /// this machine's clock from when it was queued. The product's own queue is not gated by
    /// trust. Returns how many messages were dropped.
    pub fn prune(&self, peer: &Fingerprint, older_than: Duration) -> Result<usize, MessageError> {
        let now = self.moment.now();
        let epoch = self.rights.epoch(peer);
        let (removed, done) = self.store.prune(now, older_than, &epoch);
        for id in &removed {
            self.forget_message(peer, *id);
        }
        done?;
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
        if self.store.depth(peer)? == 0 {
            return Ok(QueueState::Empty);
        }
        Ok(match writing {
            Writing::Allowed(_) => {
                let throttled = self.throttled_until(peer).filter(|until| *until > now);
                let attachment = match self.attachment_retry_wait(peer) {
                    Some(retry)
                        if retry.until > now && self.store.has_queued_id(peer, retry.id)? =>
                    {
                        Some(retry.until)
                    }
                    _ => None,
                };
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
    /// visited; one that cannot be swept does not stop the rest. A failure that is not a peer's own
    /// damaged record is returned in preference to one; the state's damage scan reports damaged
    /// records on their peer.
    pub fn sweep(&self) -> Result<Sweep, MessageError> {
        let mut total = Sweep::default();
        let mut damage = None;
        let mut other = None;
        for peer in self.store.peers()? {
            let epoch = self.rights.epoch(&peer);
            match self.sweep_peer(&epoch) {
                Ok(sweep) => total.withdrawn += sweep.withdrawn,
                Err(error) if error.is_peer_damage() => {
                    if damage.is_none() {
                        damage = Some(error);
                    }
                }
                Err(error) => {
                    if other.is_none() {
                        other = Some(error);
                    }
                }
            }
        }
        match other.or(damage) {
            Some(error) => Err(error),
            None => Ok(total),
        }
    }

    /// Offer `peer`'s queue over the pair's live connection, one message at a time. A round that
    /// took nothing off the queue waits `MESSAGE_POLL`, so a peer that resets each stream costs
    /// a round a second, not a spin. The binding exchange runs first, so the first stream is free.
    #[expect(
        clippy::too_many_lines,
        reason = "one queue round's gate, fill, offer and settle stay in one place so their order is visible"
    )]
    pub(crate) async fn offer_loop(
        self: Arc<Self>,
        connections: Arc<Connections>,
        endpoint: &Endpoint,
        epoch: Epoch,
        kept: &mut Offering,
    ) -> Result<Infallible, MessageError> {
        let peer = *epoch.peer();
        loop {
            if epoch.stale() {
                return Err(MessageError::Refused(Refusal::NotPaired));
            }
            let now = self.moment.now();
            if kept.swept.due(now) {
                match self.sweep_peer(&epoch) {
                    // A damaged peer-owned record blocks only what needs it; offering continues.
                    Ok(_) | Err(MessageError::Malformed { .. }) => {}
                    Err(error) => return Err(error),
                }
            }
            let head = self.store.head(&peer)?;
            if let Some(queued) = &head
                && queued.decision.is_some()
            {
                // A decided record left behind by a crash reports the same outcome again and is
                // never offered.
                self.report_decided(queued, &epoch)?;
                continue;
            }
            let Some(traffic) = connections.traffic(&peer) else {
                // A waiting message is a reason to dial, paced by the pair's retry policy.
                let mut wait = MESSAGE_POLL;
                if head.is_some() {
                    if !kept.asked {
                        connections.hurry(&epoch);
                        kept.asked = true;
                    }
                    let (_, refused) = connections.ensure_at(endpoint, &epoch).await;
                    if matches!(refused, Some(ConnectFailure::NotTrusted { .. })) {
                        // A record that refuses trust is a decision, not a network state.
                        wait = TRUST_POLL;
                    }
                } else {
                    kept.asked = false;
                }
                sleep(&*self.runtime, wait).await;
                continue;
            };
            // The gate before the queue: a pair that may not be spoken to is never filled or
            // offered. A failed record read is paced with the pair's episode: the gate answers the
            // fault recorded until the policy's wait is over, without reading the record again.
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
            let Some(queued) = head else {
                kept.asked = false;
                self.keep_attachment_retry(&peer, None);
                sleep(&*self.runtime, MESSAGE_POLL).await;
                continue;
            };
            // An attachment failure holds the head while its wait has not passed, and a retry
            // entry for any other message is dropped.
            if let Some(wait) = self.keep_attachment_retry(&peer, Some(queued.envelope.id()))
                && wait.until > now
            {
                sleep(&*self.runtime, MESSAGE_POLL).await;
                continue;
            }
            let message = match self.fill(&queued, &epoch)? {
                None => {
                    // The product can no longer fill the reference: the message is dropped.
                    self.conclude(
                        queued.envelope,
                        &queued.reference,
                        MessageOutcomeReason::Unfillable,
                        &epoch,
                    )?;
                    continue;
                }
                Some(Ok(message)) => message,
                Some(Err(FieldsFault::Invalid)) => {
                    self.conclude(
                        queued.envelope,
                        &queued.reference,
                        MessageOutcomeReason::Invalid,
                        &epoch,
                    )?;
                    continue;
                }
                Some(Err(FieldsFault::Attachment { path })) => {
                    if !self.attachment_failed(
                        queued.envelope,
                        &queued.reference,
                        &path,
                        now,
                        &epoch,
                    )? {
                        sleep(&*self.runtime, MESSAGE_POLL).await;
                    }
                    continue;
                }
            };
            let answer = {
                let _round = traffic.round();
                self.offer(&traffic, &message, &epoch).await
            };
            let left = self.settle(&traffic, &queued.reference, &message, answer, &epoch)?;
            // A round that took nothing off the queue waits a round, so a resetting peer costs
            // a second, not a spin through this machine's queue records.
            if !left {
                sleep(&*self.runtime, MESSAGE_POLL).await;
            }
        }
    }

    /// Sweep one peer's queue: a withdrawn peer's messages are decided dropped, reported and
    /// removed, and taken identifiers age out. A damaged record is reported with the dropped
    /// event and removed without an outcome, since its reference cannot be read.
    fn sweep_peer(&self, epoch: &Epoch) -> Result<Sweep, MessageError> {
        let peer = epoch.peer();
        if epoch.stale() {
            return Ok(Sweep::default());
        }
        let now = self.moment.now();
        let withdrawn = self
            .rights
            .reread(peer)?
            .is_some_and(|record| record.is_withdrawn());
        let mut sweep = Sweep::default();
        if withdrawn {
            let (readings, done) = self.store.queue_readings(peer);
            let mut dropped = 0usize;
            for reading in readings {
                if self.finish(
                    reading.envelope,
                    reading.reference.as_deref(),
                    MessageOutcomeReason::TrustWithdrawn,
                    epoch,
                )? {
                    dropped += 1;
                }
            }
            done?;
            sweep.withdrawn = dropped;
        }
        self.store.expire(now, epoch)?;
        Ok(sweep)
    }

    /// Apply one offer's answer to the queue, answering whether the head left it. A queue record
    /// that cannot be written is not a message that was lost, so that refusal goes to whoever
    /// started the service; a terminal outcome is recorded before its report and event, so a crash
    /// before removal reports it again and never retries the message.
    fn settle(
        &self,
        traffic: &Traffic,
        reference: &str,
        message: &Message,
        answer: Option<Answer>,
        epoch: &Epoch,
    ) -> Result<bool, MessageError> {
        let peer = epoch.peer();
        if epoch.stale() {
            return Ok(false);
        }
        let now = self.moment.now();
        let envelope = *message.envelope();
        let id = envelope.id();
        let count = envelope.count();
        match answer {
            // The peer took it: the pair's use, and `AlreadyTaken` counts the same.
            Some(Answer::Taken | Answer::AlreadyTaken) => {
                traffic.took();
                if self.store.remove_offered(&id, count, epoch)? {
                    self.forget_message(peer, id);
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            // A refusal a retry may pass keeps the message queued; a permanent one is reported and
            // ends the message.
            Some(Answer::Refused { retry, .. }) if retry.possible() => {
                if let Some(wait) = retry.wait()
                    && !wait.is_zero()
                {
                    let until = now.plus(wait.clamp(MIN_THROTTLE_WAIT, MESSAGE_WINDOW));
                    self.throttle_until(until, epoch);
                }
                Ok(false)
            }
            Some(Answer::Refused { cause, .. }) => {
                self.conclude(envelope, reference, cause.into(), epoch)
            }
            Some(Answer::RefusedByProduct) => {
                self.conclude(envelope, reference, MessageOutcomeReason::Product, epoch)
            }
            // `Ready` belongs to the attachment handshake and is consumed there; reaching here
            // means the answer is not one this build reads.
            Some(Answer::Unreadable | Answer::Ready) => {
                self.conclude(envelope, reference, MessageOutcomeReason::Unreadable, epoch)
            }
            // An attachment failed: the product is told once which file failed, and the message
            // holds the head through its retry wait until its bounded retries run out. An answer
            // naming no attachment of the message is not one this build reads.
            Some(Answer::AttachmentFailed { index }) => {
                let Some(attachment) = message.attachments().get(index as usize) else {
                    return self.conclude(
                        envelope,
                        reference,
                        MessageOutcomeReason::Unreadable,
                        epoch,
                    );
                };
                self.attachment_failed(envelope, reference, &attachment.path, now, epoch)
            }
            // Nothing left the queue: the peer asked this machine to wait, or no answer came.
            Some(Answer::Throttled { retry_after }) => {
                let until = now.plus(retry_after);
                self.throttle_until(until, epoch);
                Ok(false)
            }
            None => Ok(false),
        }
    }

    /// Read the head's fields from the provider and build its message: `None` when the product can
    /// no longer fill the reference (or this machine has no provider), `Err` when the provider
    /// panicked.
    fn fill(
        &self,
        queued: &Queued,
        epoch: &Epoch,
    ) -> Result<Option<Result<Message, FieldsFault>>, MessageError> {
        let peer = epoch.peer();
        if epoch.stale() {
            return Ok(None);
        }
        let Some(provider) = self.provider.as_ref() else {
            return Ok(None);
        };
        let Some(fields) =
            epoch.call(|| stream::caught_option(|| provider.fields(&queued.reference)))
        else {
            return Ok(None);
        };
        let Some(fields) = fields else {
            return Err(MessageError::Provider { peer: *peer });
        };
        let Some(fields) = fields else {
            return Ok(None);
        };
        if epoch.stale() {
            return Ok(None);
        }
        Ok(Some(fields_message(&queued.envelope, fields)))
    }

    /// End the head message with `reason`: record the decision on its queue record, report its
    /// outcome and event, then remove the record. Answers whether the head left the queue; a
    /// record that vanished meanwhile is forgotten without an outcome.
    fn conclude(
        &self,
        envelope: Envelope,
        reference: &str,
        reason: MessageOutcomeReason,
        epoch: &Epoch,
    ) -> Result<bool, MessageError> {
        self.finish(envelope, Some(reference), reason, epoch)?;
        Ok(true)
    }

    /// Decide, report, remove and forget one queued message; `None` reports only its event for a
    /// damaged record whose reference cannot be read. Answers whether a decision was reached on a
    /// record that was still there.
    fn finish(
        &self,
        envelope: Envelope,
        reference: Option<&str>,
        reason: MessageOutcomeReason,
        epoch: &Epoch,
    ) -> Result<bool, MessageError> {
        let peer = epoch.peer();
        if epoch.stale() {
            return Ok(false);
        }
        let Some(reference) = reference else {
            event::message_dropped(peer, envelope.id(), envelope.count(), reason.as_str());
            self.store
                .remove_offered(&envelope.id(), envelope.count(), epoch)?;
            self.forget_message(peer, envelope.id());
            return Ok(true);
        };
        let Some(effective) =
            self.store
                .record_outcome(envelope.id(), envelope.count(), reason, epoch)?
        else {
            self.forget_message(peer, envelope.id());
            return Ok(false);
        };
        let Some(reported) =
            epoch.call(|| self.report_outcome(peer, envelope, reference, effective))
        else {
            self.forget_message(peer, envelope.id());
            return Ok(false);
        };
        reported?;
        self.store
            .remove_offered(&envelope.id(), envelope.count(), epoch)?;
        self.forget_message(peer, envelope.id());
        Ok(true)
    }

    /// Report a message whose queue record already holds its decision, after a crash between the
    /// decision and its removal, and remove it.
    fn report_decided(&self, queued: &Queued, epoch: &Epoch) -> Result<(), MessageError> {
        let Some(reason) = queued.decision else {
            return Ok(());
        };
        self.finish(queued.envelope, Some(&queued.reference), reason, epoch)?;
        Ok(())
    }

    /// Handle one attachment failure of a message: name the failing file once per message and path,
    /// count the failure and hold the message for its retry wait, or drop it once its bounded
    /// retries run out. Answers whether the message left the queue.
    fn attachment_failed(
        &self,
        envelope: Envelope,
        reference: &str,
        path: &str,
        now: Timestamp,
        epoch: &Epoch,
    ) -> Result<bool, MessageError> {
        if epoch.stale() {
            return Ok(false);
        }
        self.note_attachment(envelope.id(), envelope.count(), path, epoch);
        match self.count_attachment_failure(envelope.id(), now, epoch) {
            Some(_) => Ok(false),
            None => self.conclude(envelope, reference, MessageOutcomeReason::Attachment, epoch),
        }
    }

    /// Report one terminal outcome: the product's callback first, then the matching tracing event.
    /// A panicking callback leaves the record decided and removes nothing, so the next run reports
    /// it again.
    fn report_outcome(
        &self,
        peer: &Fingerprint,
        envelope: Envelope,
        reference: &str,
        reason: MessageOutcomeReason,
    ) -> Result<(), MessageError> {
        if let Some(outcomes) = self.outcomes.as_ref() {
            let outcome = MessageOutcome {
                peer: *peer,
                id: envelope.id(),
                reference: reference.to_owned(),
                reason,
            };
            if stream::caught_option(|| outcomes.outcome(outcome)).is_none() {
                return Err(MessageError::Outcomes { peer: *peer });
            }
        }
        match reason.kind() {
            MessageOutcomeKind::Refused => {
                event::message_refused(
                    peer,
                    envelope.id(),
                    envelope.count(),
                    reason.as_str(),
                    None,
                );
            }
            MessageOutcomeKind::Dropped => {
                event::message_dropped(peer, envelope.id(), envelope.count(), reason.as_str());
            }
        }
        Ok(())
    }

    /// Emit one attachment refusal naming `path`, once for that message and file.
    fn note_attachment(&self, id: EnvelopeId, count: u64, path: &str, epoch: &Epoch) {
        let peer = epoch.peer();
        let fresh = {
            let mut notified = self
                .notified
                .lock()
                .expect("the attachment notices are not poisoned");
            if epoch.stale() {
                return;
            }
            notified.insert((*peer, id, path.to_owned()))
        };
        if fresh {
            event::message_refused(peer, id, count, "attachment", Some(path));
        }
    }

    /// Count one attachment failure of the head message: the first failure starts a fresh count,
    /// each further failure grows the wait, and a failure past [`ATTACHMENT_RETRIES`] answers
    /// `None` so the message is dropped with the attachment reason.
    fn count_attachment_failure(
        &self,
        id: EnvelopeId,
        now: Timestamp,
        epoch: &Epoch,
    ) -> Option<Timestamp> {
        let peer = epoch.peer();
        let mut retry = self.attachment_retry();
        if epoch.stale() {
            return Some(now);
        }
        let failures = match retry.get(peer) {
            Some(entry) if entry.id == id => entry.failures.saturating_add(1),
            _ => 1,
        };
        if failures > ATTACHMENT_RETRIES {
            retry.remove(peer);
            return None;
        }
        let until = now.plus(attachment_retry_wait(failures));
        retry.insert(
            *peer,
            AttachmentRetry {
                id,
                failures,
                until,
            },
        );
        Some(until)
    }

    fn forget_message(&self, peer: &Fingerprint, id: EnvelopeId) {
        self.notified
            .lock()
            .expect("the attachment notices are not poisoned")
            .retain(|(each_peer, each_id, _)| !(each_peer == peer && *each_id == id));
        let mut retry = self.attachment_retry();
        if retry.get(peer).is_some_and(|entry| entry.id == id) {
            retry.remove(peer);
        }
    }

    /// The attachment retry wait for `peer`, read without changing the map so a state projection
    /// stays read-only.
    fn attachment_retry_wait(&self, peer: &Fingerprint) -> Option<AttachmentRetry> {
        self.attachment_retry().get(peer).copied()
    }

    /// Drop a retry entry that belongs to a message other than `id`, keeping the map bounded, and
    /// answer the entry `id` holds when one is held.
    fn keep_attachment_retry(
        &self,
        peer: &Fingerprint,
        id: Option<EnvelopeId>,
    ) -> Option<AttachmentRetry> {
        let mut retry = self.attachment_retry();
        match retry.get(peer) {
            Some(entry) if Some(entry.id) == id => Some(*entry),
            Some(_) => {
                retry.remove(peer);
                None
            }
            None => None,
        }
    }

    fn attachment_retry(&self) -> MutexGuard<'_, BTreeMap<Fingerprint, AttachmentRetry>> {
        self.attachment_retry
            .lock()
            .expect("the attachment retry map is not poisoned")
    }

    /// Answer one offer without attachments whose right and floor are already settled; no answer
    /// means the sender keeps its copy and offers again. The claim, when one was taken, travels
    /// with the answer so a concurrent offer of the same identifier waits until it is written.
    fn handle(
        &self,
        message: &Message,
        parsed: Document,
        (pair, right): (Pair, Right),
        now: Timestamp,
        epoch: &Epoch,
    ) -> Result<Handled, MessageError> {
        let envelope = *message.envelope();
        let claim = match self.store.begin(envelope.id(), epoch)? {
            Begin::AlreadyTaken => {
                if epoch.stale() {
                    return Ok(Handled {
                        answer: None,
                        claim: None,
                    });
                }
                // The taken set and the high-water count are separate records; a retry of a take
                // whose earlier attempt wrote the set but not the count raises the count here.
                self.store.raise_count(envelope.count(), epoch)?;
                return Ok(Handled {
                    answer: Some(Answer::AlreadyTaken),
                    claim: None,
                });
            }
            Begin::Forgotten | Begin::Busy => {
                return Ok(Handled {
                    answer: None,
                    claim: None,
                });
            }
            Begin::Claimed(claim) => claim,
        };
        let delivered = Delivered {
            text: parsed.text,
            attachments: Vec::new(),
            metadata: parsed.metadata,
        };
        let accepted = self.deliver_document(envelope, delivered, now, epoch);
        let answer = match accepted {
            Ok((Recorded::Accepted, _)) => Some(Answer::Taken),
            Ok((Recorded::AlreadyTaken, _)) => Some(Answer::AlreadyTaken),
            Ok((Recorded::Forgotten, _)) => {
                return Ok(Handled {
                    answer: None,
                    claim: None,
                });
            }
            Ok((Recorded::Refused, _)) => {
                self.refuse_by_product(&pair, &right, envelope.count(), epoch)?
            }
            // The take could not record itself: answer nothing and keep the sender's copy queued.
            Err(DeliveryFailure {
                error: MessageError::Malformed { .. },
                ..
            }) => {
                return Ok(Handled {
                    answer: None,
                    claim: Some(claim),
                });
            }
            Err(DeliveryFailure { error, .. }) => return Err(error),
        };
        Ok(Handled {
            answer: if epoch.stale() { None } else { answer },
            claim: Some(claim),
        })
    }

    /// Emit the product's refusal event and note the refusal in the queue; `Ok(None)` when another
    /// writer holds the queue, so the caller answers nothing and the sender offers again.
    fn refuse_by_product(
        &self,
        pair: &Pair,
        right: &Right,
        count: u64,
        epoch: &Epoch,
    ) -> Result<Option<Answer>, MessageError> {
        if epoch.stale() {
            return Ok(None);
        }
        event::refused(
            pair,
            Some(right.name()),
            Operation::ReceiveMessage,
            &Refusal::Product,
            None,
        );
        match self.store.raise_count(count, epoch) {
            Ok(()) => Ok(Some(Answer::RefusedByProduct)),
            Err(MessageError::Malformed { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Hand one offered message's typed fields to the product's delivery handler, answering its
    /// outcome. A panicking handler is an error that ends the service.
    fn deliver_document(
        &self,
        envelope: Envelope,
        delivered: Delivered,
        now: Timestamp,
        epoch: &Epoch,
    ) -> Result<(Recorded, bool), DeliveryFailure> {
        let peer = epoch.peer();
        let deliveries = self
            .deliveries
            .as_ref()
            .expect("an allowed take has a delivery sink");
        let panicked = Cell::new(false);
        let took = Cell::new(false);
        let accepted = self
            .store
            .accept(envelope, delivered, now, epoch, |delivery| {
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
        accepted
            .map(|recorded| (recorded, took.get()))
            .map_err(|error| DeliveryFailure {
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

    /// Set `peer`'s offer throttle unless a forget overtook `epoch`; the check and the insert share
    /// the throttle lock.
    fn throttle_until(&self, until: Timestamp, epoch: &Epoch) {
        let mut throttled = self.throttled();
        let _ = epoch.apply(|| throttled.insert(*epoch.peer(), until));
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
        epoch: Epoch,
        mut send: SendStream,
        mut recv: RecvStream,
        prefix: Vec<u8>,
    ) -> Result<(), MessageError> {
        let peer = *epoch.peer();
        let now = self.moment.now();
        let deadline = self.runtime.now() + MESSAGE_BUDGET;
        let Ok(admitted) = self
            .windows
            .admit(now, MESSAGE_WINDOW, MAX_OFFERS_PER_WINDOW, &epoch)
        else {
            stream::abandon(send, recv, MESSAGE_STOP_CODE);
            return Ok(());
        };
        if let Some(retry_after) = admitted {
            if epoch.stale() {
                stream::abandon(send, recv, MESSAGE_STOP_CODE);
                return Ok(());
            }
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
                if epoch.stale() {
                    stream::abandon(send, recv, MESSAGE_STOP_CODE);
                } else {
                    return reply(&*self.runtime, &mut send, &Answer::Unreadable, deadline).await;
                }
                return Ok(());
            }
            Err(stream::FrameFault::Lost | stream::FrameFault::NotReached) => {
                stream::abandon(send, recv, MESSAGE_STOP_CODE);
                return Ok(());
            }
        };
        // The right and the floor are settled before the budget, so a peer without the right the
        // product mapped to receiving a message gets the ordinary refusal whatever the budget
        // holds.
        let Some(allowed) = self
            .admit(
                self.rights.may_take_message(&epoch, &*self.floor, now),
                &*self.runtime,
                &mut send,
                deadline,
                &epoch,
            )
            .await?
        else {
            if epoch.stale() {
                stream::abandon(send, recv, MESSAGE_STOP_CODE);
            }
            return Ok(());
        };
        let _charge = match self.budget.charge(Direction::Inbound, head.total, &epoch) {
            Ok(Some(charge)) => charge,
            Ok(None) => {
                if epoch.stale() {
                    stream::abandon(send, recv, MESSAGE_STOP_CODE);
                    return Ok(());
                }
                return reply(
                    &*self.runtime,
                    &mut send,
                    &Answer::Throttled {
                        retry_after: BUDGET_RETRY,
                    },
                    deadline,
                )
                .await;
            }
            Err(Stale) => {
                stream::abandon(send, recv, MESSAGE_STOP_CODE);
                return Ok(());
            }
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
                if epoch.stale() {
                    stream::abandon(send, recv, MESSAGE_STOP_CODE);
                } else {
                    return reply(&*self.runtime, &mut send, &Answer::Unreadable, deadline).await;
                }
                return Ok(());
            }
            Err(stream::FrameFault::Lost | stream::FrameFault::NotReached) => {
                stream::abandon(send, recv, MESSAGE_STOP_CODE);
                return Ok(());
            }
        };
        let Ok((message, parsed)) = Message::decode(&bytes) else {
            if epoch.stale() {
                stream::abandon(send, recv, MESSAGE_STOP_CODE);
            } else {
                return reply(&*self.runtime, &mut send, &Answer::Unreadable, deadline).await;
            }
            return Ok(());
        };
        drop(bytes);
        if message.attachments().is_empty() {
            let handled = match self.handle(&message, parsed, allowed, now, &epoch) {
                Ok(handled) => handled,
                // A damaged message record blocks this take only: answer nothing, so the sender
                // keeps its copy and offers again once the record is repaired.
                Err(MessageError::Malformed { .. }) => return Ok(()),
                Err(error) => return Err(error),
            };
            if epoch.stale() {
                drop(handled.claim);
                stream::abandon(send, recv, MESSAGE_STOP_CODE);
                return Ok(());
            }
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
        let claim = match self.store.begin(message.envelope().id(), &epoch) {
            Ok(Begin::AlreadyTaken) => {
                if epoch.stale() {
                    stream::abandon(send, recv, MESSAGE_STOP_CODE);
                    return Ok(());
                }
                self.store.raise_count(message.envelope().count(), &epoch)?;
                self.clear_attachment_hidden(&peer, &message);
                if epoch.stale() {
                    stream::abandon(send, recv, MESSAGE_STOP_CODE);
                    return Ok(());
                }
                return reply(&*self.runtime, &mut send, &Answer::AlreadyTaken, deadline).await;
            }
            // A busy queue or a damaged taken or metadata record blocks the take alone; a forgotten peer
            // takes nothing.
            Ok(Begin::Busy | Begin::Forgotten) | Err(MessageError::Malformed { .. }) => {
                return Ok(());
            }
            Ok(Begin::Claimed(claim)) => claim,
            Err(error) => return Err(error),
        };
        // A message with attachments needs the attachments operation too, admitted before any
        // attachment byte moves.
        if self
            .admit(
                self.rights.may_take_attachments(&epoch, &*self.floor, now),
                &*self.runtime,
                &mut send,
                deadline,
                &epoch,
            )
            .await?
            .is_none()
        {
            return Ok(());
        }
        self.receive_attachments(
            &message, parsed, allowed, now, deadline, claim, send, recv, &epoch,
        )
        .await
    }

    /// Begin an attachment exchange and receive its files, or answer a failure and answer `None`.
    async fn receive_attachment_files(
        &self,
        message: &Message,
        send: &mut SendStream,
        recv: &mut RecvStream,
        deadline: std::time::Instant,
        epoch: &Epoch,
    ) -> Option<(
        Vec<files::Partial>,
        Vec<files::Published>,
        Vec<DeliveredAttachment>,
    )> {
        let runtime = &*self.runtime;
        let plan =
            begin_attachments(runtime, send, recv, message.attachments(), deadline, epoch).await?;
        // The supplies refuse an attachments take when no folder is configured.
        let dir = self
            .attachments_dir
            .as_deref()
            .expect("an attachments take has a directory");
        match receive_files(
            runtime,
            dir,
            epoch.peer(),
            message,
            &plan,
            send,
            recv,
            deadline,
        )
        .await
        {
            FilesOutcome::Ready {
                partials,
                finals,
                delivered,
            } => Some((partials, finals, delivered)),
            FilesOutcome::Lost => None,
            FilesOutcome::Failed {
                answer,
                resume_slot,
            } => {
                answer_files_failure(runtime, send, &answer, resume_slot, deadline, epoch).await;
                None
            }
        }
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
        epoch: &Epoch,
    ) -> Result<Option<(Pair, Right)>, MessageError> {
        match admission {
            Ok(Admission::Allowed { pair, right, .. }) => Ok(Some((pair, right))),
            Ok(Admission::Stale | Admission::Unbound) => Ok(None),
            Ok(Admission::Refused(refusal)) => {
                if epoch.stale() {
                    return Ok(None);
                }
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
        message: &Message,
        parsed: Document,
        (pair, right): (Pair, Right),
        now: Timestamp,
        deadline: std::time::Instant,
        _claim: Claim,
        mut send: SendStream,
        mut recv: RecvStream,
        epoch: &Epoch,
    ) -> Result<(), MessageError> {
        let runtime = &*self.runtime;
        let envelope = *message.envelope();
        let Some((partials, finals, delivered)) = self
            .receive_attachment_files(message, &mut send, &mut recv, deadline, epoch)
            .await
        else {
            return Ok(());
        };
        let Some(text) = rewritten_text(&parsed, &delivered) else {
            discard(&partials, &finals);
            if !epoch.stale() {
                let _ = final_answer(runtime, &mut send, &Answer::Unreadable, deadline).await;
            }
            return Ok(());
        };
        let delivered = Delivered {
            text,
            attachments: delivered,
            metadata: parsed.metadata,
        };
        let answer = match self.deliver_document(envelope, delivered, now, epoch) {
            Ok((Recorded::Accepted, _)) => {
                remove_partials(&partials);
                Answer::Taken
            }
            Ok((Recorded::AlreadyTaken, _)) => {
                discard(&partials, &finals);
                Answer::AlreadyTaken
            }
            Ok((Recorded::Forgotten, took)) => {
                if took {
                    remove_partials(&partials);
                } else {
                    discard(&partials, &finals);
                }
                return Ok(());
            }
            Ok((Recorded::Refused, _)) => {
                remove_created_finals(&finals);
                match self.refuse_by_product(&pair, &right, envelope.count(), epoch)? {
                    Some(answer) => {
                        remove_partials(&partials);
                        answer
                    }
                    // Another writer holds the queue: answer nothing and keep the verified
                    // partials, as in the busy case below, so the next offer resumes.
                    None => return Ok(()),
                }
            }
            // A damaged taken or metadata record blocks recording the take alone: answer
            // nothing, so the sender keeps its copy and offers again once the record is repaired.
            // Files the product took stay published (at-least-once); when it took nothing, the
            // verified partials stay so the next offer resumes from their end, and only the files
            // this attempt created are removed.
            Err(DeliveryFailure {
                error: MessageError::Malformed { .. },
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
        if !epoch.stale() {
            let _ = final_answer(runtime, &mut send, &answer, deadline).await;
        }
        Ok(())
    }

    /// Offer one queued message: the plain offer frame, or the attachment exchange on the same
    /// stream. `None` on any lost connection; a local attachment failure is answered as
    /// [`Answer::AttachmentFailed`] without a wire answer.
    async fn offer(&self, traffic: &Traffic, message: &Message, epoch: &Epoch) -> Option<Answer> {
        if epoch.stale() {
            return None;
        }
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
/// Answer the sender after a failed attachment exchange, unless a forget overtook `epoch`.
async fn answer_files_failure(
    runtime: &dyn Runtime,
    send: &mut SendStream,
    answer: &Answer,
    resume_slot: bool,
    deadline: std::time::Instant,
    epoch: &Epoch,
) {
    if !epoch.stale() {
        if resume_slot {
            resume_failure(runtime, send, answer, deadline).await;
        } else {
            let _ = final_answer(runtime, send, answer, deadline).await;
        }
    }
}

/// Answer Ready and read the sender's attachment plan; `None` when the exchange ends without a
/// plan, or a forget overtook it.
async fn begin_attachments(
    runtime: &dyn Runtime,
    send: &mut SendStream,
    recv: &mut RecvStream,
    attachments: &[Attachment],
    deadline: std::time::Instant,
    epoch: &Epoch,
) -> Option<Vec<(Digest, u64)>> {
    if epoch.stale() {
        let _ = send.reset(VarInt::from_u32(MESSAGE_STOP_CODE));
        let _ = recv.stop(VarInt::from_u32(MESSAGE_STOP_CODE));
        return None;
    }
    let left = deadline.saturating_duration_since(runtime.now());
    if !stream::write_whole(runtime, send, &Answer::Ready.encode(), left).await {
        return None;
    }
    match read_plan(runtime, recv, attachments, deadline).await {
        None => None,
        Some(Err(answer)) => {
            if !epoch.stale() {
                resume_failure(runtime, send, &answer, deadline).await;
            }
            None
        }
        Some(Ok(plan)) => Some(plan),
    }
}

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
) -> Result<Vec<DeliveredAttachment>, usize> {
    let mut delivered: Vec<DeliveredAttachment> = Vec::with_capacity(attachments.len());
    for (index, attachment) in attachments.iter().enumerate() {
        // A document naming the same sender path twice delivers one file and both attachment
        // entries name it.
        if slots.first_of[index] != index {
            let mut shared = delivered[slots.first_of[index]].clone();
            shared.name.clone_from(&attachment.name);
            delivered.push(shared);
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
        if files::path_text(&published.path).is_none() {
            let _ = published.remove_created();
            remove_created_finals(finals);
            return Err(index);
        }
        let entry = DeliveredAttachment {
            name: attachment.name.clone(),
            published: published.name.clone(),
            size: published.size,
            digest: published.digest,
            path: published.path.clone(),
        };
        finals.push(published);
        delivered.push(entry);
    }
    Ok(delivered)
}

/// The delivered text with every attachment path rewritten for the receiver, or `None` when it
/// would exceed the document ceiling.
fn rewritten_text(parsed: &Document, delivered: &[DeliveredAttachment]) -> Option<String> {
    let replacements: Vec<(&str, &str)> = parsed
        .attachments
        .iter()
        .zip(delivered)
        .map(|(attachment, delivered)| Some((attachment.path.as_str(), delivered.path.to_str()?)))
        .collect::<Option<Vec<_>>>()?;
    let limit = MAX_DOCUMENT_BYTES
        .saturating_sub(parsed.metadata.as_deref().map_or(0, str::len))
        .saturating_sub(MAX_ATTACHMENT_METADATA_BYTES);
    document::rewrite_paths(&parsed.text, &replacements, limit)
}

/// The outcome of receiving, verifying and publishing one message's attachments after its plan.
enum FilesOutcome {
    /// Every attachment is published; the partials and finals remain for the delivery outcome.
    Ready {
        partials: Vec<files::Partial>,
        finals: Vec<files::Published>,
        delivered: Vec<DeliveredAttachment>,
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
    /// The storage could not complete an operation on `key`.
    Store {
        key: String,
        source: StorageError,
    },
    /// The record under `key` is damaged; deleting it forgets what it held.
    Malformed {
        key: String,
        reason: MessageMalformed,
    },
    /// The queue for `peer` already holds [`MAX_QUEUE`] messages.
    Full {
        peer: Fingerprint,
        limit: usize,
    },
    /// The pair is not working: not paired, trust withdrawn, closed, or a floor refusal.
    Refused(Refusal),
    /// This machine has no message-fields provider, so it queues nothing for sending.
    NoProvider {
        peer: Fingerprint,
    },
    /// The product's message reference is longer than [`MAX_REFERENCE_BYTES`].
    Reference {
        bytes: usize,
        limit: usize,
    },
    /// The library could not mint a fresh wire identifier for the queued message.
    WireId {
        peer: Fingerprint,
    },
    /// The caller's [`Deliveries::deliver`] panicked; the message stays queued, the service stops.
    Delivery {
        peer: Fingerprint,
    },
    /// The caller's [`MessageProvider::fields`] panicked; the message stays queued, the service
    /// stops.
    Provider {
        peer: Fingerprint,
    },
    /// The caller's [`Outcomes::outcome`] panicked; the queue record stays decided and the service
    /// stops.
    Outcomes {
        peer: Fingerprint,
    },
    /// The peer's record refused, in its own words: a record that cannot be parsed keeps its cause.
    Record(RecordError),
    Rights(RightsError),
    /// The bytes are not a frame this layer writes; a frame's refusal is the sender's to mend.
    Frame {
        reason: FramingFault,
    },
    /// The bytes are not a message document this build can read.
    Document {
        detail: String,
    },
}

impl MessageError {
    /// Whether this is damage to a peer-owned record: malformed bytes, or a peer record that
    /// cannot be parsed. A store failure is never damage: a peer-owned store fault is reported on
    /// the peer's trouble from the state's record scans and from startup and cadence rounds that
    /// route and cache it, and one without a peer at the machine level.
    pub(crate) fn is_peer_damage(&self) -> bool {
        let record = |error: &RecordError| error.is_damage() && error.peer().is_some();
        match self {
            Self::Malformed { key, .. } => crate::peer::keys::peer_of(key).is_some(),
            Self::Record(error) | Self::Rights(RightsError::Record(error)) => record(error),
            _ => false,
        }
    }

    /// The storage failure behind this failure, when a storage operation raised it.
    pub(crate) fn storage_source(&self) -> Option<&StorageError> {
        match self {
            Self::Store { source, .. } => Some(source),
            Self::Record(error) => error.storage_source(),
            Self::Rights(error) => error.storage_source(),
            _ => None,
        }
    }

    /// The peer this failure belongs to, when its record key or listing prefix names one; such a
    /// fault — damage or a store failure alike — is surfaced on that peer's own trouble rather
    /// than at the machine level.
    pub(crate) fn owner(&self) -> Option<Fingerprint> {
        match self {
            Self::Malformed { key, .. } => crate::peer::keys::peer_of(key),
            Self::Store { key, .. } => crate::peer::keys::scope_peer(key),
            Self::Record(error) | Self::Rights(RightsError::Record(error)) => error.peer(),
            _ => None,
        }
    }

    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::Store { source, .. } => source.retry(),
            Self::Full { .. }
            | Self::Delivery { .. }
            | Self::Provider { .. }
            | Self::Outcomes { .. } => Retry::Later,
            Self::Refused(refusal) => refusal.retry(),
            Self::Record(error) => error.retry(),
            Self::Rights(error) => error.retry(),
            Self::Malformed { .. }
            | Self::NoProvider { .. }
            | Self::Reference { .. }
            | Self::WireId { .. }
            | Self::Frame { .. }
            | Self::Document { .. } => Retry::Never,
        }
    }

    /// Whether this is a fault of the moment another attempt may pass: a store failure, a
    /// retryable refusal, and each carried error's rule.
    #[must_use]
    pub(crate) fn deferrable(&self) -> bool {
        match self {
            Self::Store { .. } => true,
            Self::Record(error) => error.deferrable(),
            Self::Rights(error) => error.deferrable(),
            Self::Refused(refusal) => refusal.retry().possible(),
            Self::Malformed { .. }
            | Self::Full { .. }
            | Self::NoProvider { .. }
            | Self::Reference { .. }
            | Self::WireId { .. }
            | Self::Delivery { .. }
            | Self::Provider { .. }
            | Self::Outcomes { .. }
            | Self::Frame { .. }
            | Self::Document { .. } => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MessageMalformed {
    /// The record is empty: a write that never landed.
    Empty,
    TooLarge {
        bytes: u64,
        limit: usize,
    },
    /// A fault of the record's framing: its magic, length or count.
    Framing(FramingFault),
    /// A record body is not a queued record this build can read.
    Record {
        detail: String,
    },
}

/// The framing's faults, re-exported from `crate::peer::tlv`, the one vocabulary for both formats.
pub use crate::peer::tlv::FramingFault;

impl fmt::Display for MessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store { key, source } => write!(f, "{key}: {source}"),
            Self::Malformed { key, reason } => write!(
                f,
                "{key} is not a valid message record: {reason}; delete that record to forget it"
            ),
            Self::Full { peer, limit } => {
                write!(f, "the queue for {peer} already holds {limit} messages")
            }
            Self::Refused(refusal) => refusal.fmt(f),
            Self::NoProvider { peer } => write!(
                f,
                "this machine has no message-fields provider, so it cannot queue a message for {peer}"
            ),
            Self::Reference { bytes, limit } => write!(
                f,
                "the message reference is {bytes} bytes, more than {limit}"
            ),
            Self::WireId { peer } => write!(
                f,
                "a fresh wire id could not be minted for a message to {peer}"
            ),
            Self::Frame { reason } => {
                write!(f, "the bytes are not what this layer writes: {reason}")
            }
            Self::Delivery { peer } => write!(
                f,
                "the caller's delivery panicked, so the service stopped taking messages from {peer}"
            ),
            Self::Provider { peer } => write!(
                f,
                "the caller's provider panicked, so the service stopped offering messages to {peer}"
            ),
            Self::Outcomes { peer } => write!(
                f,
                "the caller's outcomes callback panicked, so the service stopped reporting outcomes for {peer}"
            ),
            Self::Record(error) => write!(f, "the peer's record: {error}"),
            Self::Rights(error) => write!(f, "the decision: {error}"),
            Self::Document { detail } => {
                write!(f, "the message document is not valid: {detail}")
            }
        }
    }
}

impl std::error::Error for MessageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store { source, .. } => Some(source),
            Self::Record(error) => Some(error),
            Self::Rights(error) => Some(error),
            Self::Malformed { .. }
            | Self::Full { .. }
            | Self::Refused(_)
            | Self::Delivery { .. }
            | Self::Provider { .. }
            | Self::Outcomes { .. }
            | Self::NoProvider { .. }
            | Self::Reference { .. }
            | Self::WireId { .. }
            | Self::Frame { .. }
            | Self::Document { .. } => None,
        }
    }
}

impl fmt::Display for MessageMalformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("the record is empty"),
            Self::TooLarge { bytes, limit } => {
                write!(f, "the record is {bytes} bytes, more than {limit}")
            }
            Self::Framing(reason) => reason.fmt(f),
            Self::Record { detail } => {
                write!(f, "a record body is not a queued record: {detail}")
            }
        }
    }
}

impl From<RecordError> for MessageError {
    /// A record's refusal is carried typed in its own words.
    fn from(error: RecordError) -> Self {
        Self::Record(error)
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
    /// Whether a person's act can change this: a carried refusal's or malformation's rule. A busy
    /// or temporary fault is not a person's to repair, a frame is the sender's to mend, and a
    /// panicked callback, an unavailable wire id and a bad document are not a person's to repair;
    /// a full queue, a missing provider and an over-long reference are.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Refused(refusal) => refusal.person_can_help(),
            Self::Record(error) => error.person_can_help(),
            Self::Rights(error) => error.person_can_help(),
            Self::Store { source, .. } => source.person_can_help(),
            Self::Malformed { reason, .. } => reason.person_can_help(),
            Self::Full { .. } | Self::NoProvider { .. } | Self::Reference { .. } => true,
            Self::Frame { .. }
            | Self::Delivery { .. }
            | Self::Provider { .. }
            | Self::Outcomes { .. }
            | Self::WireId { .. }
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
