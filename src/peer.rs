//! The peer layer: one machine runner and one runner per paired peer, durable records behind the
//! [`Storage`] interface, and the file-backed implementation [`FileStorage`]. Every public name has
//! exactly one public path — the modules are private and their public names are re-exported here.
//! `Refusal` is the one vocabulary for a pair that is not working, and every public failure answers
//! the two independent questions `person_can_help` and `retry`; `Step` answers `person_can_help`
//! alone, because the precise `Retry` travels beside it in every answer that carries a step, and
//! `FramingFault` answers neither. Every format and protocol is version one: the placeholder byte
//! each record, frame and attachment file carries is written as 1 and never read, while the
//! attachment state file and publish marker check their own and ignore a file naming another. A
//! thing this build cannot read is damaged or malformed rather than a different edition.

use std::time::Duration;

pub(crate) mod access;
pub(crate) mod actions;
pub(crate) mod binding;
pub(crate) mod budget;
pub(crate) mod connect;
pub(crate) mod event;
pub(crate) mod file;
pub(crate) mod folder;
pub(crate) mod forget;
pub(crate) mod held;
pub(crate) mod inbox;
pub(crate) mod keys;
pub(crate) mod listings;
pub(crate) mod messages;
pub(crate) mod moment;
pub(crate) mod pair;
pub(crate) mod presence;
pub(crate) mod rate;
pub(crate) mod record;
pub(crate) mod recovery;
pub(crate) mod refusal;
pub(crate) mod rendezvous;
pub(crate) mod rights;
pub(crate) mod runner;
pub(crate) mod storage;
pub(crate) mod store;
pub(crate) mod stream;
pub(crate) mod streams;
pub(crate) mod sweep;
pub(crate) mod tlv;
pub(crate) mod traverse;
pub(crate) mod tunnel;
pub(crate) mod wake;
pub(crate) mod window;

pub(crate) use binding::PROTOCOL_VERSION;
pub use budget::MAX_IN_FLIGHT_BYTES;

/// A frame's opening is its magic then this byte, and an answer's magic extends its request's on
/// purpose, so the byte is a form and not a version.
pub(crate) const FORM: u8 = 1;

/// A wait of nothing would read as "ask now" and turn a caller's retry into a spin, so every
/// service that names one names at least this. The service's own window is the ceiling.
pub const MIN_THROTTLE_WAIT: Duration = Duration::from_secs(1);

// Every window a wait is clamped to must be at least the floor, or the clamp panics.
const _: () = {
    assert!(
        MIN_THROTTLE_WAIT.as_secs() <= actions::ACTION_WINDOW.as_secs(),
        "the shortest wait an action can name is longer than its window"
    );
    assert!(
        MIN_THROTTLE_WAIT.as_secs() <= messages::MESSAGE_WINDOW.as_secs(),
        "the shortest wait a message offer can name is longer than its window"
    );
};

/// How often a service sweeps the durable state it serves: the message queue's withdrawn drop and
/// taken-identifier ageing and the action memory's trimming.
pub(crate) const SWEEP_EVERY: Duration = Duration::from_secs(30);

pub use crate::net::{TlsError, Transport, TransportError};
pub use crate::retry::Retry;
pub use access::{
    Binding, Claim, Fact, FactError, Label, LabelError, MAX_LABEL_BYTES, MAX_RIGHT_NAME_BYTES,
    MAX_RIGHTS, Pair, PersonName, Right, RightName, RightNameError, Standing,
};
pub use actions::{
    ACTION_ID_BYTES, ActionAnswer, ActionError, ActionId, ActionMalformed, ActionMark, Actions,
    Executed, Execution, ExecutionFuture, Executor, MAX_ACTION_BODY_BYTES, MAX_RESULT_BYTES,
};
pub use file::{
    Digest, FILE_CHUNK, FILE_STALL, FILE_WAIT, FileOutcome, Held, MAX_FILE_BYTES, Read, Settled,
    Stored,
};
pub use folder::{
    FOLDER_BUDGET, Fetched, FileRead, Folder, FolderConfigError, FolderDone, FolderEntry,
    FolderError, FolderName, FolderNameError, FolderPath, FolderPathError, FolderRequest,
    FolderSink, FolderSource, MAX_FETCH_DESTINATIONS, MAX_FILE_READ_BYTES,
    MAX_FOLDER_COMPONENT_BYTES, MAX_FOLDER_DEPTH, MAX_FOLDER_ENTRIES, MAX_FOLDER_LISTING_BYTES,
    MAX_FOLDER_NAME_BYTES, MAX_FOLDER_PATH_BYTES, MAX_FOLDERS, OnStale,
};
pub use held::{HeldRight, HeldStatus};
pub use listings::Listings;
pub use messages::{
    ATTACHMENT_RETRIES, ATTACHMENT_RETRY_FIRST, ATTACHMENT_RETRY_GROWTH, ATTACHMENT_RETRY_MAX,
    Acceptance, DeliveredAttachment, Deliveries, Delivery, Envelope, EnvelopeId, FramingFault, Gap,
    MAX_ATTACHMENT_METADATA_BYTES, MAX_BODY_BYTES, MAX_DOCUMENT_BYTES, MAX_QUEUE,
    MAX_REFERENCE_BYTES, MAX_TAKEN, MessageError, MessageFields, MessageMalformed, MessageOutcome,
    MessageOutcomeKind, MessageOutcomeReason, MessageProvider, Messages, Outcomes, QueueState,
    Sweep, TAKEN_RETENTION, Waiting,
};
pub use moment::Moment;
pub use pair::{
    COMPARISON_SYMBOLS, Comparison, Confirmation, INVITATION_LIFETIME, Invitation, Opening,
    Outcome, PairError, Person, Role,
};
pub use presence::Registration;
pub use record::{
    Limits, LimitsError, MIN_ATTEMPT_LIFETIME, RecordError, RecordMalformed, Timestamp,
};
pub use refusal::{Refusal, Step, TunnelReason};
pub use rights::{Floor, NoFloor, Operation, Rights, RightsConfig, RightsConfigError, RightsError};
pub use runner::{
    BeaconConfig, Machine, MachineConfig, MachineError, MachineState, PairedPeer, Peer, PeerState,
    Recovery, Route,
};
pub use storage::{
    DirectoryError, FileStorage, FileStorageError, MAX_RECORD_VALUE_BYTES, Storage, StorageError,
    StorageFinding, StorageGuard,
};
pub use streams::{MAX_LIVE_STREAMS, STREAM_BUDGET, Stream, StreamError, StreamHandler};
// The transport crate's own types, named here so a product does not add that crate to name them.
pub use quinn::{AsyncUdpSocket, Runtime};
