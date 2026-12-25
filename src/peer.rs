//! The peer layer: one machine runner and one runner per paired peer. Every public name has exactly
//! one public path — `paths` is the one public submodule and every other is private. `Refusal` is
//! the one vocabulary for a pair that is not working, and every public failure answers the two
//! independent questions `person_can_help` and `retry`; `Step` answers `person_can_help` alone,
//! because the precise `Retry` travels beside it in every answer that carries a step, and
//! `FramingFault` answers neither. One version: the number this build writes is read and anything
//! else is refused, naming both, with no negotiation and no compatibility path.

use std::time::Duration;

pub(crate) mod access;
pub(crate) mod actions;
pub(crate) mod audit;
pub(crate) mod folder;
pub(crate) mod held;
pub(crate) mod messages;
pub(crate) mod moment;
pub(crate) mod pair;
pub mod paths;
pub(crate) mod record;
pub(crate) mod refusal;
pub(crate) mod rights;
pub(crate) mod runner;
pub(crate) mod screen;
pub(crate) mod streams;
pub(crate) mod tools;
pub(crate) mod transfer;

pub(crate) mod binding;
pub(crate) mod budget;
pub(crate) mod connect;
pub(crate) mod inbox;
pub(crate) mod listings;
pub(crate) mod presence;
pub(crate) mod rate;
pub(crate) mod recovery;
pub(crate) mod store;
pub(crate) mod stream;
pub(crate) mod sweep;
pub(crate) mod tlv;
pub(crate) mod traverse;
pub(crate) mod tunnel;
pub(crate) mod wake;
pub(crate) mod window;

pub(crate) use binding::PROTOCOL_VERSION;
pub use budget::MAX_IN_FLIGHT_BYTES;

/// A frame's opening is its magic then this byte, and an answer's magic extends its request's on
/// purpose, so the byte is a form and not a version: the protocol's one version is
/// `PROTOCOL_VERSION`, checked once per connection.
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
    assert!(
        MIN_THROTTLE_WAIT.as_secs() <= screen::SCREEN_START_WINDOW.as_secs(),
        "the shortest wait a view start can name is longer than its window"
    );
    assert!(
        MIN_THROTTLE_WAIT.as_secs() <= tools::LISTING_WINDOW.as_secs(),
        "the shortest wait a listing can name is longer than its window"
    );
    assert!(
        MIN_THROTTLE_WAIT.as_secs() <= transfer::TRANSFER_THROTTLE_CAP.as_secs(),
        "the shortest wait a transfer can name is longer than its start window"
    );
};

/// How often a service sweeps the durable state it serves: the message queue's retention and the
/// action memory's compaction.
pub(crate) const SWEEP_EVERY: Duration = Duration::from_secs(30);

pub use crate::net::{TlsError, Transport, TransportError};
pub use crate::retry::Retry;
pub use access::{
    Account, Binding, Capability, Claim, Fact, FactError, Instance, Issuer, Label, LabelError,
    MAX_LABEL_BYTES, Pair, PersonName, Right, Standing,
};
pub use actions::{
    ACTION_ID_BYTES, ActionAnswer, ActionError, ActionId, ActionMalformed, ActionMark, Actions,
    Executed, Execution, ExecutionFuture, Executor, MAX_ACTION_BODY_BYTES, MAX_RESULT_BYTES,
};
pub use audit::{
    Act, AuditError, AuditLog, DropReason, Dropped, Entry, GrantKind, RefusedReason, Removed,
};
pub use folder::{
    ChangeKind, FOLDER_BUDGET, Fetched, FileRead, Folder, FolderChange, FolderConfigError,
    FolderDone, FolderEntry, FolderError, FolderName, FolderNameError, FolderPath, FolderPathError,
    FolderRequest, FolderSink, FolderSource, FolderWatch, MAX_FETCH_DESTINATIONS,
    MAX_FILE_READ_BYTES, MAX_FOLDER_COMPONENT_BYTES, MAX_FOLDER_DEPTH, MAX_FOLDER_ENTRIES,
    MAX_FOLDER_LISTING_BYTES, MAX_FOLDER_NAME_BYTES, MAX_FOLDER_PATH_BYTES, MAX_FOLDERS,
    MAX_WATCH_QUEUE, MAX_WATCHES, OnStale,
};
pub use held::{HeldRight, HeldStatus};
pub use listings::Listings;
pub use messages::{
    Acceptance, Deliveries, Delivery, Envelope, EnvelopeId, FramingFault, Gap, MAX_BODY_BYTES,
    MAX_QUEUE, MAX_RECEIPTS, MAX_TAKEN, MessageError, MessageMalformed, Messages, QueueState,
    Receipt, Sweep,
};
pub use moment::Moment;
pub use pair::{
    COMPARISON_SYMBOLS, Comparison, Confirmation, Opening, Outcome, PairError, Person, Role,
};
pub use presence::Registration;
pub use record::{
    Limits, LimitsError, MIN_ATTEMPT_LIFETIME, RecordError, RecordMalformed, Timestamp,
};
pub use refusal::{Refusal, Step, TunnelReason};
pub use rights::{Closed, DefaultAct, Floor, NoFloor, Restored, Rights, RightsError};
pub use runner::{
    BeaconConfig, Machine, MachineConfig, MachineError, MachineState, PairedPeer, Peer, PeerState,
    Recovery, Route, TempDirError,
};
pub use screen::{
    Available, Capture, Captured, Direction, Frames, MAX_FRAME_BYTES, MAX_INTERVAL, MAX_VIEWS,
    MIN_INTERVAL, Running, Taken, View, ViewId, ViewOutcome, ViewRefusal, ViewState, Views, Want,
    Watcher,
};
pub use streams::{MAX_LIVE_STREAMS, STREAM_BUDGET, Stream, StreamError, StreamHandler};
pub use tools::{
    Catalogue, Listing, MAX_CATALOGUE_BYTES, MAX_TOOL_NAME_BYTES, Tool, ToolError, ToolNameError,
};
pub use transfer::{
    Digest, Directory, Held, Incoming, MAX_RUNNING_TRANSFERS, MAX_TRANSFER_BYTES,
    MAX_UNFINISHED_BYTES, Read, Settled, Sink, SinkError, Source, Stored, Transfer, TransferError,
    TransferFailure, TransferLimit, TransferName, TransferNameError, TransferOutcome,
    TransferState, Transfers, Unfinished,
};
// The transport crate's own types, named here so a product does not add that crate to name them.
pub use quinn::{AsyncUdpSocket, Runtime};
