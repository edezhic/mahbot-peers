//! The peer layer: one machine runner and one runner per paired peer.
//!
//! [`runner`] is the seam. [`Machine::open`] builds the machine from the product's supplies —
//! every field of [`MachineConfig`] — owns the identity, the endpoint and the layers, prunes an
//! attempt whose lifetime passed and ends a right whose term passed. It builds the beacon
//! registration without starting it, so a machine that is not running is not findable.
//! [`Machine::run`] is that machine's one future: it owns the registration — starting it,
//! keeping it, stopping it when the future ends — the accept loop, and the thirty-second
//! cadence that prunes an expired attempt, ends a lapsed right, sweeps every peer's message
//! queue and every listed peer's action memory, ends every transfer that waited out its pair,
//! and reports the first fault it could not mend.
//! [`Machine::peer`] hands back the runner of a peer a person paired, and [`Peer::run`] is the
//! keeper and the reading service for that peer. The two states, [`MachineState`] and
//! [`PeerState`], are what a product shows, and [`Route`] is how [`PeerState::route`] says
//! whether the pair's live connection is direct or carried by the beacon.
//!
//! A machine may host no assistant of its own or take no message: [`MachineConfig::binding`] and
//! [`MachineConfig::deliveries`] say what each absence means.
//!
//! What those runners read, and what the product supplies, is public:
//!
//! - [`access`] is the connection level's vocabulary: the account on the instance, the
//!   assistant, the pair, the five capabilities, the rights, and the small versioned fact the
//!   binding travels as. [`Machine::claim`] is the far side's copy of that fact, read as the
//!   hint a product binds on.
//! - [`refusal`] is the one vocabulary for a pair that is not working, and
//!   [`Refusal::person_can_help`] says whether a person's act can change it.
//! - the acquaintance ceremony's caller side — [`Opening`], [`Person`], [`Outcome`] and the
//!   comparison, re-exported here from the internal `pair` module — which [`Machine::pair`]
//!   runs.
//! - [`rights`] is the decision and the handle a person's acts are called on, with the floor.
//! - [`messages`], [`actions`], [`tools`], [`transfer`] and [`screen`] are what one machine says
//!   to another, asks it to run, offers it, moves to it and shows it. The message, action,
//!   transfer and screen handles are obtained from the machine; the tools layer is not a handle a
//!   product holds, and its verbs are [`Machine::list_tools`] and [`Machine::invoke`]. [`Directory`]
//!   is the sink [`transfer`] ships: a product names one directory and receives offered files into
//!   it, and a product with another arrangement writes its own [`Sink`].
//! - [`audit`] is the record of the acts [`Act`] names, and states when each is written.
//! - the record's public half is [`Attempt`], [`Limits`], [`LimitsError`], [`Timestamp`] and
//!   [`RecordError`]; the store and the record itself are internal.
//! - [`moment`] is the clock every layer records from, and [`paths`] names what a backup or a
//!   repair must copy without opening the root.
//!
//! The connection manager, the tunnel, the presence, the inbox, the binding exchange, the retry
//! policy and the ceremony's state machine are internal: the two runners own them, and the
//! workspace's own rig reaches them through the non-default `internals` feature, which is not a
//! product surface.
//!
//! Every type is re-exported here, so a caller names one path. A constant is too when a caller
//! acts on it — a bound it must plan around, a size it may fill, a window it may spend — and a
//! constant a layer paces itself with, or one that spells a storage format's internal layout,
//! stays on the module that owns it: a caller never sizes a record, a log, a label, a queue's
//! fields, an action memory's or a transfer's frame by hand, and a queue or memory file's byte
//! cap is its own business. The layers' malformed reasons are [`MessageMalformed`],
//! [`ActionMalformed`] and [`Malformed`] for the record, with [`FramingFault`] for the faults the
//! framing shares — except the tools, transfer and screen layers, which have none: no public
//! entry point takes a frame. A frame the crate cannot read earns the answer its layer gives:
//! "not understood" from the message, action, transfer and screen layers, and nothing at all from
//! the tools layer, which [`tools`] states.
//! The message wire types ([`Message`], [`Answer`]) are public like the beacon's closed message set:
//! a caller names what travels and does not extend it. [`ActionAnswer`] is public because
//! [`Machine::request`] and [`Machine::invoke`] return it, and [`Listing`] because
//! [`Machine::list_tools`] does; `Action` itself is crate-private, because no public entry point
//! takes one. This crate writes the only answers there are.
//!
//! [`paths`] names what this crate owns on a root without opening or creating it — a
//! record, the file a writer locks, the audit log and its lock, a queue and its lock, an action
//! memory and its lock, and the key file — because a person's backup or repair must be able to
//! name them on a root where opening would fail or create them, and to tell the file a writer
//! locks from the file itself. The layers' own builders are crate-internal, so [`paths`] is
//! the one public spelling. The record's lock is one file for the whole directory rather
//! than one per peer: a record is removed when a ceremony with a stranger ends, and a lock
//! file per peer would outlive it.

use std::time::Duration;

pub mod access;
pub mod actions;
pub mod audit;
pub mod messages;
pub mod moment;
pub(crate) mod pair;
pub mod paths;
pub(crate) mod record;
pub mod refusal;
pub mod rights;
pub mod runner;
pub mod screen;
pub mod tools;
pub mod transfer;

pub(crate) mod address;
pub(crate) mod binding;
pub(crate) mod connect;
pub(crate) mod inbox;
pub(crate) mod presence;
pub(crate) mod recovery;
pub(crate) mod store;
pub(crate) mod stream;
pub(crate) mod sweep;
pub(crate) mod tlv;
pub(crate) mod traverse;
pub(crate) mod tunnel;
pub(crate) mod window;

/// The shortest wait a throttling answer may name, and the floor every peer's number is read to.
///
/// A wait of nothing would read as "ask now" and turn a caller's retry into a spin, so every
/// service that names one names at least this, and a peer's number is read into the same range.
/// The service's own window is the ceiling.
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

/// How often a service sweeps the durable state it serves: the message queue's retention, its
/// taken identifiers and its receipts, and the action memory's compaction.
pub(crate) const SWEEP_EVERY: Duration = Duration::from_secs(30);

pub use access::{
    Account, Authority, Binding, Capability, Claim, Fact, FactError, Instance, Issuer, Label,
    LabelError, Pair, PersonName, Right, Standing,
};
pub use actions::{
    ACTION_BUDGET, ACTION_ID_BYTES, ACTION_MEMORY_RETENTION, ACTION_WINDOW, ActionAnswer,
    ActionError, ActionId, ActionKind, ActionMalformed, ActionMark, Actions, EXECUTION_BUDGET,
    Executed, Execution, ExecutionFuture, Executor, MAX_ACTION_BODY_BYTES, MAX_ACTIONS_PER_WINDOW,
    MAX_RESULT_BYTES,
};
pub use audit::{
    Act, AuditError, AuditLog, DropReason, Dropped, Entry, GrantKind, RefusedReason, Removed,
    WriteRefusal,
};
pub use messages::{
    Answer, Deliveries, Delivery, Envelope, EnvelopeId, FramingFault, Gap, MAX_BODY_BYTES,
    MAX_OFFERS_PER_WINDOW, MAX_QUEUE, MAX_RECEIPTS, MESSAGE_BUDGET, MESSAGE_RETENTION,
    MESSAGE_WINDOW, Message, MessageError, MessageMalformed, Messages, QueueState, Receipt, Sweep,
    TAKEN_RETENTION,
};
pub use moment::Moment;
pub use pair::{COMPARISON_SYMBOLS, Comparison, Opening, Outcome, PairError, Person, Role};
pub use presence::Registration;
pub use record::{
    Attempt, Limits, LimitsError, MAX_HELD_PEERS, MAX_REMEMBERED_ADDRESSES, MIN_ATTEMPT_LIFETIME,
    Malformed, RecordError, Timestamp,
};
pub use refusal::{Refusal, Step, TunnelReason};
pub use rights::{Closed, DefaultAct, Floor, NoFloor, Restored, Rights, RightsError};
pub use runner::{
    BeaconConfig, Link, Machine, MachineConfig, MachineError, MachineState, PairedPeer, Peer,
    PeerState, Recovery, Route,
};
pub use screen::{
    Available, Capture, Captured, Direction, Frames, MAX_FRAME_BYTES, MAX_INTERVAL,
    MAX_SCREEN_STARTS, MIN_INTERVAL, Running, SCREEN_SILENCE, SCREEN_STALL, SCREEN_START_BUDGET,
    SCREEN_START_WINDOW, Taken, View, ViewOutcome, ViewRefusal, ViewState, Views, Want, Watcher,
};
pub use tools::{
    Catalogue, LISTING_BUDGET, LISTING_WINDOW, Listing, MAX_CATALOGUE_BYTES,
    MAX_LISTINGS_PER_WINDOW, MAX_TOOL_NAME_BYTES, Tool, ToolError, ToolNameError,
};
pub use transfer::{
    Digest, Directory, Held, Incoming, MAX_PUBLISHED_NAMES, MAX_RUNNING_TRANSFERS,
    MAX_TRANSFER_BYTES, MAX_TRANSFER_NAME_BYTES, MAX_TRANSFER_RESUMES, MAX_TRANSFER_STARTS,
    MAX_UNFINISHED_BYTES, Offering, Read, Settled, Sink, SinkError, Source, Stored, TRANSFER_CHUNK,
    TRANSFER_GRACE, TRANSFER_STALL, TRANSFER_START_WINDOW, TRANSFER_THROTTLE_CAP, TRANSFER_WAIT,
    Transfer, TransferError, TransferFailure, TransferLimit, TransferName, TransferNameError,
    TransferOutcome, TransferState, Transfers, UNFINISHED_DIR, Unfinished,
};
pub use traverse::{MAX_CANDIDATES, PUNCH_REARM};
