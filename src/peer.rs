//! The peer layer: one machine runner and one runner per paired peer.
//!
//! [`Machine::open`] builds the machine from the supplies a product hands [`MachineConfig`], owns
//! the identity, the endpoint and the layers, prunes an attempt whose lifetime passed and ends a
//! right whose term passed. It builds the beacon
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
//! A machine may host no assistant of its own, take no message or run no action:
//! [`MachineConfig::binding`], [`MachineConfig::deliveries`] and [`MachineConfig::executor`] say
//! what each absence means.
//!
//! The peer layer's names are re-exported here, and every submodule is private except
//! [`paths`]: a caller names one path per name. The identity module's own names — a
//! [`Fingerprint`](crate::identity::Fingerprint), a key-file refusal, the repair a key file or a
//! root offers — are named through [`crate::identity`]. The names are:
//!
//! - the connection level's vocabulary: the account on the instance, the assistant, the pair, the
//!   five capabilities, the rights, and the small versioned fact the binding travels as.
//!   [`Machine::claim`] is the far side's copy of that fact, read as the hint a product binds on.
//! - [`Refusal`], the one vocabulary for a pair that is not working, and
//!   [`Refusal::person_can_help`], which every failure type in this module answers the same way —
//!   save [`FramingFault`], whose answer is its carrier's (`crate::peer::tlv` states the rule).
//!   [`Step`] alone answers it coarsely, because the wire carries a step and not the refusal.
//! - the acquaintance ceremony's caller side — [`Opening`], [`Person`], [`Outcome`] and the
//!   comparison — which [`Machine::pair`] runs.
//! - [`Rights`], the decision and the handle a person's acts are called on, with the floor.
//! - the message, action, transfer and screen handles a machine hands out, and the tools layer's
//!   verbs [`Machine::list_tools`] and [`Machine::invoke`]. [`crate::peer::Directory`] is the sink
//!   this crate ships: a product names one directory and receives offered files into it, and a
//!   product with another arrangement writes its own [`Sink`].
//! - [`AuditLog`], the record of the acts [`Act`] names, and states when each is written.
//! - the record's public half is [`Limits`], [`LimitsError`], [`Timestamp`], [`RecordError`] and
//!   [`RecordMalformed`]; the store and the record itself are internal.
//! - [`Moment`] is the clock every layer records from, and [`paths`] names what a backup or a
//!   repair must copy without opening the root.
//! - [`AsyncUdpSocket`] and [`Runtime`] are the transport crate's types a machine is handed, named
//!   here so a product does not depend on that crate to name its own configuration.
//!
//! The connection manager, the tunnel, the presence, the inbox, the binding exchange, the retry
//! policy and the ceremony's state machine are internal: the two runners own them, and the
//! workspace's own rig reaches them through the non-default `internals` feature, which is not a
//! product surface.
//!
//! A constant is public when a caller acts on it — a bound it must plan around, a size it may
//! fill, a window it may spend — and a constant a layer paces itself with, or one that spells a
//! storage format's internal layout, stays internal: a caller never sizes a record, a log, a
//! queue's fields, an action memory's or a transfer's frame by hand. The layers' malformed
//! reasons are [`MessageMalformed`], [`ActionMalformed`] and [`RecordMalformed`], with
//! [`FramingFault`] for the bytes a message or action frame and a queue or action memory are
//! worded in — except the tools, transfer and screen layers, which have none: no public entry
//! point takes a frame. A frame the crate cannot read earns the answer its layer gives: "not
//! understood" from the message, action, transfer and screen layers, and nothing at all from the
//! tools layer.
//! The message wire types ([`Message`], [`Answer`]) are public because a caller names what
//! travels and does not extend it. [`ActionAnswer`] is public because
//! [`Machine::request`] and [`Machine::invoke`] return it, and [`Listing`] because
//! [`Machine::list_tools`] does; the action itself is crate-private, because no public entry
//! point takes one. This crate writes the only answers there are.
//!
//! [`paths`] names what this crate owns on a root without opening or creating it — a
//! record, the file a writer locks, the audit log and its lock, a queue and its lock, an action
//! memory and its lock, and the key file — because a person's backup or repair must be able to
//! name them on a root where opening would fail or create them, and to tell the file a writer
//! locks from the file itself. The layers' own builders are crate-internal, so [`paths`] is
//! the one public spelling. The record's lock is one file for the whole directory rather
//! than one per peer: a record is removed when a ceremony with a stranger ends, and a lock
//! file per peer would outlive it.
//!
//! # One version
//!
//! One rule covers the peer protocol, the beacon protocol and every durable format: the version
//! this build writes is read and anything else is refused, with both versions named, with no
//! negotiation, no additivity inside a version and no compatibility path. Nothing older is
//! recognised and nothing is migrated. The README's *One version* section is the same policy told
//! to a product's reader.

use std::time::Duration;

pub(crate) mod access;
pub(crate) mod actions;
pub(crate) mod audit;
pub(crate) mod messages;
pub(crate) mod moment;
pub(crate) mod pair;
pub mod paths;
pub(crate) mod record;
pub(crate) mod refusal;
pub(crate) mod rights;
pub(crate) mod runner;
pub(crate) mod screen;
pub(crate) mod tools;
pub(crate) mod transfer;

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

pub(crate) use binding::PROTOCOL_VERSION;

/// The form byte every frame this build writes carries after its magic.
///
/// A frame's opening is its magic then this byte, and an answer's magic extends its request's on
/// purpose. So the byte is a form and not a version: the peer protocol's one version is
/// [`PROTOCOL_VERSION`], checked once per connection, and a byte that is not this build's form
/// means the bytes are not this build's frame.
pub(crate) const FORM: u8 = 1;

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

pub use crate::net::{TlsError, Transport, TransportError};
pub use access::{
    Account, Authority, Binding, Capability, Claim, Fact, FactError, Instance, Issuer, Label,
    LabelError, MAX_LABEL_BYTES, Pair, PersonName, Right, Standing,
};
pub use actions::{
    ACTION_ID_BYTES, ActionAnswer, ActionError, ActionId, ActionMalformed, ActionMark, Actions,
    Executed, Execution, ExecutionFuture, Executor, MAX_ACTION_BODY_BYTES, MAX_RESULT_BYTES,
};
pub use audit::{
    Act, AuditError, AuditLog, DropReason, Dropped, Entry, GrantKind, RefusedReason, Removed,
    WriteRefusal,
};
pub use messages::{
    Answer, Deliveries, Delivery, Envelope, EnvelopeId, FramingFault, Gap, MAX_BODY_BYTES,
    MAX_QUEUE, Message, MessageError, MessageMalformed, Messages, QueueState, Receipt, Sweep,
};
pub use moment::Moment;
pub use pair::{COMPARISON_SYMBOLS, Comparison, Opening, Outcome, PairError, Person, Role};
pub use presence::Registration;
pub use record::{
    Limits, LimitsError, MIN_ATTEMPT_LIFETIME, RecordError, RecordMalformed, Timestamp,
};
pub use refusal::{Refusal, Step, TunnelReason};
pub use rights::{Closed, DefaultAct, Floor, NoFloor, Restored, Rights, RightsError};
pub use runner::{
    BeaconConfig, Machine, MachineConfig, MachineError, MachineState, PairedPeer, Peer, PeerState,
    Recovery, Route,
};
pub use screen::{
    Available, Capture, Captured, Direction, Frames, MAX_FRAME_BYTES, MAX_INTERVAL, MIN_INTERVAL,
    Running, Taken, View, ViewOutcome, ViewRefusal, ViewStart, ViewState, Views, Want, Watcher,
};
pub use tools::{
    Catalogue, Listing, MAX_CATALOGUE_BYTES, MAX_TOOL_NAME_BYTES, Tool, ToolError, ToolNameError,
};
pub use transfer::{
    Digest, Directory, Held, Incoming, MAX_RUNNING_TRANSFERS, MAX_TRANSFER_BYTES,
    MAX_UNFINISHED_BYTES, Read, Settled, Sink, SinkError, Source, Stored, Transfer, TransferError,
    TransferFailure, TransferLimit, TransferName, TransferNameError, TransferOutcome,
    TransferState, Transfers, Unfinished,
};
// The transport crate's own types, named here so a product does not add that crate to name its
// machine's socket and runtime.
pub use quinn::{AsyncUdpSocket, Runtime};
