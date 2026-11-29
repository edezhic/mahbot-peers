//! The peer layer: what a machine remembers, how two become acquainted, how they
//! stay connected, what a connected machine may do, and what it asks of another.
//!
//! Fourteen pieces, each with one job:
//!
//! - [`record`] is the durable memory: one file per peer under the storage root,
//!   private to the account the product runs as, published atomically, and additive
//!   so a newer record is still read by an older build.
//! - [`access`] is the connection level's vocabulary: the account on the instance,
//!   the assistant, the pair, the five capabilities, the rights, and the small
//!   versioned fact the binding travels as.
//! - [`binding`] is the one exchange that carries that fact over a live connection:
//!   best effort, bounded, and measured so it is not mistaken for the pair's traffic.
//! - [`pair`] is the acquaintance ceremony: commit-then-reveal over the beacon,
//!   six symbols two people compare, flights bound to the attempt, and a record
//!   written only after both people confirmed. It is the one place a peer becomes
//!   trusted.
//! - [`connect`] is the per-machine connection manager: the caller's hint, then every
//!   address the record proved recently, then the beacon — and, at the beacon, the punch that lets
//!   two machines behind network address translation meet, with the addresses an older moment
//!   names dialled beside the beacon's answer; one connection per pair with an asymmetric
//!   tie-break both sides compute the same way, and a fresh connection preferred over one that has
//!   stopped answering; each failure reported as itself; and a keeper that recovers the pair in
//!   paced episodes rather than stopping at the first failed dial.
//! - [`recovery`] is the one retry policy for a pair: episodes with growing gaps, a
//!   stated cap, a slow re-check once an episode is used up, the reasons that start a
//!   new one, the two states that are never retried, and the state a product reads to
//!   show what is happening.
//! - [`presence`] is the machine's one registration at the beacon: it registers itself and stays
//!   registered while it exists, takes the beacon up again after an outage, and is the one reader
//!   of what the beacon pushes, so a peer that remembers its address can still find it after a
//!   move.
//! - [`messages`] is what one machine says to another: a body queued durably at the
//!   sender, offered over the pair's live direct connection, decided by the receiver
//!   through the rights layer, deduplicated by envelope, delivered at least once,
//!   dropped after three days, and throttled when a peer floods.
//! - [`actions`] is what one machine asks another to do: an identifier the caller
//!   names, a kind, a bounded body and a bounded result, executed at most once.
//! - [`transfer`] is a whole file moving over the pair's connection: its own stream, an
//!   offer, the receiver's decision once, then the bytes with resume, integrity and
//!   backpressure.
//! - [`inbox`] is the one place a pair's connection is read: it accepts every stream
//!   after the binding exchange, decides by the frame's magic whether it is a message,
//!   an action or a transfer, and hands it to the layer that owns it.
//! - [`moment`] is the clock every service reads: one [`Moment`] the caller supplies, shared
//!   by the message, action and transfer layers, so all of them record the same moments.
//! - [`rights`] is the decision — may this connection, as this assistant, exercise
//!   this capability on this machine now — with the default, the host's floor and
//!   the trust withdrawal.
//! - [`audit`] is the record of every grant, refusal, ending, withdrawal, return,
//!   attempt-lock clearing, refused message, dropped queue, executed action and authorised
//!   transfer, written before the act it describes.
//!
//! Every type is re-exported here, so a caller names one path. A constant is too when a caller
//! acts on it — a bound it must plan around, a size it may fill, a window it may spend — and a
//! constant a layer paces itself with, or one that spells a storage format's internal layout,
//! stays on the module that owns it: a caller never sizes a record, a log, a label, a queue's
//! fields, an action memory's or a transfer's frame by hand, and a queue or memory file's byte
//! cap is its own business. The layers' malformed reasons are [`MessageMalformed`],
//! [`ActionMalformed`] and [`Malformed`] for the record, with [`FramingFault`] for the faults the
//! framing shares — except the transfer layer, which has none: no public entry point takes a
//! frame, so a frame it cannot read is the sender's "not understood" and nothing more. The
//! message wire types ([`Message`], [`Answer`]) are public like the beacon's closed message set:
//! a caller names what travels and does not extend it. [`ActionAnswer`] is public because
//! [`Actions::request`] returns it; `Action` itself is crate-private, because no public entry
//! point takes one. This crate writes the only answers there are.
//!
//! The functions that name what this crate owns on a root without opening or creating
//! it — [`record::RecordStore::path_for`], [`record::RecordStore::lock_path`],
//! [`record::RecordStore::dir_in`], [`audit::AuditLog::path_in`],
//! [`messages::Messages::path_for`], [`messages::Messages::lock_path_for`],
//! [`messages::Messages::dir_in`], [`actions::Actions::path_for`],
//! [`actions::Actions::lock_path_for`] and [`actions::Actions::dir_in`] — are public because a
//! person's backup or repair must be able to name it on a root where opening would fail or create
//! it, and to tell the file a writer locks from the file itself. The record's lock is one file
//! for the whole directory rather than one per peer: a record is removed when a ceremony with a
//! stranger ends, and a lock file per peer would outlive it.

use std::time::Duration;

pub mod access;
pub mod actions;
pub mod audit;
pub mod binding;
pub mod connect;
pub mod inbox;
pub mod messages;
pub mod moment;
pub mod pair;
pub mod presence;
pub mod record;
pub mod recovery;
pub mod rights;
pub mod transfer;

mod address;
mod store;
mod stream;
mod sweep;
mod tlv;
mod traverse;
mod window;

/// How often a service sweeps the durable state it serves: the message queue's retention and
/// taken identifiers, and the action memory's compaction.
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
    Act, AuditError, AuditLog, DropReason, Dropped, Entry, GrantKind, RefusedReason, WriteRefusal,
};
pub use binding::EXCHANGE_BUDGET;
pub use connect::{
    ACCEPT_IN_FLIGHT, ADDRESS_FRESH, Connections, DIAL_BUDGET, KEEPER_SETTLE, ManagerError,
    RECOVERY_FORGET, Started, TRUST_POLL, Traffic, VANISH_BOUND, Vanish,
};
pub use inbox::{Inbox, InboxError};
pub use messages::{
    Answer, Deliveries, Delivery, Envelope, EnvelopeId, FramingFault, Gap, MAX_BODY_BYTES,
    MAX_OFFERS_PER_WINDOW, MAX_QUEUE, MESSAGE_BUDGET, MESSAGE_RETENTION, MESSAGE_WINDOW, Message,
    MessageError, MessageMalformed, Messages, QueueState, Sweep, TAKEN_RETENTION,
};
pub use moment::Moment;
pub use pair::{
    COMPARISON_SYMBOLS, Ceremony, Comparison, Opening, Outcome, PAIR_FLIGHT_TIMEOUT, PairError,
    Person, Role, Turn,
};
pub use presence::{Flights, MAX_HELD, MAX_PENDING, Presence, Registration};
pub use record::{
    Attempt, Limits, MAX_HELD_PEERS, MAX_REMEMBERED_ADDRESSES, Malformed, PeerRecord, RecordError,
    RecordStore, Timestamp,
};
pub use recovery::{
    ConnectFailure, NotTrustedCause, RECOVERY_DIALS, RECOVERY_FIRST_GAP, RECOVERY_RECHECK,
    Recovery, StopCause,
};
pub use rights::{
    Closed, Decision, Floor, NoFloor, Question, Refusal, Restored, Rights, RightsError, Speaker,
    Step,
};
pub use transfer::{
    Digest, Held, Incoming, MAX_RUNNING_TRANSFERS, MAX_TRANSFER_NAME_BYTES, MAX_TRANSFER_STARTS,
    Offering, Read, Sink, Source, Stored, TRANSFER_CHUNK, TRANSFER_GRACE, TRANSFER_STALL,
    TRANSFER_START_WINDOW, TRANSFER_THROTTLE_CAP, TRANSFER_WAIT, Transfer, TransferError,
    TransferFailure, TransferLimit, TransferName, TransferState, Transfers,
};
pub use traverse::{MAX_CANDIDATES, PUNCH_REARM};
