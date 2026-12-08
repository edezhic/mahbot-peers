//! An action: something one machine asks another to do, which must not happen twice.
//!
//! # At most once, and whose identifier it is
//!
//! An action carries an identifier the *caller* names, a kind and a bounded body. The crate
//! never mints one: a caller that repeats the same operation carries the same identifier and
//! is answered "already executed", while a person deliberately running the command again is a
//! new operation with a new identifier and does run. At most once therefore cannot be held by
//! this crate alone, and the obligation is the caller's: **remember an operation's identifier
//! before asking**, because a caller that forgets it and asks again after its own crash has
//! asked for a new operation. An identifier belongs to one operation; using it for a different
//! one is answered as a repeat, and that too is the caller's obligation.
//!
//! The receiving machine keeps a durable journal of the identifiers it has executed. A repeat
//! under a remembered identifier is not executed and is answered [`ActionAnswer::AlreadyExecuted`].
//! The identifier is remembered *before* the run it describes, so an action that ran is never
//! missing from the memory. Nothing is remembered for a refusal, and a decline is forgotten
//! again, because neither executed. The cost is stated rather than hidden: a crash in that
//! window can leave an identifier remembered for an action that did not run, and a repeat is
//! then answered "already executed" for something that never happened. A decline whose
//! identifier another writer holds at that instant is the same cost — the identifier stays
//! spent — and a repeat that arrives while the first run is still in progress gets the same
//! answer as one arriving after it. A decline releases the identifier, so a repeat after it
//! runs again; a memory that cannot release it never changes the answer — the release is
//! attempted, then the decline is answered, and only then does the refusal reach whoever
//! started the service, which retries a fault of the moment and ends on a decision.
//!
//! # No queue, and no automatic retry
//!
//! An action runs on the live connection and nowhere else. There is no sender-side
//! queue, no retention and no store-and-forward, because holding an action until a connection
//! appears is a retry wearing another name. If the pair is not connected when a person asks,
//! [`Machine::request`](crate::peer::Machine::request) dials — the plan allows exactly that — and
//! if the dial fails the caller is told the failure it already knows, with the action held
//! nowhere. A request this machine could not get onto the wire whole — no stream could be opened,
//! or the write did not finish — never runs: a frame cut short is a prefix, and no receiver runs
//! one. It is [`ActionError::NotSent`] unless the receiver answered the opening it saw before the
//! stream broke — a slow-down, or an over-cap frame's unreadable answer — in which case that
//! answer is returned. This layer keeps no mark for the request either way. Once the whole frame
//! is on the wire and no answer comes back, the action is marked unknown: the mark is durable,
//! kept per peer, bounded like the rest of what this machine remembers, survives a restart, and
//! is read back by [`Actions::unknown`]. A trace that cannot be kept is not claimed: the caller is
//! answered [`ActionError::Untraced`], which names both the outcome and the storage refusal, and
//! the receiver's journal still stops a repeat. While the mark is kept, the same identifier is
//! never offered again by this crate. The memory keeps the newest marks and drops the oldest to
//! make room; a repeat whose mark was dropped reaches the receiver, whose journal answers
//! "already executed" for as long as it remembers, so at-most-once still holds and only this
//! machine's trace is lost.
//!
//! # What the receiving machine decides, and in what order
//!
//! The connection's attested peer is the author; nothing in the body can change that or choose
//! which right is asked. The order is authenticate, the right, the floor, the kind, a
//! tool name the catalogue does not hold, the journal, the record of the execution, then the run.
//! A request is refused unless the peer is trusted, the pair is known to this machine and the
//! sender holds "work on me" for that pair's assistant; the pair is the one the message layer
//! uses — this machine's own binding where it decided, and otherwise the claim it was sent. A
//! pair that has neither is answered [`ActionAnswer::NotReady`], which is neither a refusal nor an
//! execution. A refusal names the step that refused it and is recorded; it is a
//! refusal of that action and never of the pair. The kind is checked after the right and the
//! floor, so a peer without "work on me" is refused at that step whatever kind it names; a kind
//! this build does not know is then answered [`ActionAnswer::Unsupported`] rather than run as a
//! command, and is not remembered because nothing ran.
//!
//! # The answer never guesses
//!
//! [`ActionAnswer::AlreadyExecuted`] means one thing only: this identifier is spent here and
//! will not be run again. It carries no result, because none is kept, and it makes no claim
//! about how the action ended. An action this machine's own code declines is answered
//! [`ActionAnswer::NotRun`] and is not remembered — a decline and a repeat are different
//! answers and neither is silence. The decline is answered even when the memory cannot release
//! the identifier: another writer leaves it spent, and a refusal that is a decision ends the
//! service after the answer rather than before it. A refusal is never remembered, so a person
//! who grants the right and repeats the operation gets it executed rather than "already
//! executed".
//!
//! [`ActionAnswer::NoSuchTool`] is its own answer: this machine declares no tool by that name, so
//! nothing ran and the identifier is not spent, and asking again answers the same. It is not
//! [`ActionAnswer::Unsupported`], which is a kind this build does not know, and not
//! [`ActionAnswer::NotRun`], which is a declared tool the executor declined. A declared tool is
//! covered by the one "work on me" right and no other: the library hands the body over and never
//! looks inside it.
//!
//! # The audit comes before the run
//!
//! The record of an execution is written before the run, as every entry that authorises work is:
//! it names the peer, the pair, the right it ran under and the identifier, and it never carries
//! the body — the crate does not write a peer's bytes into the log, so what the command
//! actually was is the product's own record, keyed by the identifier. Nothing is executed
//! unrecorded: if the entry cannot be written, the action does not run and the sender is told so
//! with [`ActionAnswer::NotRecorded`]. An entry the log cannot take therefore stops a peer from
//! acting, visibly and predictably, against an execution nobody recorded.
//!
//! # The memory is durable, per peer and bounded
//!
//! Remembered identifiers live under `actions/` in the storage root, private to the account the
//! product runs as, versioned and exact in the same way as everything else on that root, written
//! atomically and shared safely by every handle and every process on the root. They are
//! kept per peer, so one peer's flood cannot push another peer's identifiers out, and for
//! `ACTION_MEMORY_RETENTION` — after it a repeat of an old identifier may execute a second
//! time, which is the honest cost of remembering rather than the alternative. Expired entries
//! are cleared before the memory is called full. When it is full, new actions from that peer are
//! refused with [`ActionAnswer::MemoryFull`] rather than an identifier being forgotten to make
//! room: forgetting one would turn into a command running twice on someone's machine, which is
//! the whole rule's reason to exist. The way out for a machine that has filled it is the one
//! that already exists: a person withdraws trust in that machine. The record keeps the moment of
//! that withdrawal, and every look at the memory treats everything recorded before it as
//! gone, so the clearing does not depend on a service being up to notice it: a product that
//! stops the peer's service for the whole withdrawal and starts it again after the return still
//! forgets.
//!
//! # Executing takes time, and the layer bounds its waits
//!
//! The machine's own code is given `EXECUTION_BUDGET` to say whether it ran and what came
//! back. If it cannot answer within that bound, the sender is told
//! [`ActionAnswer::Unknown`] and the identifier stays remembered, because the action may well
//! have run. A slow execution never holds up a different pair, and one that panics tells the
//! sender the outcome is unknown and then ends the service with a visible fault, as a panicking
//! delivery sink already does.
//!
//! # One connection carries them all
//!
//! Messages, actions, listings and every other service share the pair's connection. An action in
//! flight does not count as the pair having carried traffic for the connection manager, while an
//! answer that means the receiving side accepted the operation does — it ran, ran with a result
//! too large to carry, or the identifier was already spent there. A message counts only the take;
//! an action also counts a repeat, because its journal proves the receiver accepted the operation
//! before. A listing counts only an answered catalogue, and `tools` states its
//! rule. Every other answer means nothing was taken, so a slow-down followed by a dropped
//! connection is not a link failure to be re-dialled.
//!
//! # Nothing acts on a body by itself
//!
//! This module hands the body to the [`Executor`] the product supplied and takes back whether
//! it ran and what came back. It names no capability and asks no question of its own: its
//! decisions are `Rights::may_run_action`, for an action and for a named tool call alike, whose
//! inputs are the transport's peer, the floor and the moment, plus a lookup of the tool's
//! name in this machine's own catalogue, which decides only whether this machine has that tool
//! and never what is allowed. The invariant `actions.no_capability_from_a_body` scans these
//! sources to keep it that way, so no path leads from a body to a right, a grant or a capability.

mod store;
mod wire;

use std::fmt;
use std::future::Future;
use std::io;
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use quinn::{Endpoint, RecvStream, Runtime, SendStream};

use crate::beacon::timeout;
use crate::hex;
use crate::identity::Fingerprint;
use crate::peer::FramingFault;
use crate::peer::access::Pair;
use crate::peer::audit::{Act, AuditError, AuditLog, Entry};
use crate::peer::connect::{Connections, DIAL_BUDGET, REQUEST_RECORD_READ, Traffic, Unvouched};
use crate::peer::moment::Moment;
use crate::peer::record::{RecordError, RecordStore, Timestamp};
use crate::peer::refusal::Refusal;
use crate::peer::rights::{Admission, Floor, Rights, RightsError, Step, Supplies};
use crate::peer::stream;
use crate::peer::tools::{Catalogue, ToolNameError, check_name};
use crate::peer::window::Windows;

/// The most bytes one action's body may have.
///
/// The action frame's own cap, carried by the frame's form. It is deliberately not the message
/// layer's number: the two are separate formats, so a change to one bound never moves the
/// other.
pub const MAX_ACTION_BODY_BYTES: usize = 4096;

/// The most bytes of a result the answer carries.
///
/// A result that does not fit is not carried and is not truncated: the answer says the action
/// ran and the result was too large to carry, so the identifier stays remembered.
pub const MAX_RESULT_BYTES: usize = 4096;

/// The bytes in an action's identifier.
///
/// Public as a format fact: [`ActionId::from_bytes`] and [`ActionId::as_bytes`] name the length
/// in their signatures, so a caller that holds an identifier as bytes need not spell `16` itself.
pub const ACTION_ID_BYTES: usize = 16;

/// The bytes an action request opens with, so the inbox can tell it from a message.
pub(crate) const ACTION_MAGIC: &[u8] = wire::ACTION_MAGIC;

/// The most bytes one action's file may have.
///
/// A file at `MAX_EXECUTED` executed identifiers and `MAX_UNKNOWN` marks sits well under
/// this; the cap keeps a hostile file from being read into memory and refuses a write that
/// would produce a file this build could not read back. It is the format's own number, so it is
/// named here and not re-exported at `peer`, as the record's and the queue's caps are not.
pub const MAX_ACTIONS_BYTES: u64 = 512 * 1024;

/// How many executed identifiers one peer's memory keeps.
pub(crate) const MAX_EXECUTED: usize = 2048;

/// How many unknown marks one peer's memory keeps.
pub(crate) const MAX_UNKNOWN: usize = 2048;

/// How long an executed identifier is remembered, and how long an unknown mark is kept.
///
/// Past it a repeat of an old identifier may execute a second time, which is the honest cost of
/// remembering by identifier and nothing else. It is the message layer's week for its taken
/// identifiers.
pub const ACTION_MEMORY_RETENTION: Duration = Duration::from_hours(7 * 24);

/// The window a receiver counts one peer's actions in.
pub const ACTION_WINDOW: Duration = Duration::from_secs(60);

/// How many actions one peer may send per `ACTION_WINDOW`.
pub const MAX_ACTIONS_PER_WINDOW: u32 = 30;

/// The one bound on one request, measured by the injected runtime.
///
/// One request has one bound, and everything the crate waits for on the person's behalf is
/// inside it, reading the record included: reaching the pair, opening the stream, writing the
/// frame and reading the answer share this budget, so a caller waits at most this long for one
/// action's outcome. It is the read's own window plus one dial,
/// `DIAL_BUDGET`: a record fault that clears costs at most the rounds it took, and the read
/// never spends the budget's last dial-length — the time one dial can take, from the caller's
/// hint and the remembered address, through the beacon, to the address the beacon names. A dial
/// started in that length runs to its own end, so the read cannot be why the dial did not happen;
/// a fault still unread when it begins is answered with the pair's own reason, which is the
/// deferral when the state names none other.
///
/// What the crate writes *after* the work is not a wait and is not cut short by the budget: an
/// outcome that may have happened is remembered whatever the clock says, and a memory that
/// could not be written is reported as the fault it is. A receiver's own `unknown` answer for a
/// slow execution arrives only if the dial and the stream open left `EXECUTION_BUDGET` of the
/// budget; when they did not, the sender stops waiting first and marks the action unknown
/// itself, which is the same answer.
pub const ACTION_BUDGET: Duration = Duration::from_secs(185);
// The published total is the two halves: a stage added to either without re-arguing the total
// fails the build here rather than quietly making a caller wait longer than the number it was
// given.
const _: () = assert!(
    ACTION_BUDGET.as_secs() == REQUEST_RECORD_READ.as_secs() + DIAL_BUDGET.as_secs(),
    "the action budget is not the read's window plus one dial"
);
// The record read reserves one dial of the budget, so a budget that is not longer than a dial
// would leave nothing to reserve: the reservation refuses at compile time rather than reading
// the whole budget and cutting the dial it promised.
const _: () = assert!(
    DIAL_BUDGET.as_nanos() < ACTION_BUDGET.as_nanos(),
    "the action budget is not longer than the dial its record read reserves"
);

/// How long the machine's own code has to say whether it ran and what came back.
pub const EXECUTION_BUDGET: Duration = Duration::from_secs(60);

/// The most bytes one request may occupy on the wire.
pub(crate) const MAX_ACTION_FRAME_BYTES: usize = MAX_ACTION_BODY_BYTES + 256;

/// How many bytes of an answer this build reads.
///
/// An answer is a magic, its form byte, a status and at most a result of [`MAX_RESULT_BYTES`] or a
/// four-byte delay. An answer longer than this is not read whole, which is no answer at all.
pub(crate) const ACTION_ANSWER_BYTES: usize = MAX_RESULT_BYTES + 256;

/// The name of an operation: [`ACTION_ID_BYTES`] bytes, named once by the caller.
///
/// The identifier is what a receiver deduplicates on. It is not a key and proves nothing: it is
/// a name, and the author is the connection's attested peer. The crate never mints one — see
/// the module documentation for the caller's obligation.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActionId([u8; ACTION_ID_BYTES]);

impl ActionId {
    /// Read an identifier from its bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; ACTION_ID_BYTES]) -> Self {
        Self(bytes)
    }

    /// The identifier lowercase hex names, or `None` for anything else.
    #[must_use]
    pub fn from_hex(text: &str) -> Option<Self> {
        let bytes = hex::decode(text)?;
        <[u8; ACTION_ID_BYTES]>::try_from(bytes.as_slice())
            .ok()
            .map(Self)
    }

    /// The identifier's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; ACTION_ID_BYTES] {
        &self.0
    }
}

impl fmt::Display for ActionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex::write(f, &self.0)
    }
}

impl fmt::Debug for ActionId {
    /// The identifier's one spelling, not a second one.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// What an action asks for, as a closed list.
///
/// [`Self::COMMAND`] and [`Self::TOOL`] are the kinds this build knows. A value outside the list
/// is one this build never writes: the receiver answers it as [`ActionAnswer::Unsupported`] rather
/// than run it as a command. Screen input is not built here:
/// a picture of a screen is the screen layer's, and a click or a key is separate work.
///
/// Crate-internal: a product names an action by its verb — [`Machine::request`] for a command,
/// [`Machine::invoke`] for a tool — and never supplies a kind.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct ActionKind(u8);

impl ActionKind {
    /// Run a command: the plan's "work on me".
    pub const COMMAND: Self = Self(1);

    /// Run one of this machine's declared tools: a tool call names its tool beside its body.
    pub const TOOL: Self = Self(2);

    /// The byte a frame carries.
    #[must_use]
    pub(crate) const fn as_byte(self) -> u8 {
        self.0
    }

    /// The kind a stored byte names, known or not.
    ///
    /// Only a decoder uses this: a kind this build does not know is answered as unsupported,
    /// and no executor is handed one.
    pub(crate) const fn from_raw(byte: u8) -> Self {
        Self(byte)
    }
}

impl fmt::Display for ActionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::COMMAND => f.write_str("run a command"),
            Self::TOOL => f.write_str("run a tool"),
            Self(byte) => write!(f, "action kind {byte}"),
        }
    }
}

impl fmt::Debug for ActionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// One action as it travels: its identifier, its kind, the tool it names and its body.
///
/// Crate-private: no public entry point takes one — [`Actions::request`] and [`Actions::invoke`]
/// take the pieces.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Action {
    id: ActionId,
    kind: ActionKind,
    body: Vec<u8>,
    tool: Option<String>,
}

impl Action {
    /// Compose a command from its identifier and body.
    ///
    /// # Errors
    ///
    /// [`ActionError::Body`] when the body is longer than [`MAX_ACTION_BODY_BYTES`].
    pub(crate) fn command(id: ActionId, body: impl Into<Vec<u8>>) -> Result<Self, ActionError> {
        Ok(Self {
            id,
            kind: ActionKind::COMMAND,
            body: checked_body(body)?,
            tool: None,
        })
    }

    /// Compose a tool call from its identifier, the tool's name and its body.
    ///
    /// # Errors
    ///
    /// [`ActionError::ToolName`] when `name` cannot name a tool, and [`ActionError::Body`] when
    /// the body is longer than [`MAX_ACTION_BODY_BYTES`].
    pub(crate) fn tool(
        id: ActionId,
        name: &str,
        body: impl Into<Vec<u8>>,
    ) -> Result<Self, ActionError> {
        check_name(name).map_err(ActionError::ToolName)?;
        Ok(Self {
            id,
            kind: ActionKind::TOOL,
            body: checked_body(body)?,
            tool: Some(name.to_owned()),
        })
    }

    /// The operation's identifier, as the caller named it.
    #[must_use]
    pub(crate) const fn id(&self) -> ActionId {
        self.id
    }

    /// What the action asks for.
    #[must_use]
    pub(crate) const fn kind(&self) -> ActionKind {
        self.kind
    }

    /// The tool this call names, as the caller gave it, or `None` for a command. The receiver
    /// resolves the name against its own catalogue; on this side it is the caller's.
    #[must_use]
    pub(crate) fn tool_name(&self) -> Option<&str> {
        self.tool.as_deref()
    }

    /// The body, exactly as the caller composed it.
    #[must_use]
    pub(crate) fn body(&self) -> &[u8] {
        &self.body
    }

    /// The action's bytes, as the request carries them.
    ///
    /// Infallible: [`Self::new`] and [`Self::decode`] both hold the body to
    /// [`MAX_ACTION_BODY_BYTES`], which fits the frame's own length field.
    pub(crate) fn encode(&self) -> Vec<u8> {
        wire::encode_action(self)
    }

    /// One action, from the bytes a request carried.
    ///
    /// # Errors
    ///
    /// [`ActionError::Frame`], naming what is wrong with the bytes.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, ActionError> {
        wire::decode_action(bytes)
    }
}

impl fmt::Debug for Action {
    /// The identifier, the kind, the tool's name and the body's length, never the body.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Action")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("body_len", &self.body.len())
            .field("tool", &self.tool)
            .finish()
    }
}

/// Check one body against the frame's cap, answering it unchanged.
///
/// # Errors
///
/// [`ActionError::Body`] when `body` is longer than [`MAX_ACTION_BODY_BYTES`].
fn checked_body(body: impl Into<Vec<u8>>) -> Result<Vec<u8>, ActionError> {
    let body = body.into();
    if body.len() > MAX_ACTION_BODY_BYTES {
        return Err(ActionError::Body {
            bytes: body.len(),
            limit: MAX_ACTION_BODY_BYTES,
        });
    }
    Ok(body)
}

/// The answer to one action: what the receiving machine tells the sender, and what
/// [`Machine::request`](crate::peer::Machine::request) returns.
///
/// One vocabulary serves both, because the two are one fact: the receiver composes the answer,
/// the sender reads it whole or not at all, and a caller is told exactly what the receiver
/// answered. Every variant is itself — a run, a run whose result was not carried, a repeat, a
/// decline, a refusal, a not-ready, an unsupported kind, a name this machine does not declare,
/// an unknown, a slow-down, a full memory, an unrecorded execution, a busy memory and an
/// unreadable frame are never merged into one "no".
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ActionAnswer {
    /// The action ran and its result is here.
    Ran {
        /// What the machine's own code returned.
        result: Vec<u8>,
    },
    /// The action ran, and the result was too large to carry.
    RanNotCarried,
    /// The identifier is one this machine executed before. It carries no result, because none
    /// is kept, and makes no claim about how the action ended.
    AlreadyExecuted,
    /// The machine's own code declined to run it. It is not remembered — unless another writer
    /// holds the memory at that instant, in which case the identifier stays spent, the same
    /// cost as a crash between remembering and running. The decline is answered before any
    /// memory refusal can end the service or be retried, so it never becomes an unknown.
    NotRun,
    /// The receiver refused it, at this step. The class is all the sender is told: why is the
    /// receiver's business, and its words stay there.
    Refused {
        /// The step that refused.
        step: Step,
    },
    /// The pair has no name yet — neither this machine's binding nor the far side's claim has
    /// arrived: the caller may ask again once one has.
    NotReady,
    /// This build does not know the action's kind; it was not run and is not remembered.
    Unsupported,
    /// This machine declares no tool by that name. Nothing ran, nothing was remembered, and the
    /// identifier is not spent: asking again answers the same. It is not [`Self::Unsupported`],
    /// which is a kind this build does not know, and not [`Self::NotRun`], which is a declared
    /// tool the executor declined.
    NoSuchTool,
    /// The action may have run, and its result did not come back within the bound. A receiver
    /// that took the request keeps the identifier in its journal, so a repeat there is answered
    /// "already executed"; this machine also records the unknown trace, and a restart still
    /// shows it. This crate never offers the identifier again while that mark is kept; the
    /// memory's own bound drops the oldest, and a repeat then reaches the receiver's journal
    /// instead. An answer that never came back says nothing about what the receiver holds: it
    /// may not have seen the request at all.
    Unknown,
    /// Too many actions in the window; wait this long before asking again.
    SlowDown {
        /// How long until the receiver's window turns: at least
        /// [`MIN_THROTTLE_WAIT`](crate::peer::MIN_THROTTLE_WAIT), at most `ACTION_WINDOW`. A
        /// wait this machine writes is inside both, and a peer's answer is read into the same
        /// range.
        retry_after: Duration,
    },
    /// The journal is full: a new identifier is refused rather than an old one forgotten.
    MemoryFull,
    /// The execution could not be recorded in the log, so it did not run.
    NotRecorded,
    /// Another writer holds this machine's memory for the peer this instant; nothing ran and
    /// nothing was remembered, and the same call is worth making again.
    Busy,
    /// The receiver could not read the frame, so nothing ran and the identifier is not spent.
    ///
    /// A receiver answers it to a frame this build cannot decode — one longer than the layer's
    /// cap, or one whose fields are wrong. A frame whose opening bytes never completed the
    /// action magic is classified as a message by the inbox and answered by the message layer,
    /// so it reaches the sender as [`Self::Unknown`] instead.
    Unreadable,
}

impl ActionAnswer {
    /// The answer's bytes.
    pub(crate) fn encode(&self) -> Vec<u8> {
        wire::encode_answer(self)
    }

    /// One answer, from the bytes a reply carried.
    ///
    /// # Errors
    ///
    /// [`ActionError::Frame`], naming what is wrong with the bytes: a frame this build cannot
    /// read, a missing status, or one it does not know.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, ActionError> {
        wire::decode_answer(bytes)
    }

    /// Whether a person's act can change this answer: the one question every failure answers the
    /// same way.
    ///
    /// `None` when the answer is not a failure: a result that arrived, a repeat of an identifier
    /// already executed, and a machine that declined to run it are what happened, not a refusal.
    /// A refusal answers its step. A not-ready answers true, because a person names the assistant
    /// the pair belongs to and the call may then be made. Everything else is a failure no person's
    /// act changes.
    #[must_use]
    pub fn person_can_help(&self) -> Option<bool> {
        match self {
            Self::Ran { .. } | Self::RanNotCarried | Self::AlreadyExecuted | Self::NotRun => None,
            Self::Refused { step } => Some(step.person_can_help()),
            Self::NotReady => Some(true),
            Self::Unsupported
            | Self::NoSuchTool
            | Self::Unknown
            | Self::SlowDown { .. }
            | Self::MemoryFull
            | Self::NotRecorded
            | Self::Busy
            | Self::Unreadable => Some(false),
        }
    }
}

impl fmt::Debug for ActionAnswer {
    /// The variant and a result's length, never the result.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ran { result } => f
                .debug_struct("Ran")
                .field("result_len", &result.len())
                .finish(),
            Self::RanNotCarried => f.write_str("RanNotCarried"),
            Self::AlreadyExecuted => f.write_str("AlreadyExecuted"),
            Self::NotRun => f.write_str("NotRun"),
            Self::Refused { step } => f.debug_struct("Refused").field("step", step).finish(),
            Self::NotReady => f.write_str("NotReady"),
            Self::Unsupported => f.write_str("Unsupported"),
            Self::NoSuchTool => f.write_str("NoSuchTool"),
            Self::Unknown => f.write_str("Unknown"),
            Self::SlowDown { retry_after } => f
                .debug_struct("SlowDown")
                .field("retry_after", retry_after)
                .finish(),
            Self::MemoryFull => f.write_str("MemoryFull"),
            Self::NotRecorded => f.write_str("NotRecorded"),
            Self::Busy => f.write_str("Busy"),
            Self::Unreadable => f.write_str("Unreadable"),
        }
    }
}

/// What the machine's own code is handed for one action.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Execution {
    /// The transport's attested peer: the author, taken from the connection.
    pub peer: Fingerprint,
    /// The pair the action ran under: the machine and the assistant it is connected to.
    pub pair: Pair,
    /// The operation's identifier, as the sender named it.
    pub id: ActionId,
    /// The body, exactly as the sender composed it.
    pub body: Vec<u8>,
    /// The tool this call names, exactly as this machine declared it, or `None` when the action is
    /// a command. The name travels beside the body and never inside it.
    pub tool: Option<String>,
}

impl fmt::Debug for Execution {
    /// The identifiers, the pair, the tool's name and the body's length, never the body.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Execution")
            .field("peer", &self.peer)
            .field("pair", &self.pair)
            .field("id", &self.id)
            .field("body_len", &self.body.len())
            .field("tool", &self.tool)
            .finish()
    }
}

/// What the machine's own code says it did.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Executed {
    /// It ran, and this is what came back.
    Ran {
        /// The result, which the answer carries when it fits [`MAX_RESULT_BYTES`].
        result: Vec<u8>,
    },
    /// It did not run: the command was not one this machine runs, or the person running it
    /// said no. Nothing is remembered for a decline.
    Declined,
}

/// The future one execution returns.
pub type ExecutionFuture<'a> = Pin<Box<dyn Future<Output = Executed> + Send + 'a>>;

/// Where an action goes to be executed.
///
/// The crate never runs anything itself: it hands a command's body, or a tool's name and its
/// body, to this and takes back whether it ran and what came back. The future is polled under
/// `EXECUTION_BUDGET`; when the budget passes it is dropped and the sender is answered
/// [`ActionAnswer::Unknown`], because the action may already have run. A product that must let
/// the work finish should hand it to its own task and await the outcome here, so a dropped future
/// does not stop the work. A panic —
/// in `execute` itself or in the future it returns — tells the sender the outcome is unknown and
/// ends the service with a visible fault, as a panicking delivery sink does.
pub trait Executor: Send + Sync {
    /// Run one action, answering whether it ran and what came back.
    fn execute(&self, action: Execution) -> ExecutionFuture<'_>;
}

/// One identifier this machine sent to a peer and never heard the result of.
///
/// The mark is durable and survives a restart; [`Actions::unknown`] reads it back. It is not a
/// queue: nothing is held for a retry. While the mark is kept, this crate never offers the
/// identifier again; the memory drops the oldest past its bound, and a repeat whose mark was
/// dropped reaches the receiver's journal instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionMark {
    /// The operation's identifier.
    pub id: ActionId,
    /// The moment it became unknown.
    pub at: Timestamp,
}

/// The action layer of one machine.
///
/// Built once per storage root, like the records and the log: the store it holds names the
/// root's `actions/` directory, and a second layer over one root shares it rather than copying
/// it.
pub struct Actions {
    rights: Rights,
    floor: Arc<dyn Floor>,
    moment: Arc<dyn Moment>,
    executor: Option<Arc<dyn Executor>>,
    catalogue: Arc<Catalogue>,
    runtime: Arc<dyn Runtime>,
    store: store::ActionStore,
    /// The receiver's token buckets, one per peer, in memory only.
    windows: Windows,
}

impl fmt::Debug for Actions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Actions")
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

impl Actions {
    /// Open the action layer over `root`.
    ///
    /// The root must exist and is never created: a mistyped or deleted root must fail loudly,
    /// not answer an empty memory that looks like a machine that never acted. The `actions/`
    /// directory is created on the first start and held to the key file's rule.
    ///
    /// The records and the log are the caller's handles — build them over the same root — and
    /// the decision is built from them here. The floor, the clock, the executor and the runtime
    /// are injected: this crate has no runtime of its own, and the layer needs one to measure
    /// its waits and to answer a peer. The catalogue is the tools this machine declares, which
    /// decides whether a named tool call reaches the executor at all.
    ///
    /// # Errors
    ///
    /// [`ActionError::RootMissing`] when the root is not a directory, and
    /// [`ActionError::Insecure`] when `actions/` is reachable by another account.
    #[expect(
        clippy::too_many_arguments,
        reason = "one supply per product surface, named at the one call site that wires them"
    )]
    pub(crate) fn open(
        root: &Path,
        records: RecordStore,
        audit: AuditLog,
        floor: Arc<dyn Floor>,
        moment: Arc<dyn Moment>,
        executor: Option<Arc<dyn Executor>>,
        catalogue: Arc<Catalogue>,
        runtime: Arc<dyn Runtime>,
    ) -> Result<Self, ActionError> {
        let store = store::ActionStore::open(root)?;
        let supplies = Supplies {
            work: executor.is_some(),
            ..Supplies::NONE
        };
        Ok(Self {
            rights: Rights::new(records, audit, supplies, Arc::clone(&moment)),
            floor,
            moment,
            executor,
            catalogue,
            runtime,
            store,
            windows: Windows::new(),
        })
    }

    /// Whether this layer was handed an executor, which is the machine's "work on me" supply: the
    /// tools layer is opened from the same answer, so the two cannot disagree.
    pub(crate) const fn serves_work(&self) -> bool {
        self.executor.is_some()
    }

    /// Ask `peer` to run one command, and answer what became of it.
    ///
    /// This is the machine runner's path — it takes the manager and the endpoint no product can
    /// name — and the product's verb is [`Machine::request`](crate::peer::Machine::request).
    ///
    /// The record is read first: a peer this machine no longer remembers, one whose trust it
    /// withdrew, or a pair closed by failed comparisons is refused before anything is
    /// sent. A body over [`MAX_ACTION_BODY_BYTES`] is refused, and an identifier already marked
    /// unknown for this peer is answered [`ActionAnswer::Unknown`] without being offered again.
    ///
    /// # Errors
    ///
    /// The record's three refusals — [`Refusal::NotPaired`], [`Refusal::TrustWithdrawn`] and
    /// [`Refusal::Closed`], each answered as `ActionError::Refused` — a record whose bytes cannot
    /// be read, [`ActionError::Body`], the dial's own failure — including the deferral a fault
    /// still unread when the budget's last dial-length begins becomes — a request that may not
    /// have left, [`ActionError::Untraced`] when the unknown trace could not be kept, and the
    /// log's and the decision's own refusals.
    pub(crate) async fn request(
        &self,
        connections: &Connections,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        id: ActionId,
        body: &[u8],
    ) -> Result<ActionAnswer, ActionError> {
        let action = Action::command(id, body)?;
        self.ask(connections, endpoint, peer, action).await
    }

    /// Ask `peer` to run one of its declared tools, by name, and answer what became of it.
    ///
    /// The action layer's guarantees hold: the identifier is the caller's and must be remembered
    /// before asking, a repeat of one that ran answers [`ActionAnswer::AlreadyExecuted`], and an
    /// unknown outcome is marked durably and never retried by this crate. A name that cannot name
    /// a tool is refused here with [`ActionError::ToolName`], before anything is sent; a name the
    /// receiving machine does not declare is its answer, [`ActionAnswer::NoSuchTool`], and is not
    /// remembered there.
    ///
    /// # Errors
    ///
    /// The action layer's refusals, in the same vocabulary [`Self::request`] uses.
    pub(crate) async fn invoke(
        &self,
        connections: &Connections,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        id: ActionId,
        name: &str,
        body: &[u8],
    ) -> Result<ActionAnswer, ActionError> {
        let action = Action::tool(id, name, body)?;
        self.ask(connections, endpoint, peer, action).await
    }

    /// Offer one composed action and answer what became of it.
    ///
    /// The deadline, the record read, the dial and the answer are the same for a command and a
    /// tool call: the only difference between them is the frame [`Action`] composes.
    async fn ask(
        &self,
        connections: &Connections,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        action: Action,
    ) -> Result<ActionAnswer, ActionError> {
        let id = action.id();
        // One budget for the whole request: the deadline is taken once and every wait below
        // shares it, so a call that reaches a dead connection cannot spend a second one.
        let now = self.runtime.now();
        let deadline = now + ACTION_BUDGET;
        // The read has its own window, and the dial its own: the budget is their sum, checked at
        // compile time, so the read cannot be why the dial did not happen and a longer dial is
        // never paid for by the read.
        let reading = now + REQUEST_RECORD_READ;
        // The record is read through the manager, which is the one place a read is classified: a
        // fault that may pass is deferred there and folded into the pair's state.
        let record = match connections.vouched(peer, reading).await {
            Ok(record) => record,
            Err(Unvouched::Unreadable(error)) => return Err(error.into()),
            Err(Unvouched::Refused(refusal)) => return Err(ActionError::Refused(refusal)),
        };
        let now = self.moment.now();
        let since = record.last_withdrawn_at();
        if self.store.is_unknown(peer, id, now, since)? {
            return Ok(ActionAnswer::Unknown);
        }
        let traffic = Self::reachable(connections, endpoint, peer, deadline).await?;
        let offered = {
            let _round = traffic.round();
            offer(&*self.runtime, traffic.connection(), &action, deadline).await
        };
        match offered {
            // The frame may be whole on the wire and no answer came back, so the action may
            // have run. The mark is a trace, not the answer.
            Offered::NoAnswer => {
                self.trace(*peer, id, since)?;
                Ok(ActionAnswer::Unknown)
            }
            // The request may not have left this machine: this layer keeps no mark for it.
            Offered::NotSent => Err(ActionError::NotSent { peer: *peer }),
            // The peer answered. A receiver that could not say whether it ran answered
            // `Unknown`; the action may have run, so the sender keeps the same durable trace
            // it keeps for a lost answer, and a restart still shows it.
            Offered::Answer(answer) => {
                if matches!(answer, ActionAnswer::Unknown) {
                    self.trace(*peer, id, since)?;
                }
                // Only an answer that means the receiving side accepted the operation is the
                // pair's traffic; every other answer means nothing was taken. An in-flight
                // action is not the pair's traffic either.
                if matches!(
                    answer,
                    ActionAnswer::Ran { .. }
                        | ActionAnswer::RanNotCarried
                        | ActionAnswer::AlreadyExecuted
                ) {
                    traffic.took();
                }
                Ok(answer)
            }
        }
    }

    /// The identifiers this machine sent to `peer` and never heard the result of.
    ///
    /// Read back after a restart, so the one trace that something may have run is not lost.
    /// Marks past `ACTION_MEMORY_RETENTION` are not returned, and neither is a mark recorded
    /// before this machine's most recent withdrawal of trust in the peer.
    ///
    /// A mark is written when no answer comes back, including when the receiver answers that
    /// it could not tell. It can be lost if another writer holds the memory at that instant —
    /// the same cost as a crash between remembering and running — but the receiver's journal
    /// still stops a second run, so at-most-once does not depend on the mark. The newest marks
    /// are kept and the oldest are dropped past the memory's bound, for the same reason: a
    /// repeat whose mark was dropped reaches the receiver's journal rather than running twice.
    ///
    /// # Errors
    ///
    /// The memory's own refusals.
    pub fn unknown(&self, peer: &Fingerprint) -> Result<Vec<ActionMark>, ActionError> {
        let since = self
            .rights
            .records()
            .reread(peer)?
            .and_then(|record| record.last_withdrawn_at());
        self.store.unknown(peer, self.moment.now(), since)
    }

    /// Drop the memory a peer's most recent trust withdrawal made moot.
    ///
    /// The machine runner calls this for every peer on its own cadence — including a peer
    /// whose runner has ended — so a product does not have to call it; it is public for a
    /// repair tool that wants a sweep of its own. The inbox also calls it once
    /// every `SWEEP_EVERY` for the pairs it serves.
    ///
    /// # Errors
    ///
    /// [`ActionError::Busy`] when another writer holds the memory this instant, and the
    /// memory's and the record's own refusals.
    pub fn sweep(&self, peer: &Fingerprint) -> Result<(), ActionError> {
        let Some(since) = self
            .rights
            .records()
            .reread(peer)?
            .and_then(|record| record.last_withdrawn_at())
        else {
            return Ok(());
        };
        self.store.sweep(peer, since)
    }

    /// The moment this layer reads, for the inbox's sweep.
    pub(crate) fn now(&self) -> Timestamp {
        self.moment.now()
    }

    /// The directory under `root` that holds the memories.
    ///
    /// Crate-internal for the same reason the record's and the queue's are: a backup or a
    /// repair must be able to name it on a root where opening would fail or create it, and
    /// asks [`crate::peer::paths::actions`], which is the public spelling.
    #[must_use]
    pub(crate) fn dir_in(root: &Path) -> PathBuf {
        store::dir_in(root)
    }

    /// The path of `peer`'s memory under `root`.
    ///
    /// Crate-internal for the same reason [`Self::dir_in`] is: a caller that must name one
    /// memory without opening the store — a repair, a backup — asks
    /// [`crate::peer::paths::action_memory`], which is the public spelling.
    #[must_use]
    pub(crate) fn path_for(root: &Path, peer: &Fingerprint) -> PathBuf {
        store::path_in(&Self::dir_in(root), peer)
    }

    /// The lock file a writer of `peer`'s memory holds, beside the memory itself.
    ///
    /// Crate-internal for the reason [`Self::path_for`] is: a backup or a repair must be able
    /// to tell the file a writer locks from the memory it writes, and asks
    /// [`crate::peer::paths::action_lock`], which is the public spelling.
    #[must_use]
    pub(crate) fn lock_path_for(root: &Path, peer: &Fingerprint) -> PathBuf {
        store::lock_in(&Self::dir_in(root), peer)
    }

    /// Answer one action request on `send`/`recv`, whose first bytes are `prefix`.
    pub(crate) async fn receive(
        &self,
        peer: Fingerprint,
        send: SendStream,
        mut recv: RecvStream,
        prefix: Vec<u8>,
    ) -> Result<(), ActionError> {
        let now = self.moment.now();
        let bytes = match stream::read_request(
            &*self.runtime,
            &self.windows,
            &peer,
            now,
            ACTION_WINDOW,
            MAX_ACTIONS_PER_WINDOW,
            &mut recv,
            prefix,
            MAX_ACTION_FRAME_BYTES,
        )
        .await
        {
            stream::Request::Frame(bytes) => bytes,
            stream::Request::SlowDown(retry_after) => {
                reply(
                    &*self.runtime,
                    send,
                    &ActionAnswer::SlowDown { retry_after },
                )
                .await;
                return Ok(());
            }
            stream::Request::TooLong => {
                reply(&*self.runtime, send, &ActionAnswer::Unreadable).await;
                return Ok(());
            }
            stream::Request::Stopped => return Ok(()),
        };
        let Ok(action) = Action::decode(&bytes) else {
            reply(&*self.runtime, send, &ActionAnswer::Unreadable).await;
            return Ok(());
        };
        self.decide_and_run(peer, action, now, send).await
    }

    /// Decide one decoded action and run it if it may be run, answering the sender.
    async fn decide_and_run(
        &self,
        peer: Fingerprint,
        action: Action,
        now: Timestamp,
        send: SendStream,
    ) -> Result<(), ActionError> {
        let (pair, right, since) = match self.rights.may_run_action(&peer, &*self.floor, now)? {
            Admission::Allowed { pair, right, since } => (pair, right, since),
            Admission::Unbound => {
                reply(&*self.runtime, send, &ActionAnswer::NotReady).await;
                return Ok(());
            }
            Admission::Refused(refusal) => {
                reply(
                    &*self.runtime,
                    send,
                    &ActionAnswer::Refused {
                        step: refusal.wire_step(),
                    },
                )
                .await;
                return Ok(());
            }
        };
        // The right and the floor are settled first, so a peer without "work on me" is refused
        // at that step whatever kind or tool it names. A name this machine does not declare is
        // then its own answer, before anything runs and before the identifier is remembered:
        // no act is authorised, so no row is written and asking again answers the same. A kind
        // this build does not know is refused rather than run as a command.
        let tool = match action.kind() {
            ActionKind::COMMAND => None,
            ActionKind::TOOL => {
                let name = action
                    .tool_name()
                    .expect("a decoded tool call carries a name");
                let Some(tool) = self.catalogue.get(name) else {
                    reply(&*self.runtime, send, &ActionAnswer::NoSuchTool).await;
                    return Ok(());
                };
                // The name the audit records is the catalogue's own, not the frame's: the two
                // match by the exact lookup above, and the row says what this machine declared.
                Some(tool)
            }
            _ => {
                reply(&*self.runtime, send, &ActionAnswer::Unsupported).await;
                return Ok(());
            }
        };
        let id = action.id();
        match self.store.remember(&peer, id, now, since) {
            Ok(store::Remembered::Inserted) => {}
            Ok(store::Remembered::Already) => {
                reply(&*self.runtime, send, &ActionAnswer::AlreadyExecuted).await;
                return Ok(());
            }
            Ok(store::Remembered::Full) => {
                reply(&*self.runtime, send, &ActionAnswer::MemoryFull).await;
                return Ok(());
            }
            Err(ActionError::Busy { .. }) => {
                reply(&*self.runtime, send, &ActionAnswer::Busy).await;
                return Ok(());
            }
            Err(error) => return Err(error),
        }
        // The identifier is remembered before the run it describes, so an action that ran is
        // never missing from the memory. The execution is recorded before the run too: an entry
        // the log cannot take stops the peer from acting rather than letting it act unrecorded.
        let entry = Entry {
            at: now,
            act: match tool {
                None => Act::ActionExecuted {
                    pair: pair.clone(),
                    capability: right.capability(),
                    id: *id.as_bytes(),
                    issuer: right.issuer().clone(),
                    expires_at: right.expires_at(),
                },
                Some(tool) => Act::ToolExecuted {
                    pair: pair.clone(),
                    capability: right.capability(),
                    name: tool.name().as_bytes().to_vec(),
                    id: *id.as_bytes(),
                    issuer: right.issuer().clone(),
                    expires_at: right.expires_at(),
                },
            },
        };
        match self.rights.audit().append(&entry) {
            Ok(()) => {}
            // Nothing ran, so the identifier is released and the sender is told why. An entry the
            // log cannot take stops the peer from acting; it does not end the service.
            Err(AuditError::TooLarge { .. }) => {
                return self
                    .release_then_answer(peer, id, since, ActionAnswer::NotRecorded, send)
                    .await;
            }
            Err(error) => {
                // The log's own refusal leaves the round for whoever started the service, which
                // retries a fault of the moment and ends on a decision. The sender is told the
                // action did not run first, rather than being left to its own budget and marking
                // it unknown. A memory that cannot be released leaves the identifier spent; that
                // is the direction this layer states, and it does not hold up the reply.
                let _ = self
                    .release_then_answer(peer, id, since, ActionAnswer::NotRecorded, send)
                    .await;
                return Err(ActionError::Audit(error));
            }
        }
        let execution = Execution {
            peer,
            pair,
            id,
            body: action.body().to_vec(),
            tool: tool.map(|tool| tool.name().to_owned()),
        };
        self.run(execution, since, send).await
    }

    /// Run one recorded action and answer what became of it on `send`.
    ///
    /// The identifier is already remembered and the execution already recorded. Every arm
    /// answers exactly once before returning.
    async fn run(
        &self,
        execution: Execution,
        since: Option<Timestamp>,
        send: SendStream,
    ) -> Result<(), ActionError> {
        let peer = execution.peer;
        let id = execution.id;
        let executor = self
            .executor
            .as_ref()
            .expect("the decision refuses WORK when this machine has no executor");
        let ran = timeout(&*self.runtime, EXECUTION_BUDGET, async {
            // The product's `execute` may panic before it returns a future as well as while
            // the future is polled; both are caught here, so neither escapes as a silent
            // task death.
            let Ok(future) = panic::catch_unwind(AssertUnwindSafe(|| executor.execute(execution)))
            else {
                return Err(());
            };
            CatchUnwind(future).await
        })
        .await;
        match ran {
            Some(Ok(Executed::Ran { result })) => {
                let answer = if result.len() > MAX_RESULT_BYTES {
                    ActionAnswer::RanNotCarried
                } else {
                    ActionAnswer::Ran { result }
                };
                reply(&*self.runtime, send, &answer).await;
                Ok(())
            }
            Some(Ok(Executed::Declined)) => {
                // A decline executed nothing, so the identifier is released before the answer,
                // as `not recorded` releases before its own. The sender is told the decline, not
                // `Busy`, because `Busy` means nothing was remembered and that would be false.
                self.release_then_answer(peer, id, since, ActionAnswer::NotRun, send)
                    .await
            }
            // A panic is a bug in the product's own code. The action may have run, so the
            // identifier stays remembered, the sender is told the outcome is unknown, and the
            // service ends with the fault named.
            Some(Err(())) => {
                reply(&*self.runtime, send, &ActionAnswer::Unknown).await;
                Err(ActionError::Execution { peer })
            }
            // The execution outlived its bound. The identifier stays remembered, because the
            // action may well have run; the sender is told the outcome is unknown.
            None => {
                reply(&*self.runtime, send, &ActionAnswer::Unknown).await;
                Ok(())
            }
        }
    }

    /// Mark one identifier unknown durably, tolerating a memory another writer holds.
    ///
    /// The mark is a trace, not the answer: another writer holding the memory this instant must
    /// not turn an unknown outcome into a busy one. The cost is that this one trace is lost —
    /// the receiver's journal still stops a repeat from running twice, and
    /// [`Self::unknown`] simply will not list it.
    fn mark_unknown(
        &self,
        peer: &Fingerprint,
        id: ActionId,
        since: Option<Timestamp>,
    ) -> Result<(), ActionError> {
        match self.store.mark_unknown(peer, id, self.moment.now(), since) {
            Ok(()) | Err(ActionError::Busy { .. }) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Keep the unknown trace, naming both the outcome and the storage fault when it cannot be
    /// kept.
    ///
    /// The caller is told the action may have run and that this machine could not record it —
    /// a storage fault alone would hide the outcome, and the answer alone would hide the fault.
    fn trace(
        &self,
        peer: Fingerprint,
        id: ActionId,
        since: Option<Timestamp>,
    ) -> Result<(), ActionError> {
        self.mark_unknown(&peer, id, since)
            .map_err(|source| ActionError::Untraced {
                peer,
                source: Box::new(source),
            })
    }

    /// Release `id`, then answer, and hand back a hard fault in the release so it ends the
    /// service after the answer.
    async fn release_then_answer(
        &self,
        peer: Fingerprint,
        id: ActionId,
        since: Option<Timestamp>,
        answer: ActionAnswer,
        send: SendStream,
    ) -> Result<(), ActionError> {
        let released = match self.store.forget(&peer, id, since) {
            Ok(()) | Err(ActionError::Busy { .. }) => Ok(()),
            Err(error) => Err(error),
        };
        reply(&*self.runtime, send, &answer).await;
        released
    }

    /// The pair's live connection, dialling first when there is none.
    ///
    /// [`Connections::reach`] is the wait a request makes for a pair; this maps its two failures
    /// into this layer's answers: a reason the manager names is the pair's own refusal, and a
    /// connection that never became ready is [`ActionError::Unprepared`].
    async fn reachable(
        connections: &Connections,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        deadline: Instant,
    ) -> Result<Traffic, ActionError> {
        connections
            .reach(endpoint, peer, deadline)
            .await
            .map_err(|unreached| match unreached.refusal() {
                Some(refusal) => ActionError::Refused(refusal),
                None => ActionError::Unprepared { peer: *peer },
            })
    }
}

/// What became of one offer on the wire.
enum Offered {
    /// The request may not have left this machine whole: no stream was opened, or the write did
    /// not finish and nothing was answered behind it. A stream that never opened wrote nothing; a
    /// receiver that saw a prefix can answer only a slow-down or an unreadable frame from it, and
    /// any answer it wrote is [`Offered::Answer`], so nothing ran.
    NotSent,
    /// The whole frame went out and no answer came back, or an answer came back and is not one
    /// this build can read. The action may have run.
    NoAnswer,
    /// The peer answered.
    Answer(ActionAnswer),
}

/// Offer one action over `connection` and read the answer.
async fn offer(
    runtime: &dyn Runtime,
    connection: &quinn::Connection,
    action: &Action,
    deadline: Instant,
) -> Offered {
    match stream::exchange(
        runtime,
        connection,
        &action.encode(),
        ACTION_ANSWER_BYTES,
        deadline,
    )
    .await
    {
        stream::Exchange::NotSent => Offered::NotSent,
        stream::Exchange::Sent { answer: None } => Offered::NoAnswer,
        // The whole frame went out; an answer this build cannot read is no answer, because the
        // action may have run.
        stream::Exchange::Sent {
            answer: Some(bytes),
        } => ActionAnswer::decode(&bytes).map_or(Offered::NoAnswer, Offered::Answer),
        // The write did not finish, so the frame may not have been whole. An answer the receiver
        // wrote before the stream broke is read as one; an answer this build cannot read leaves
        // the request unsent rather than marked unknown.
        stream::Exchange::Answered(bytes) => {
            ActionAnswer::decode(&bytes).map_or(Offered::NotSent, Offered::Answer)
        }
    }
}

/// Write one answer back, bounded like every other wait this crate makes.
async fn reply(runtime: &dyn Runtime, send: SendStream, answer: &ActionAnswer) {
    stream::write_reply(runtime, send, &answer.encode(), stream::REQUEST_BUDGET).await;
}

/// Catch a panic raised while the machine's own code is running, as an answer rather than as an
/// abort.
///
/// The receiving task is detached, so a panic that unwound through it would leave the pair
/// answering nothing while the service went on looking healthy.
struct CatchUnwind<F>(F);

impl<F: Future + Unpin> Future for CatchUnwind<F> {
    type Output = Result<F::Output, ()>;

    fn poll(self: Pin<&mut Self>, context: &mut std::task::Context<'_>) -> Poll<Self::Output> {
        // The future is a pinned box by the `Executor` contract, so it is `Unpin`; the
        // `AssertUnwindSafe` is the crate's own guarantee that the state behind a panic is
        // discarded with the service.
        let this = self.get_mut();
        let inner = &mut this.0;
        match panic::catch_unwind(AssertUnwindSafe(|| Pin::new(inner).poll(context))) {
            Ok(poll) => poll.map(Ok),
            Err(_) => Poll::Ready(Err(())),
        }
    }
}

/// What is wrong with the bytes of an action's memory.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ActionMalformed {
    /// The file is empty.
    Empty,
    /// The file is longer than `MAX_ACTIONS_BYTES`.
    TooLarge {
        /// How many bytes the file has.
        bytes: u64,
    },
    /// A fault of the bytes themselves: the framing's own vocabulary, written once in
    /// `crate::peer::tlv`.
    Framing(FramingFault),
}

impl fmt::Display for ActionMalformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("it is empty"),
            Self::TooLarge { bytes } => write!(
                f,
                "the file is {bytes} bytes, more than {MAX_ACTIONS_BYTES}"
            ),
            Self::Framing(reason) => reason.fmt(f),
        }
    }
}

/// Why an action could not be asked, remembered, read or believed.
#[derive(Debug)]
#[non_exhaustive]
pub enum ActionError {
    /// The storage root does not exist, or is not a directory. It is never created here, so this is
    /// `Actions::open`'s loud refusal and not a state a retry passes.
    RootMissing { path: PathBuf },
    /// The operating system could not read or write a file this layer reads or writes: a
    /// memory, or the record or log a decision reads.
    Io { path: PathBuf, source: io::Error },
    /// A file is reachable by an account the rule does not allow.
    Insecure {
        path: PathBuf,
        reason: crate::identity::access::Insecurity,
    },
    /// The bytes of a file in `actions/` are not a memory: its own faults, plus the framing's for
    /// the bytes themselves.
    ///
    /// A person's to clear: a memory of another version is mended by running the build that wrote
    /// it, and one in a shape this build does not write is deleted — which forgets the operation
    /// identifiers it remembered, so a caller repeating one of them would run a second time. The
    /// refusal's words say what that costs, because a person chooses it rather than being told to
    /// tidy up.
    Malformed {
        path: PathBuf,
        reason: ActionMalformed,
    },
    /// The memory would be larger than `MAX_ACTIONS_BYTES`, so it was not written.
    TooLarge { path: PathBuf, bytes: u64 },
    /// The pair is not working, in the one vocabulary.
    Refused(Refusal),
    /// The body is longer than [`MAX_ACTION_BODY_BYTES`].
    Body { bytes: usize, limit: usize },
    /// The name cannot name a tool: it is empty, longer than
    /// [`MAX_TOOL_NAME_BYTES`](crate::peer::MAX_TOOL_NAME_BYTES), or holds a character that is not
    /// an ASCII letter, digit, `-` or `_`. It is refused before anything is sent.
    ToolName(ToolNameError),
    /// The request may not have left this machine whole: the pair's connection could not open a
    /// stream, or the write did not finish. A stream that never opened wrote nothing; a write
    /// that did not finish left a prefix of the frame, which no receiver runs as a request, so
    /// nothing ran. A receiver that answered the opening it saw is not this variant: its answer
    /// is returned instead. This layer keeps no mark for the request, and the same call is worth
    /// making again.
    NotSent { peer: Fingerprint },
    /// No connection to the pair was ready to carry the action within `ACTION_BUDGET`: the dial
    /// kept landing on connections that did not stay live. The request was not offered, and
    /// nothing was held.
    Unprepared { peer: Fingerprint },
    /// Another writer holds this peer's memory this instant: a second process on the root, or a
    /// second [`Actions`] over it. Nothing was changed, and the same call is worth making again.
    /// [`Actions::sweep`] answers it; a request answers [`ActionAnswer::Busy`] instead.
    Busy { peer: Fingerprint },
    /// The action may have run, and this machine could not keep the unknown trace: its memory
    /// could not be read or written. The receiver's journal still stops a repeat from running
    /// twice, but nothing here can be read back. The memory's own fault is carried inside.
    ///
    /// This is an outcome, not a refusal: a caller that treats it as a request that did not
    /// happen would run the operation again under a new identifier, which is the one thing
    /// at-most-once cannot survive.
    Untraced {
        /// The peer the action was asked of.
        peer: Fingerprint,
        /// The memory's own fault.
        source: Box<Self>,
    },
    /// The machine's own [`Executor`] panicked. The action may have run, so the identifier stays
    /// remembered and the service that started the receiving task stops: a panic is a bug, and
    /// a pair that went on answering nothing would hide it. A restarted service takes actions
    /// again.
    Execution { peer: Fingerprint },
    /// The peer's record refused, in the record's own words.
    Record(RecordError),
    /// The log refused, in the log's own words. An append that fails before an execution is
    /// answered [`ActionAnswer::NotRecorded`] first, so the sender is told the action did not
    /// run rather than left to its own budget.
    Audit(AuditError),
    /// The decision refused, in the decision's own words.
    Rights(RightsError),
    /// The bytes are not a frame this layer writes, naming which part of the framing is wrong. A
    /// frame's refusal carries no path, produces no version fault, and is nobody's to mend but the
    /// peer's, which is why it answers [`Self::person_can_help`] false.
    Frame {
        /// The framing's own fault.
        reason: FramingFault,
    },
}

impl ActionError {
    /// Whether this is a fault of the moment that another attempt may pass, rather than a
    /// decision a person must act on.
    ///
    /// The rule is [`RecordError::deferrable`]'s, stated there once, and the match below is this
    /// layer's list of it. [`Self::Busy`] is a memory another writer holds — a file, not the
    /// [`ActionAnswer::Busy`] that travels to the sender — and the refusals this layer carries
    /// defer exactly when the refusal inside them does. A dial's answers are decisions except the
    /// two the pair's own policy retries: [`Refusal::Momentary`], which is this machine's record
    /// fault and exactly what a retry passes, and [`Refusal::Lost`], a connection that ended
    /// before the pair used it and that nothing of this action was sent on. [`Self::RootMissing`]
    /// is not here: it is
    /// `Actions::open`'s refusal of a root that is not a directory. Everything else is a decision,
    /// [`Self::Untraced`] above all: an action that may have run cannot be run again under a new
    /// identifier. An access list the platform refused to read is the one [`Self::Insecure`] that
    /// is a fault of the moment: the rule has no finding, and reading it again may have one.
    #[must_use]
    pub fn deferrable(&self) -> bool {
        match self {
            Self::Io { .. } | Self::Busy { .. } => true,
            Self::Refused(refusal) => {
                matches!(refusal, Refusal::Momentary { .. } | Refusal::Lost { .. })
            }
            Self::Record(error) => error.deferrable(),
            Self::Audit(error) => error.deferrable(),
            Self::Rights(error) => error.deferrable(),
            Self::Insecure { reason, .. } => !reason.person_can_help(),
            Self::Malformed { .. }
            | Self::TooLarge { .. }
            | Self::RootMissing { .. }
            | Self::Body { .. }
            | Self::ToolName(..)
            | Self::NotSent { .. }
            | Self::Unprepared { .. }
            | Self::Untraced { .. }
            | Self::Execution { .. }
            | Self::Frame { .. } => false,
        }
    }
}

impl fmt::Display for ActionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootMissing { path } => write!(
                f,
                "{}: the storage root does not exist or is not a directory; it is never created",
                path.display()
            ),
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Insecure { path, reason } => {
                write!(f, "{} {}: {reason}", path.display(), reason.fault())?;
                match reason.remedy(path) {
                    Some(command) => write!(f, "; {command}"),
                    None => Ok(()),
                }
            }
            Self::Malformed { path, reason } => write!(
                f,
                "{} is not an action memory: {reason}; deleting it forgets the operation identifiers \
                 it remembers, so a caller repeating one of them would run a second time",
                path.display()
            ),
            Self::TooLarge { path, bytes } => write!(
                f,
                "{}: the memory would be {bytes} bytes, more than {MAX_ACTIONS_BYTES}; it was not written",
                path.display()
            ),
            Self::Refused(refusal) => refusal.fmt(f),
            Self::Body { bytes, limit } => {
                write!(f, "the body is {bytes} bytes, more than {limit}")
            }
            Self::ToolName(error) => error.fmt(f),
            Self::NotSent { peer } => write!(
                f,
                "the action for {peer} may not have left this machine: no stream could be opened, or \
                 the write did not finish, so the frame never went out whole; this layer keeps no \
                 mark for it"
            ),
            Self::Unprepared { peer } => write!(
                f,
                "the pair with {peer} had no connection ready to carry the action within the budget; the action was not sent"
            ),
            Self::Busy { peer } => write!(
                f,
                "another writer holds the action memory for {peer} this instant; try again"
            ),
            Self::Untraced { peer, source } => write!(
                f,
                "the action for {peer} may have run, and this machine could not keep the trace of \
                 it: {source}"
            ),
            Self::Execution { peer } => write!(
                f,
                "the machine's own code panicked while running an action for {peer}, so the service stopped"
            ),
            Self::Record(error) => write!(f, "the peer's record: {error}"),
            Self::Audit(error) => write!(f, "the log: {error}"),
            Self::Rights(error) => write!(f, "the decision: {error}"),
            Self::Frame { reason } => {
                write!(f, "the bytes are not what this layer writes: {reason}")
            }
        }
    }
}

impl std::error::Error for ActionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Record(error) => Some(error),
            Self::Audit(error) => Some(error),
            Self::Rights(error) => Some(error),
            Self::Untraced { source, .. } => Some(source.as_ref()),
            Self::ToolName(error) => Some(error),
            Self::RootMissing { .. }
            | Self::Insecure { .. }
            | Self::Malformed { .. }
            | Self::TooLarge { .. }
            | Self::Refused(_)
            | Self::Body { .. }
            | Self::NotSent { .. }
            | Self::Unprepared { .. }
            | Self::Busy { .. }
            | Self::Execution { .. }
            | Self::Frame { .. } => None,
        }
    }
}

impl From<RecordError> for ActionError {
    /// A record's refusal keeps the record's own words: the classes this layer shares with the
    /// record are mapped, and everything else is carried typed.
    fn from(error: RecordError) -> Self {
        match error {
            RecordError::RootMissing { path } => Self::RootMissing { path },
            RecordError::Unreadable { path, source } | RecordError::Io { path, source } => {
                Self::Io { path, source }
            }
            RecordError::Insecure { path, reason } => Self::Insecure { path, reason },
            other => Self::Record(other),
        }
    }
}

impl From<AuditError> for ActionError {
    fn from(error: AuditError) -> Self {
        Self::Audit(error)
    }
}

impl From<RightsError> for ActionError {
    fn from(error: RightsError) -> Self {
        Self::Rights(error)
    }
}

impl ActionError {
    /// Whether a person's act can change this: the one question every failure answers the same way.
    ///
    /// A fault [`Self::deferrable`] calls the moment's is the machine's to retry; an action this
    /// machine could not send, prepare or trace, an executor that failed, a root the host mistyped,
    /// a body the host composed past the cap and a tool name the host declared are the host's or
    /// this machine's, not an act the product offers a person, and a frame this build cannot read is
    /// the peer's build's rather than a person's. Everything else is a person's to repair.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Refused(refusal) => refusal.person_can_help(),
            Self::Record(error) => error.person_can_help(),
            Self::Audit(error) => error.person_can_help(),
            Self::Rights(error) => error.person_can_help(),
            Self::Insecure { reason, .. } => reason.person_can_help(),
            Self::Malformed { reason, .. } => reason.person_can_help(),
            Self::ToolName(reason) => reason.person_can_help(),
            Self::Frame { .. }
            | Self::NotSent { .. }
            | Self::Unprepared { .. }
            | Self::Untraced { .. }
            | Self::Execution { .. }
            | Self::RootMissing { .. }
            | Self::Body { .. } => false,
            _ => !self.deferrable(),
        }
    }
}

impl ActionMalformed {
    /// Whether a person's act can change this: the one question every failure answers the same way.
    ///
    /// Every fault of a memory's bytes is a person's, whichever it is, for
    /// [`crate::peer::RecordMalformed::person_can_help`]'s reason: the file is this machine's own
    /// state.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        true
    }
}
