//! An action: something one machine asks another to do, which must not happen twice.
//!
//! The caller names the identifier and must remember it before asking: the crate never mints one.
//! The receiver keeps executed identifiers under `actions/` for `ACTION_MEMORY_RETENTION` in an
//! append-only journal, remembering each before its run; a repeat is `AlreadyExecuted`, and a full
//! memory refuses new identifiers rather than forgetting one. One peer's memory holds at most
//! `MAX_EXECUTED` executed identifiers and `MAX_UNKNOWN` unknown marks in memory and on disk, and
//! its file at most `MAX_ACTIONS_BYTES`; unknown marks drop the oldest at their cap and expired
//! entries are trimmed whenever the memory is touched. The receiver admits at most
//! `MAX_ACTIONS_PER_WINDOW` actions per peer in each `ACTION_WINDOW`, in memory only. A received
//! frame and the answer built for it are charged to the peer's shared in-flight budget before
//! they are held; a budget that cannot admit an action or its outgoing answer answers `SlowDown`
//! with the shortest retry wait without sending anything. There is no queue and no retry: an
//! action runs live.

mod store;
mod wire;

use std::fmt;
use std::future::Future;
use std::io;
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
use crate::peer::access::{Pair, Right};
use crate::peer::audit::{Act, AuditError, AuditLog, Entry};
use crate::peer::budget::{BUDGET_RETRY, Budget, Charge, Direction};
use crate::peer::connect::{Connections, DIAL_BUDGET, REQUEST_RECORD_READ, Traffic, Unvouched};
use crate::peer::moment::Moment;
use crate::peer::record::{RecordError, RecordStore, Timestamp};
use crate::peer::refusal::Refusal;
use crate::peer::rights::{Admission, Floor, Rights, RightsError, Step, Supplies};
use crate::peer::stream;
use crate::peer::tools::{Catalogue, ToolNameError, check_name};
use crate::peer::window::Windows;
use crate::private::Staging;
use crate::retry::{Retry, io_retry};

/// The most bytes one action's body may have; the message layer's cap is its own number.
pub const MAX_ACTION_BODY_BYTES: usize = 4 * 1024 * 1024;

/// The most bytes of a result the answer carries; a larger one is answered as too large.
pub const MAX_RESULT_BYTES: usize = 4 * 1024 * 1024;

/// The bytes in an action's identifier, named as a format fact.
pub const ACTION_ID_BYTES: usize = 16;

/// The bytes an action request opens with, so the inbox can tell it from a message.
pub(crate) const ACTION_MAGIC: &[u8] = wire::ACTION_MAGIC;

/// The most bytes one action's file may have on disk: the per-peer ceiling on the memory, which
/// fits a full snapshot of [`MAX_EXECUTED`] executed identifiers and [`MAX_UNKNOWN`] marks plus
/// room for the journal's appends, and keeps a hostile file out of memory.
pub const MAX_ACTIONS_BYTES: u64 = 8 * 1024 * 1024;

/// The most executed identifiers one peer's memory holds, in memory and on disk: an order of
/// magnitude above the seven thousand an active agent's thousand calls a day make in a week, so a
/// week of traffic never fills it.
pub const MAX_EXECUTED: usize = 65_536;

/// The most unknown marks one peer's memory holds, in memory and on disk; at the cap the oldest
/// is dropped.
pub const MAX_UNKNOWN: usize = 65_536;

/// How long an executed identifier and an unknown mark are kept; past it a repeat may run twice.
pub const ACTION_MEMORY_RETENTION: Duration = Duration::from_hours(7 * 24);

/// The span over which one peer may start [`MAX_ACTIONS_PER_WINDOW`] actions; the window is per
/// peer and kept in memory only.
pub const ACTION_WINDOW: Duration = Duration::from_secs(60);

/// The most actions one peer may start in [`ACTION_WINDOW`]: 4,096, an order of magnitude above a
/// burst of hundreds, so an agent's burst is not throttled while a flood still is.
pub const MAX_ACTIONS_PER_WINDOW: u32 = 4096;

/// How long the machine's own code has to say whether it ran and what came back.
pub const EXECUTION_BUDGET: Duration = Duration::from_mins(60);

/// How long one four-mebibyte frame — the request or the answer — may take on a slow path: about
/// thirty-four KiB/s, the same allowance the message wire gives one frame and the folder wire
/// gives its eight-mebibyte listing.
const ACTION_TRANSFER_BUDGET: Duration = Duration::from_secs(120);

/// The receiver's prefix read, decision and the wire's transit: three times the stream prefix's
/// ten-second read, so the receiver's own transfer allowances never meet the caller's deadline.
const ACTION_DISPATCH_BUDGET: Duration = Duration::from_secs(30);

/// The one bound on one request: the record read, the dial, the request's and answer's transfer
/// on the wire, the receiver's dispatch and decision, and the execution each get their own
/// allowance, so a run that spends the whole execution budget still gets its answer back.
pub const ACTION_BUDGET: Duration = Duration::from_secs(
    REQUEST_RECORD_READ.as_secs()
        + DIAL_BUDGET.as_secs()
        + (2 * ACTION_TRANSFER_BUDGET.as_secs())
        + ACTION_DISPATCH_BUDGET.as_secs()
        + EXECUTION_BUDGET.as_secs(),
);

pub(crate) const MAX_ACTION_FRAME_BYTES: usize = MAX_ACTION_BODY_BYTES + 256;

/// How many bytes of an answer this build reads; a longer one is no answer at all.
pub(crate) const ACTION_ANSWER_BYTES: usize = MAX_RESULT_BYTES + 256;

// An action frame fits one stream's window, and one action both ways fits the connection's beside
// two full streams.
const _: () = assert!(
    MAX_ACTION_FRAME_BYTES <= crate::net::MAX_STREAM_BYTES,
    "an action frame is longer than one stream's window"
);
const _: () = assert!(
    ACTION_ANSWER_BYTES <= crate::net::MAX_STREAM_BYTES,
    "an action answer is longer than one stream's window"
);
const _: () = assert!(
    2 * MAX_ACTION_FRAME_BYTES + 2 * crate::net::MAX_STREAM_BYTES <= crate::net::MAX_BUFFERED_BYTES,
    "an action both ways does not fit the connection window beside two full streams"
);

/// What remembering one identifier did: inserted, already remembered, or a full memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Remembered {
    Inserted,
    Already,
    Full,
}

/// The name of an operation: 16 bytes the caller names once, which a receiver deduplicates on.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActionId([u8; ACTION_ID_BYTES]);

impl ActionId {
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

/// A command or a tool call; a kind this build never writes is answered unsupported.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct ActionKind(u8);

impl ActionKind {
    pub const COMMAND: Self = Self(1);

    /// Run one of this machine's declared tools: a tool call names its tool beside its body.
    pub const TOOL: Self = Self(2);

    #[must_use]
    pub(crate) const fn as_byte(self) -> u8 {
        self.0
    }

    /// The kind a stored byte names, known or not; only a decoder uses this.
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

/// One action as it travels: identifier, kind, tool name and body.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Action {
    id: ActionId,
    kind: ActionKind,
    body: Vec<u8>,
    tool: Option<String>,
}

impl Action {
    pub(crate) fn command(id: ActionId, body: impl Into<Vec<u8>>) -> Result<Self, ActionError> {
        Ok(Self {
            id,
            kind: ActionKind::COMMAND,
            body: checked_body(body)?,
            tool: None,
        })
    }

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

    #[must_use]
    pub(crate) const fn kind(&self) -> ActionKind {
        self.kind
    }

    /// The tool this call names, or `None` for a command; the receiver resolves the name itself.
    #[must_use]
    pub(crate) fn tool_name(&self) -> Option<&str> {
        self.tool.as_deref()
    }

    #[must_use]
    pub(crate) fn body(&self) -> &[u8] {
        &self.body
    }

    /// Take the body without copying it: the execution owns the one the frame carried.
    pub(crate) fn into_body(self) -> Vec<u8> {
        self.body
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        wire::encode_action(self)
    }

    /// One action, from the bytes a request carried; [`ActionError::Frame`] names what is wrong.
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

/// The answer to one action, composed by the receiver and read whole or not at all.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ActionAnswer {
    Ran {
        result: Vec<u8>,
    },
    RanNotCarried,
    /// The identifier is one this machine executed before; no result is kept and none is claimed.
    AlreadyExecuted,
    /// Declined by the machine's own code; not remembered unless another writer holds the memory.
    NotRun,
    /// The receiver refused it at this step and with this retry; the class is all the sender is
    /// told.
    Refused {
        step: Step,
        retry: Retry,
    },
    /// The pair has no name yet: neither this machine's binding nor the far side's claim arrived.
    NotReady,
    Unsupported,
    /// This machine declares no tool by that name; nothing ran and the identifier is not spent.
    NoSuchTool,
    /// The action may have run and its result did not come back within the bound.
    Unknown,
    SlowDown {
        /// How long until a window turns or an in-flight budget has room: at least
        /// [`MIN_THROTTLE_WAIT`](crate::peer::MIN_THROTTLE_WAIT), at most `ACTION_WINDOW`.
        retry_after: Duration,
    },
    /// The journal is full: a new identifier is refused rather than an old one forgotten. Entries
    /// expire with the journal's retention, so a retry later may succeed.
    MemoryFull,
    /// The execution could not be recorded in the log, so it did not run.
    NotRecorded {
        retry: Retry,
    },
    Busy,
    /// The frame's bytes are not one this build reads, so nothing ran and the identifier is not
    /// spent.
    Unreadable,
}

impl ActionAnswer {
    pub(crate) fn encode(&self) -> Vec<u8> {
        wire::encode_answer(self)
    }

    /// One answer, from the bytes a reply carried; [`ActionError::Frame`] names what is wrong.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, ActionError> {
        wire::decode_answer(bytes)
    }

    /// Whether trying the same action again later, with nobody changing anything, may succeed, and
    /// the shortest relative wait the library knows; `None` when the answer is not a failure.
    #[must_use]
    pub fn retry(&self) -> Option<Retry> {
        match self {
            Self::Ran { .. } | Self::RanNotCarried | Self::AlreadyExecuted | Self::NotRun => None,
            Self::Refused { retry, .. } | Self::NotRecorded { retry } => Some(*retry),
            Self::NotReady | Self::MemoryFull => Some(Retry::Later),
            Self::Unsupported | Self::NoSuchTool | Self::Unknown | Self::Unreadable => {
                Some(Retry::Never)
            }
            Self::SlowDown { retry_after } => Some(Retry::After(*retry_after)),
            Self::Busy => Some(Retry::Now),
        }
    }

    /// Whether a person's act can change this: `None` when the answer is not a failure.
    #[must_use]
    pub fn person_can_help(&self) -> Option<bool> {
        match self {
            Self::Ran { .. } | Self::RanNotCarried | Self::AlreadyExecuted | Self::NotRun => None,
            Self::Refused { step, .. } => Some(step.person_can_help()),
            Self::NotReady | Self::Busy | Self::MemoryFull | Self::NotRecorded { .. } => Some(true),
            Self::Unsupported
            | Self::NoSuchTool
            | Self::Unknown
            | Self::SlowDown { .. }
            | Self::Unreadable => Some(false),
        }
    }
}

impl fmt::Debug for ActionAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ran { result } => f
                .debug_struct("Ran")
                .field("result_len", &result.len())
                .finish(),
            Self::RanNotCarried => f.write_str("RanNotCarried"),
            Self::AlreadyExecuted => f.write_str("AlreadyExecuted"),
            Self::NotRun => f.write_str("NotRun"),
            Self::Refused { step, retry } => f
                .debug_struct("Refused")
                .field("step", step)
                .field("retry", retry)
                .finish(),
            Self::NotReady => f.write_str("NotReady"),
            Self::Unsupported => f.write_str("Unsupported"),
            Self::NoSuchTool => f.write_str("NoSuchTool"),
            Self::Unknown => f.write_str("Unknown"),
            Self::SlowDown { retry_after } => f
                .debug_struct("SlowDown")
                .field("retry_after", retry_after)
                .finish(),
            Self::MemoryFull => f.write_str("MemoryFull"),
            Self::NotRecorded { .. } => f.write_str("NotRecorded"),
            Self::Busy => f.write_str("Busy"),
            Self::Unreadable => f.write_str("Unreadable"),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Execution {
    /// The transport's attested peer: the author, taken from the connection.
    pub peer: Fingerprint,
    pub pair: Pair,
    pub id: ActionId,
    pub body: Vec<u8>,
    /// The tool this call names, or `None` for a command; the name travels beside the body.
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

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Executed {
    Ran {
        result: Vec<u8>,
    },
    /// It did not run; not remembered unless another writer holds the memory.
    Declined,
}

pub type ExecutionFuture<'a> = Pin<Box<dyn Future<Output = Executed> + Send + 'a>>;

/// Where an action goes to be executed; the crate never runs anything itself. The future is polled
/// under `EXECUTION_BUDGET` and dropped past it, answered `Unknown` because it may have run.
pub trait Executor: Send + Sync {
    fn execute(&self, action: Execution) -> ExecutionFuture<'_>;
}

/// One identifier sent and never heard back of: durable, not a queue, and not offered again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionMark {
    pub id: ActionId,
    pub at: Timestamp,
}

/// The action layer of one machine, built once per storage root over its `actions/` directory.
pub struct Actions {
    pub(crate) rights: Rights,
    floor: Arc<dyn Floor>,
    moment: Arc<dyn Moment>,
    executor: Option<Arc<dyn Executor>>,
    catalogue: Arc<Catalogue>,
    runtime: Arc<dyn Runtime>,
    store: store::ActionStore,
    /// The receiver's token buckets, one per peer, in memory only.
    windows: Windows,
    /// The bytes this peer holds in flight across every service, shared with the other layers.
    budget: Arc<Budget>,
}

impl fmt::Debug for Actions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Actions")
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

impl Actions {
    /// Open the action layer over `root`. The root must exist and is never created: a mistyped root
    /// must fail loudly, not answer an empty memory. `actions/` is created on the first start, and
    /// a peer whose journal is missing beside its lock marker is refused as [`ActionError::Missing`].
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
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
        budget: Arc<Budget>,
    ) -> Result<Self, ActionError> {
        Self::open_staged(
            root,
            records,
            audit,
            floor,
            moment,
            executor,
            catalogue,
            runtime,
            budget,
            &Staging::sibling(),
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
        audit: AuditLog,
        floor: Arc<dyn Floor>,
        moment: Arc<dyn Moment>,
        executor: Option<Arc<dyn Executor>>,
        catalogue: Arc<Catalogue>,
        runtime: Arc<dyn Runtime>,
        budget: Arc<Budget>,
        staging: &Staging,
    ) -> Result<Self, ActionError> {
        let store = store::ActionStore::open_staged(root, staging)?;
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
            budget,
        })
    }

    pub(crate) fn take_sweep_failures(&self) -> Vec<crate::private::SweepFailure> {
        self.store.take_sweep_failures()
    }

    /// Whether this layer was handed an executor; the tools layer is opened from the same answer.
    pub(crate) const fn serves_work(&self) -> bool {
        self.executor.is_some()
    }

    /// Ask `peer` to run one command: the record is read first, so a forgotten, untrusted or closed
    /// pair is refused before anything is sent; a marked-unknown identifier is not offered again.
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

    /// Ask `peer` to run one of its declared tools: a name that cannot name a tool is refused
    /// before anything is sent; a name the receiver does not declare is answered `NoSuchTool`.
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

    async fn ask(
        &self,
        connections: &Connections,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        action: Action,
    ) -> Result<ActionAnswer, ActionError> {
        let id = action.id();
        // One budget for the whole request: the deadline is taken once and every wait shares it.
        let started = self.runtime.now();
        let deadline = started + ACTION_BUDGET;
        let reading = started + REQUEST_RECORD_READ;
        // The record is read through the manager, the one place a read is classified.
        let record = match connections.vouched(peer, reading).await {
            Ok(record) => record,
            Err(Unvouched::Unusable(error)) => return Err(error.into()),
            Err(Unvouched::Refused(refusal)) => return Err(ActionError::Refused(refusal)),
        };
        let now = self.moment.now();
        let since = record.last_withdrawn_at();
        if self.store.is_unknown(peer, id, now, since)? {
            return Ok(ActionAnswer::Unknown);
        }
        // The dial gets the record read's window plus one dial; the rest of the budget stays for
        // the request, the execution and the answer.
        let reaching = started + REQUEST_RECORD_READ + DIAL_BUDGET;
        let traffic = Self::reachable(connections, endpoint, peer, reaching).await?;
        let offered = {
            let _round = traffic.round();
            offer(
                &*self.runtime,
                traffic.connection(),
                &action,
                deadline,
                &self.budget,
                peer,
            )
            .await
        };
        // Held until the answer is handed back, covering its decoded bytes.
        let (answer, _charge) = match offered {
            // The frame may be whole and unanswered, so the mark is a trace, not the answer.
            Offered::NoAnswer => (ActionAnswer::Unknown, None),
            // The request may not have left this machine: this layer keeps no mark for it.
            Offered::NotSent => return Err(ActionError::NotSent { peer: *peer }),
            Offered::Throttled => (
                ActionAnswer::SlowDown {
                    retry_after: BUDGET_RETRY,
                },
                None,
            ),
            Offered::Answer(answer, charge) => (answer, Some(charge)),
        };
        // An `Unknown` answer takes the same durable trace as a lost one: it may have run.
        if matches!(answer, ActionAnswer::Unknown) {
            self.trace(*peer, id, now, since)?;
        }
        // Only an answer meaning the receiver accepted the operation is the pair's traffic.
        if matches!(
            answer,
            ActionAnswer::Ran { .. } | ActionAnswer::RanNotCarried | ActionAnswer::AlreadyExecuted
        ) {
            traffic.took();
        }
        Ok(answer)
    }

    /// The identifiers sent to `peer` and never heard back of; expired marks are not returned.
    pub fn unknown(&self, peer: &Fingerprint) -> Result<Vec<ActionMark>, ActionError> {
        let since = self.last_withdrawal(peer)?;
        self.store.unknown(peer, self.moment.now(), since)
    }

    /// Drop the memory a trust withdrawal made moot; the machine runner calls it on its cadence,
    /// and the inbox reader calls it on its own sweep.
    pub fn sweep(&self, peer: &Fingerprint) -> Result<(), ActionError> {
        let Some(since) = self.last_withdrawal(peer)? else {
            return Ok(());
        };
        self.store.sweep(peer, self.moment.now(), since)
    }

    /// `peer`'s last trust withdrawal, read from its record as it stands now.
    fn last_withdrawal(&self, peer: &Fingerprint) -> Result<Option<Timestamp>, ActionError> {
        Ok(self
            .rights
            .reread(peer)?
            .and_then(|record| record.last_withdrawn_at()))
    }

    pub(crate) fn now(&self) -> Timestamp {
        self.moment.now()
    }

    /// The directory under `root` holding the memories; [`crate::peer::paths::actions`] names it.
    #[must_use]
    pub(crate) fn dir_in(root: &Path) -> PathBuf {
        store::dir_in(root)
    }

    /// How many action memory files under `root` carry records, for the missing-key probe.
    pub(crate) fn state_in(root: &Path) -> io::Result<usize> {
        store::state_in(root)
    }

    /// The path of `peer`'s memory under `root`; [`crate::peer::paths::action_memory`] names it.
    #[must_use]
    pub(crate) fn path_for(root: &Path, peer: &Fingerprint) -> PathBuf {
        store::path_in(&Self::dir_in(root), peer)
    }

    /// The lock a writer of `peer`'s memory holds; [`crate::peer::paths::action_lock`] names it.
    #[must_use]
    pub(crate) fn lock_path_for(root: &Path, peer: &Fingerprint) -> PathBuf {
        store::lock_in(&Self::dir_in(root), peer)
    }

    pub(crate) async fn receive(
        &self,
        peer: Fingerprint,
        send: SendStream,
        mut recv: RecvStream,
        prefix: Vec<u8>,
    ) -> Result<(), ActionError> {
        let now = self.moment.now();
        // The rate window is spent where the action starts, before any of its body is read.
        if let Some(retry_after) = self.admit_action(&peer, now) {
            return reply(
                &*self.runtime,
                send,
                &ActionAnswer::SlowDown { retry_after },
            )
            .await;
        }
        // The right is decided before the body is read: a peer without "work on me" cannot make
        // this machine hold a four-mebibyte body.
        let allowed = match self.rights.may_run_action(&peer, &*self.floor, now)? {
            Admission::Allowed { pair, right, since } => (pair, right, since),
            Admission::Unbound => {
                return reply(&*self.runtime, send, &ActionAnswer::NotReady).await;
            }
            Admission::Refused(refusal) => {
                return reply(
                    &*self.runtime,
                    send,
                    &ActionAnswer::Refused {
                        step: refusal.wire_step(),
                        retry: refusal.retry(),
                    },
                )
                .await;
            }
        };
        let deadline = self.runtime.now() + ACTION_TRANSFER_BUDGET;
        let head = match stream::read_frame_head(
            &*self.runtime,
            &mut recv,
            ACTION_MAGIC,
            MAX_ACTION_FRAME_BYTES,
            prefix,
            deadline,
        )
        .await
        {
            Ok(head) => head,
            Err(stream::FrameFault::Malformed) => {
                return reply(&*self.runtime, send, &ActionAnswer::Unreadable).await;
            }
            Err(stream::FrameFault::Lost | stream::FrameFault::NotReached) => return Ok(()),
        };
        let Some(charge) = self.budget.charge(&peer, Direction::Inbound, head.total) else {
            return reply(
                &*self.runtime,
                send,
                &ActionAnswer::SlowDown {
                    retry_after: BUDGET_RETRY,
                },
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
                return reply(&*self.runtime, send, &ActionAnswer::Unreadable).await;
            }
            Err(stream::FrameFault::Lost | stream::FrameFault::NotReached) => return Ok(()),
        };
        let Ok(action) = Action::decode(&bytes) else {
            return reply(&*self.runtime, send, &ActionAnswer::Unreadable).await;
        };
        drop(bytes);
        self.decide_and_run(peer, action, allowed, now, send, charge)
            .await
    }

    /// Decide one decoded action and run it if it may be run, answering the sender. The right and
    /// the floor were settled before the body was read.
    async fn decide_and_run(
        &self,
        peer: Fingerprint,
        action: Action,
        (pair, right, since): (Pair, Right, Option<Timestamp>),
        now: Timestamp,
        send: SendStream,
        charge: Charge,
    ) -> Result<(), ActionError> {
        // The right and the floor settled first, so a peer without "work on me" is refused there
        // whatever kind it names; an undeclared name is its own answer, an unknown kind refused.
        let tool = match action.kind() {
            ActionKind::COMMAND => None,
            ActionKind::TOOL => {
                let name = action
                    .tool_name()
                    .expect("a decoded tool call carries a name");
                let Some(tool) = self.catalogue.get(name) else {
                    return reply(&*self.runtime, send, &ActionAnswer::NoSuchTool).await;
                };
                // The name the audit records is the catalogue's own, not the frame's.
                Some(tool)
            }
            _ => {
                return reply(&*self.runtime, send, &ActionAnswer::Unsupported).await;
            }
        };
        let id = action.id();
        match self.remember(&peer, id, now, since) {
            Ok(Remembered::Inserted) => {}
            Ok(Remembered::Already) => {
                return reply(&*self.runtime, send, &ActionAnswer::AlreadyExecuted).await;
            }
            Ok(Remembered::Full) => {
                return reply(&*self.runtime, send, &ActionAnswer::MemoryFull).await;
            }
            Err(ActionError::Busy { .. }) => {
                return reply(&*self.runtime, send, &ActionAnswer::Busy).await;
            }
            Err(error) => return Err(error),
        }
        // The identifier is remembered before its run, and the execution recorded before it runs.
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
            // Nothing ran, so the identifier is released and the sender is told why.
            Err(error @ AuditError::TooLarge { .. }) => {
                return self
                    .release_then_answer(
                        peer,
                        id,
                        since,
                        ActionAnswer::NotRecorded {
                            retry: error.retry(),
                        },
                        send,
                    )
                    .await;
            }
            Err(error) => {
                // The log's refusal leaves the round to whoever started it, after the reply.
                // A memory that cannot be released leaves the identifier spent.
                let _ = self
                    .release_then_answer(
                        peer,
                        id,
                        since,
                        ActionAnswer::NotRecorded {
                            retry: error.retry(),
                        },
                        send,
                    )
                    .await;
                return Err(ActionError::Audit(error));
            }
        }
        let execution = Execution {
            peer,
            pair,
            id,
            body: action.into_body(),
            tool: tool.map(|tool| tool.name().to_owned()),
        };
        self.run(execution, since, send, charge).await
    }

    /// Run one recorded action and answer exactly once on `send`; the execution's charge is held
    /// until the run ends, however it ends.
    async fn run(
        &self,
        execution: Execution,
        since: Option<Timestamp>,
        send: SendStream,
        mut charge: Charge,
    ) -> Result<(), ActionError> {
        let peer = execution.peer;
        let id = execution.id;
        let executor = self
            .executor
            .as_ref()
            .expect("the decision refuses WORK when this machine has no executor");
        let ran = timeout(&*self.runtime, EXECUTION_BUDGET, async {
            // A panic in `execute` or its future is caught here, so neither kills the task.
            let Some(future) = stream::caught_option(|| executor.execute(execution)) else {
                return Err(());
            };
            CatchUnwind(future).await
        })
        .await;
        match ran {
            Some(Ok(Executed::Ran { result })) => {
                let answer = if result.len() > MAX_RESULT_BYTES || !charge.resize(result.len()) {
                    drop(result);
                    charge.resize(0);
                    ActionAnswer::RanNotCarried
                } else {
                    ActionAnswer::Ran { result }
                };
                reply(&*self.runtime, send, &answer).await
            }
            Some(Ok(Executed::Declined)) => {
                // A decline executed nothing, so the identifier is released before the reply,
                // unless another writer holds the memory.
                self.release_then_answer(peer, id, since, ActionAnswer::NotRun, send)
                    .await
            }
            // A panic is a bug: the identifier stays remembered, the sender is told unknown.
            Some(Err(())) => {
                let _ = reply(&*self.runtime, send, &ActionAnswer::Unknown).await;
                Err(ActionError::Execution { peer })
            }
            // Past the bound the identifier stays remembered, because the action may well have run.
            None => reply(&*self.runtime, send, &ActionAnswer::Unknown).await,
        }
    }

    /// Count one action against `peer`'s window at `now`, answering the delay once it is over
    /// the limit.
    pub(crate) fn admit_action(&self, peer: &Fingerprint, now: Timestamp) -> Option<Duration> {
        self.windows
            .admit(peer, now, ACTION_WINDOW, MAX_ACTIONS_PER_WINDOW)
    }

    /// Remember one identifier as the receiver's decision does.
    pub(crate) fn remember(
        &self,
        peer: &Fingerprint,
        id: ActionId,
        now: Timestamp,
        since: Option<Timestamp>,
    ) -> Result<Remembered, ActionError> {
        self.store.remember(peer, id, now, since)
    }

    /// Mark one identifier unknown as the sender's trace does.
    pub(crate) fn mark_unknown(
        &self,
        peer: &Fingerprint,
        id: ActionId,
        at: Timestamp,
        since: Option<Timestamp>,
    ) -> Result<(), ActionError> {
        self.store.mark_unknown(peer, id, at, since)
    }

    /// Keep the unknown trace, naming the outcome and the storage fault when it cannot be kept.
    /// A memory another writer holds is tolerated; the mark is dated from the action's start, so
    /// its retention does not depend on how long the run took.
    fn trace(
        &self,
        peer: Fingerprint,
        id: ActionId,
        at: Timestamp,
        since: Option<Timestamp>,
    ) -> Result<(), ActionError> {
        match self.mark_unknown(&peer, id, at, since) {
            Ok(()) | Err(ActionError::Busy { .. }) => Ok(()),
            Err(source) => Err(ActionError::Untraced {
                peer,
                source: Box::new(source),
            }),
        }
    }

    /// Release `id`, then answer, and hand back a hard fault so it ends the service afterwards.
    async fn release_then_answer(
        &self,
        peer: Fingerprint,
        id: ActionId,
        since: Option<Timestamp>,
        answer: ActionAnswer,
        send: SendStream,
    ) -> Result<(), ActionError> {
        let now = self.moment.now();
        let released = match self.store.forget(&peer, id, now, since) {
            Ok(()) | Err(ActionError::Busy { .. }) => Ok(()),
            Err(error) => Err(error),
        };
        let _ = reply(&*self.runtime, send, &answer).await;
        released
    }

    /// The pair's live connection, dialling first; never ready is [`ActionError::Unprepared`].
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
    /// Local in-flight capacity could not reserve the answer before anything was sent.
    Throttled,
    /// The request may not have left whole: no stream opened, or the write did not finish.
    NotSent,
    /// The whole frame went out and no answer came back, or the answer is not one this build reads.
    NoAnswer,
    Answer(ActionAnswer, Charge),
}

/// Offer one action over `connection` and read the answer, reserving the peer's outgoing budget
/// for the answer frame before the request leaves.
async fn offer(
    runtime: &dyn Runtime,
    connection: &quinn::Connection,
    action: &Action,
    deadline: Instant,
    budget: &Arc<Budget>,
    peer: &Fingerprint,
) -> Offered {
    let Some(mut charge) = budget.charge(peer, Direction::Outbound, ACTION_ANSWER_BYTES) else {
        return Offered::Throttled;
    };
    let exchanged = stream::exchange(
        runtime,
        connection,
        &action.encode(),
        ACTION_ANSWER_BYTES,
        deadline,
    )
    .await;
    let (bytes, incomplete) = match exchanged {
        stream::Exchange::NotSent => return Offered::NotSent,
        stream::Exchange::Sent { answer: None } => return Offered::NoAnswer,
        stream::Exchange::Answered(bytes) => (bytes, true),
        stream::Exchange::Sent {
            answer: Some(bytes),
        } => (bytes, false),
    };
    let Ok(answer) = ActionAnswer::decode(&bytes) else {
        return if incomplete {
            Offered::NotSent
        } else {
            Offered::NoAnswer
        };
    };
    charge.resize(bytes.len());
    Offered::Answer(answer, charge)
}

/// Write one answer back under the transfer's allowance, so a four-mebibyte result is not cut off
/// on a slow path. Always answers `Ok(())`, so a caller can tail-return the call.
async fn reply(
    runtime: &dyn Runtime,
    send: SendStream,
    answer: &ActionAnswer,
) -> Result<(), ActionError> {
    stream::write_reply(runtime, send, &answer.encode(), ACTION_TRANSFER_BUDGET).await;
    Ok(())
}

/// Catch a panic raised while the machine's own code is running, as an answer rather than an abort.
struct CatchUnwind<F>(F);

impl<F: Future + Unpin> Future for CatchUnwind<F> {
    type Output = Result<F::Output, ()>;

    fn poll(self: Pin<&mut Self>, context: &mut std::task::Context<'_>) -> Poll<Self::Output> {
        // The future is a pinned box by the `Executor` contract, so it is `Unpin`.
        let this = self.get_mut();
        let inner = &mut this.0;
        stream::caught(
            || Pin::new(inner).poll(context).map(Ok),
            Poll::Ready(Err(())),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ActionMalformed {
    Empty,
    TooLarge {
        bytes: u64,
    },
    /// More executed identifiers than one peer's memory may hold; refusing keeps it from
    /// forgetting one.
    TooMany {
        entries: usize,
        limit: usize,
    },
    /// A fault of the bytes themselves, in the framing's own vocabulary.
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
            Self::TooMany { entries, limit } => write!(
                f,
                "it holds {entries} executed identifiers, more than {limit}"
            ),
            Self::Framing(reason) => reason.fmt(f),
        }
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum ActionError {
    RootMissing {
        path: PathBuf,
    },
    Io {
        path: PathBuf,
        source: io::Error,
    },
    Insecure {
        path: PathBuf,
        reason: crate::identity::access::Insecurity,
    },
    /// The bytes of a file in `actions/` are not a memory; a person's to clear, and deleting one
    /// forgets the identifiers it remembered, so a caller repeating one would run a second time.
    Malformed {
        path: PathBuf,
        reason: ActionMalformed,
    },
    /// The memory was created, its journal disappeared and its lock marker remains: damage, not a
    /// fresh memory.
    Missing {
        journal: PathBuf,
        lock: PathBuf,
    },
    Refused(Refusal),
    Body {
        bytes: usize,
        limit: usize,
    },
    /// The name cannot name a tool; refused before anything is sent.
    ToolName(ToolNameError),
    /// The request may not have left whole; nothing ran, and the call is worth making again.
    NotSent {
        peer: Fingerprint,
    },
    /// No connection to the pair was ready within the action's record read and dial; nothing was
    /// held.
    Unprepared {
        peer: Fingerprint,
    },
    /// Another writer holds this peer's memory; nothing changed, so the call is worth repeating.
    Busy {
        peer: Fingerprint,
    },
    /// The action may have run and the unknown trace could not be kept; an outcome, not a refusal.
    Untraced {
        peer: Fingerprint,
        source: Box<Self>,
    },
    /// The machine's own [`Executor`] panicked; the identifier stays remembered.
    Execution {
        peer: Fingerprint,
    },
    Record(RecordError),
    /// The log refused, in the log's own words.
    Audit(AuditError),
    Rights(RightsError),
    /// The bytes are not a frame this layer writes; a frame's refusal is the sender's to mend.
    Frame {
        reason: FramingFault,
    },
}

impl ActionError {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::Io { source, .. } => io_retry(source),
            Self::Insecure { reason, .. } => reason.retry(),
            Self::Refused(refusal) => refusal.retry(),
            Self::NotSent { .. } | Self::Unprepared { .. } | Self::Busy { .. } => Retry::Now,
            Self::Record(error) => error.retry(),
            Self::Audit(error) => error.retry(),
            Self::Rights(error) => error.retry(),
            Self::RootMissing { .. }
            | Self::Malformed { .. }
            | Self::Missing { .. }
            | Self::Body { .. }
            | Self::ToolName(..)
            | Self::Untraced { .. }
            | Self::Execution { .. }
            | Self::Frame { .. } => Retry::Never,
        }
    }

    /// Whether this is a fault of the moment another attempt may pass. [`Self::Busy`] is a file
    /// another writer holds, a retryable refusal may pass, and [`Self::Untraced`] above all is a
    /// decision, not a deferral.
    #[must_use]
    pub(crate) fn deferrable(&self) -> bool {
        match self {
            Self::Io { .. } | Self::Busy { .. } => true,
            Self::Refused(refusal) => refusal.retry().possible(),
            Self::Record(error) => error.deferrable(),
            Self::Audit(error) => error.deferrable(),
            Self::Rights(error) => error.deferrable(),
            Self::Insecure { reason, .. } => !reason.person_can_help(),
            Self::Malformed { .. }
            | Self::Missing { .. }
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
            Self::Insecure { path, reason } => reason.write_finding(f, path),
            Self::Malformed { path, reason } => write!(
                f,
                "{} is not an action memory: {reason}; deleting the whole store (the journal and \
                 its lock) forgets the operation identifiers it remembers, so a caller repeating \
                 one of them would run a second time",
                path.display()
            ),
            Self::Missing { journal, lock } => write!(
                f,
                "the action memory at {} was created and its journal disappeared while its lock \
                 {} remains; delete the whole store (both {} and {}) to start empty, which forgets \
                 the operation identifiers it remembered so a caller repeating one of them would \
                 run a second time, or restore the journal",
                journal.display(),
                lock.display(),
                journal.display(),
                lock.display()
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
            | Self::Missing { .. }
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

impl From<RightsError> for ActionError {
    fn from(error: RightsError) -> Self {
        Self::Rights(error)
    }
}

impl ActionError {
    /// Whether a person's act can change this: a permission, read-only, full-disk or wrong-kind
    /// I/O fault is a person's to repair, while a busy or temporary one is not.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Refused(refusal) => refusal.person_can_help(),
            Self::Record(error) => error.person_can_help(),
            Self::Audit(error) => error.person_can_help(),
            Self::Rights(error) => error.person_can_help(),
            Self::Insecure { reason, .. } => reason.person_can_help(),
            Self::Malformed { reason, .. } => reason.person_can_help(),
            Self::Missing { .. } | Self::Busy { .. } => true,
            Self::ToolName(reason) => reason.person_can_help(),
            Self::Io { .. } => matches!(self.retry(), Retry::Never),
            Self::Frame { .. }
            | Self::NotSent { .. }
            | Self::Unprepared { .. }
            | Self::Untraced { .. }
            | Self::Execution { .. }
            | Self::RootMissing { .. }
            | Self::Body { .. } => false,
        }
    }
}

impl ActionMalformed {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed:
    /// a fault of a memory's bytes stays a fault.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        Retry::Never
    }

    /// Whether a person's act can change this: every fault of a memory's bytes is a person's.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        true
    }
}
