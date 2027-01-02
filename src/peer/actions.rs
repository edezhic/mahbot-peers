//! An action: something one machine asks another to do, which must not happen twice.
//!
//! The caller names the identifier and must remember it before asking: the crate never mints one.
//! The receiver keeps executed identifiers in its storage for `ACTION_MEMORY_RETENTION` as
//! bucket records, remembering each before its run; a repeat is `AlreadyExecuted`, and a full
//! memory refuses new identifiers rather than forgetting one. One peer's memory holds at most
//! `MAX_EXECUTED` executed identifiers and `MAX_UNKNOWN` unknown marks, split across
//! `keys::BUCKETS` bucket records per family; unknown marks drop the oldest at their cap and
//! expired entries are trimmed whenever the memory is touched. The receiver admits at most
//! `MAX_ACTIONS_PER_WINDOW` actions per peer in each `ACTION_WINDOW`, in memory only. A received
//! frame is charged to the peer's shared in-flight budget by its size before it is read, and the
//! answer built for it by its actual size before it is sent: a request the budget cannot admit
//! answers `SlowDown` with the shortest retry wait without sending anything, and a result that
//! cannot be carried is still answered `RanNotCarried`. A requester charges an answer frame by
//! its declared size once its head is known and before its body is read; an answer it cannot
//! carry is answered locally `SlowDown`. There is no queue and no retry: an action runs live.

pub(crate) mod store;
mod wire;

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use quinn::{Endpoint, RecvStream, Runtime, SendStream, VarInt};

use crate::beacon::timeout;
use crate::hex;
use crate::identity::Fingerprint;
use crate::peer::FramingFault;
use crate::peer::access::{Pair, Right};
use crate::peer::budget::{BUDGET_RETRY, Budget, Charge, Direction};
use crate::peer::connect::{Connections, DIAL_BUDGET, REQUEST_RECORD_READ, Traffic, Unvouched};
use crate::peer::event;
use crate::peer::forget::{Epoch, Stale};
use crate::peer::moment::Moment;
use crate::peer::record::{RecordError, RecordStore, Timestamp};
use crate::peer::refusal::Refusal;
use crate::peer::rights::{Admission, Floor, Rights, RightsConfig, RightsError, Step, Supplies};
use crate::peer::storage::{MAX_RECORD_VALUE_BYTES, Storage, StorageError};
use crate::peer::store::Damage;
use crate::peer::stream;
use crate::peer::window::Windows;
use crate::retry::Retry;

/// The most bytes one action's body may have; the message layer's cap is its own number.
pub const MAX_ACTION_BODY_BYTES: usize = 4 * 1024 * 1024;

/// The most bytes of a result the answer carries; a larger one is answered as too large.
pub const MAX_RESULT_BYTES: usize = 4 * 1024 * 1024;

/// The bytes in an action's identifier, named as a format fact.
pub const ACTION_ID_BYTES: usize = 16;

/// The bytes an action request opens with, so the inbox can tell it from a message.
pub(crate) const ACTION_MAGIC: &[u8] = wire::ACTION_MAGIC;

/// The most executed identifiers one peer's memory holds, in memory and in storage: an order of
/// magnitude above the seven thousand an active agent's thousand calls a day make in a week, so a
/// week of traffic never fills it.
pub const MAX_EXECUTED: usize = 65_536;

/// The most unknown marks one peer's memory holds, in memory and in storage; at the cap the oldest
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
const ACTION_FRAME_BUDGET: Duration = Duration::from_secs(120);

/// The receiver's prefix read, decision and the wire's transit: three times the stream prefix's
/// ten-second read, so the receiver's own frame allowances never meet the caller's deadline.
const ACTION_DISPATCH_BUDGET: Duration = Duration::from_secs(30);

/// The one bound on one request: the record read, the dial, the request's and answer's time on
/// the wire, the receiver's dispatch and decision, and the execution each get their own
/// allowance, so a run that spends the whole execution budget still gets its answer back.
pub const ACTION_BUDGET: Duration = Duration::from_secs(
    REQUEST_RECORD_READ.as_secs()
        + DIAL_BUDGET.as_secs()
        + (2 * ACTION_FRAME_BUDGET.as_secs())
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

/// One action as it travels: identifier and body.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Action {
    id: ActionId,
    body: Vec<u8>,
}

impl Action {
    pub(crate) fn new(id: ActionId, body: impl Into<Vec<u8>>) -> Result<Self, ActionError> {
        Ok(Self {
            id,
            body: checked_body(body)?,
        })
    }

    /// The operation's identifier, as the caller named it.
    #[must_use]
    pub(crate) const fn id(&self) -> ActionId {
        self.id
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
    /// The identifier and the body's length, never the body.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Action")
            .field("id", &self.id)
            .field("body_len", &self.body.len())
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
    /// The action may have run and its result did not come back within the bound.
    Unknown,
    SlowDown {
        /// How long until a window turns or an in-flight budget has room: at least
        /// [`MIN_THROTTLE_WAIT`](crate::peer::MIN_THROTTLE_WAIT), at most `ACTION_WINDOW`.
        retry_after: Duration,
    },
    /// The memory is full: a new identifier is refused rather than an old one forgotten. Entries
    /// expire with the memory's retention, so a retry later may succeed.
    MemoryFull,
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
            Self::Refused { retry, .. } => Some(*retry),
            Self::NotReady | Self::MemoryFull => Some(Retry::Later),
            Self::Unknown | Self::Unreadable => Some(Retry::Never),
            Self::SlowDown { retry_after } => Some(Retry::After(*retry_after)),
        }
    }

    /// Whether a person's act can change this: `None` when the answer is not a failure.
    #[must_use]
    pub fn person_can_help(&self) -> Option<bool> {
        match self {
            Self::Ran { .. } | Self::RanNotCarried | Self::AlreadyExecuted | Self::NotRun => None,
            Self::Refused { step, .. } => Some(step.person_can_help()),
            Self::NotReady | Self::MemoryFull => Some(true),
            Self::Unknown | Self::SlowDown { .. } | Self::Unreadable => Some(false),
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
            Self::Unknown => f.write_str("Unknown"),
            Self::SlowDown { retry_after } => f
                .debug_struct("SlowDown")
                .field("retry_after", retry_after)
                .finish(),
            Self::MemoryFull => f.write_str("MemoryFull"),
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
}

impl fmt::Debug for Execution {
    /// The identifiers, the pair and the body's length, never the body.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Execution")
            .field("peer", &self.peer)
            .field("pair", &self.pair)
            .field("id", &self.id)
            .field("body_len", &self.body.len())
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

/// Where an action goes to be executed; the crate never runs anything itself. `execute` is called
/// inline on whatever thread is serving the action, with no library lock held, may be called
/// concurrently from several threads and must synchronize its own state; the returned future is
/// polled on the host's runtime under `EXECUTION_BUDGET` and dropped past it, answered `Unknown`
/// because it may have run. It must not block the runtime that drives the machine.
pub trait Executor: Send + Sync {
    fn execute(&self, action: Execution) -> ExecutionFuture<'_>;
}

/// One identifier sent and never heard back of: durable, not a queue, and not offered again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionMark {
    pub id: ActionId,
    pub at: Timestamp,
}

/// The action layer of one machine, built once over its shared storage.
pub struct Actions {
    pub(crate) rights: Rights,
    floor: Arc<dyn Floor>,
    moment: Arc<dyn Moment>,
    executor: Option<Arc<dyn Executor>>,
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
    /// Open the action layer over `storage`; it keeps no path of its own and creates nothing.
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
        executor: Option<Arc<dyn Executor>>,
        runtime: Arc<dyn Runtime>,
        budget: Arc<Budget>,
        config: RightsConfig,
    ) -> Self {
        let store = store::ActionStore::open(storage);
        let supplies = Supplies::actions(executor.is_some());
        Self {
            rights: Rights::new(records, supplies, config, Arc::clone(&moment)),
            floor,
            moment,
            executor,
            runtime,
            store,
            windows: Windows::new(),
            budget,
        }
    }

    /// One damage report per damaged action-memory record, for the state's trouble projections: a
    /// peer-owned record on its peer's trouble, any other at the machine level.
    pub(crate) fn damage(&self) -> Result<Vec<Damage>, ActionError> {
        self.store.damage()
    }

    /// One damage report per damaged action-memory record belonging to `peer`.
    pub(crate) fn damage_for(&self, peer: &Fingerprint) -> Result<Vec<Damage>, ActionError> {
        self.store.damage_for(peer)
    }

    /// Erase this peer's action memory and rate window; answers whether anything was held.
    pub(crate) fn forget(&self, peer: &Fingerprint) -> Result<bool, ActionError> {
        let window = self.windows.forget(peer);
        let erased = self.store.erase_peer(peer)?;
        Ok(window || erased)
    }

    /// Ask `peer` to run one action: the record is read first, so a forgotten, untrusted or closed
    /// pair is refused before anything is sent; a marked-unknown identifier is not offered again.
    pub(crate) async fn request(
        &self,
        connections: &Connections,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        id: ActionId,
        body: &[u8],
    ) -> Result<ActionAnswer, ActionError> {
        let action = Action::new(id, body)?;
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
        let epoch = self.rights.epoch(peer);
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
        let traffic = Self::reachable(connections, endpoint, reaching, &epoch).await?;
        let offered = {
            let _round = traffic.round();
            offer(
                &*self.runtime,
                traffic.connection(),
                &action,
                deadline,
                &self.budget,
                &epoch,
            )
            .await
        };
        // Held until the answer is handed back, covering its decoded bytes.
        let (answer, _charge) = match offered {
            // The frame may be whole and unanswered, so the mark is a trace, not the answer.
            Offered::NoAnswer => (ActionAnswer::Unknown, None),
            // The request may not have left this machine: this layer keeps no mark for it.
            Offered::NotSent => return Err(ActionError::NotSent { peer: *peer }),
            Offered::Forgotten => return Err(ActionError::Refused(Refusal::NotPaired)),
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
            self.trace(id, now, since, &epoch)?;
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
    /// and the inbox reader calls it on its own sweep. A failure that is not a peer's own damaged
    /// record is returned in preference to one; the state's damage scan reports damaged records on
    /// their peer.
    pub fn sweep(&self, peer: &Fingerprint) -> Result<(), ActionError> {
        let epoch = self.rights.epoch(peer);
        self.sweep_at(&epoch)
    }

    /// Sweep `peer`'s withdrawn memory under the caller's epoch; a stale runner changes nothing.
    pub(crate) fn sweep_at(&self, epoch: &Epoch) -> Result<(), ActionError> {
        let Some(since) = self.last_withdrawal(epoch.peer())? else {
            return Ok(());
        };
        self.store.sweep(self.moment.now(), since, epoch)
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

    pub(crate) async fn receive(
        &self,
        epoch: Epoch,
        send: SendStream,
        recv: RecvStream,
        prefix: Vec<u8>,
    ) -> Result<(), ActionError> {
        let Some((allowed, now, send, recv)) = self.admit_request(&epoch, send, recv).await? else {
            return Ok(());
        };
        let mut recv = recv;
        let deadline = self.runtime.now() + ACTION_FRAME_BUDGET;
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
                return self.unreadable(&epoch, send, recv).await;
            }
            Err(stream::FrameFault::Lost | stream::FrameFault::NotReached) => {
                stream::abandon(send, recv, ACTION_STOP_CODE);
                return Ok(());
            }
        };
        let charge = match self.budget.charge(Direction::Inbound, head.total, &epoch) {
            Ok(Some(charge)) => charge,
            Ok(None) => {
                if epoch.stale() {
                    stream::abandon(send, recv, ACTION_STOP_CODE);
                    return Ok(());
                }
                return reply(
                    &*self.runtime,
                    send,
                    &ActionAnswer::SlowDown {
                        retry_after: BUDGET_RETRY,
                    },
                )
                .await;
            }
            Err(Stale) => {
                stream::abandon(send, recv, ACTION_STOP_CODE);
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
                return self.unreadable(&epoch, send, recv).await;
            }
            Err(stream::FrameFault::Lost | stream::FrameFault::NotReached) => {
                stream::abandon(send, recv, ACTION_STOP_CODE);
                return Ok(());
            }
        };
        let Ok(action) = Action::decode(&bytes) else {
            return self.unreadable(&epoch, send, recv).await;
        };
        drop(bytes);
        self.decide_and_run(Received {
            action,
            allowed,
            now,
            send,
            charge,
            epoch,
        })
        .await
    }

    /// Answer a frame this build cannot read, or stop silently when a forget overtook it.
    async fn unreadable(
        &self,
        epoch: &Epoch,
        send: SendStream,
        recv: RecvStream,
    ) -> Result<(), ActionError> {
        if epoch.stale() {
            stream::abandon(send, recv, ACTION_STOP_CODE);
            Ok(())
        } else {
            reply(&*self.runtime, send, &ActionAnswer::Unreadable).await
        }
    }

    /// Answer `answer` on `send` unless a forget overtook `epoch`, in which case stop silently.
    async fn answer(
        &self,
        epoch: &Epoch,
        send: SendStream,
        answer: &ActionAnswer,
    ) -> Result<(), ActionError> {
        if epoch.stale() {
            silent(send);
            Ok(())
        } else {
            reply(&*self.runtime, send, answer).await
        }
    }

    /// Admit one action request's rate window and right, answering a slow-down, unbound or refusal
    /// on the stream; `None` means the stream was answered or a forget overtook it.
    async fn admit_request(
        &self,
        epoch: &Epoch,
        send: SendStream,
        recv: RecvStream,
    ) -> Result<
        Option<(
            (Pair, Right, Option<Timestamp>),
            Timestamp,
            SendStream,
            RecvStream,
        )>,
        ActionError,
    > {
        let now = self.moment.now();
        // The rate window is spent where the action starts, before any of its body is read.
        let Ok(admitted) = self
            .windows
            .admit(now, ACTION_WINDOW, MAX_ACTIONS_PER_WINDOW, epoch)
        else {
            stream::abandon(send, recv, ACTION_STOP_CODE);
            return Ok(None);
        };
        if let Some(retry_after) = admitted {
            if epoch.stale() {
                stream::abandon(send, recv, ACTION_STOP_CODE);
                return Ok(None);
            }
            self.answer(epoch, send, &ActionAnswer::SlowDown { retry_after })
                .await?;
            return Ok(None);
        }
        // The right is decided before the body is read: a peer without the right the product mapped
        // to an action cannot make this machine hold a four-mebibyte body.
        let allowed = match self.rights.may_run_action(epoch, &*self.floor, now)? {
            Admission::Allowed { pair, right, since } => (pair, right, since),
            Admission::Stale => {
                stream::abandon(send, recv, ACTION_STOP_CODE);
                return Ok(None);
            }
            Admission::Unbound => {
                if epoch.stale() {
                    stream::abandon(send, recv, ACTION_STOP_CODE);
                    return Ok(None);
                }
                self.answer(epoch, send, &ActionAnswer::NotReady).await?;
                return Ok(None);
            }
            Admission::Refused(refusal) => {
                if epoch.stale() {
                    stream::abandon(send, recv, ACTION_STOP_CODE);
                    return Ok(None);
                }
                let answer = ActionAnswer::Refused {
                    step: refusal.wire_step(),
                    retry: refusal.retry(),
                };
                self.answer(epoch, send, &answer).await?;
                return Ok(None);
            }
        };
        Ok(Some((allowed, now, send, recv)))
    }

    /// Decide one decoded action and run it if it may be run, answering the sender. The right and
    /// the floor were settled before the body was read.
    async fn decide_and_run(&self, received: Received) -> Result<(), ActionError> {
        let Received {
            action,
            allowed: (pair, right, since),
            now,
            send,
            charge,
            epoch,
        } = received;
        let epoch = &epoch;
        let peer = *epoch.peer();
        // The right and the floor settled before the body was read, so a peer without the action
        // right was refused there.
        let id = action.id();
        if epoch.stale() {
            silent(send);
            return Ok(());
        }
        match self.store.remember(id, now, since, epoch) {
            Ok(Remembered::Inserted) => {}
            Ok(Remembered::Already) => {
                return self
                    .answer(epoch, send, &ActionAnswer::AlreadyExecuted)
                    .await;
            }
            Ok(Remembered::Full) => {
                return self.answer(epoch, send, &ActionAnswer::MemoryFull).await;
            }
            // A damaged action-memory record blocks this action only: nothing runs, and the
            // sender is told `Unknown` because the memory could not record the attempt.
            Err(ActionError::Malformed { .. }) => {
                return self.answer(epoch, send, &ActionAnswer::Unknown).await;
            }
            Err(ActionError::Refused(refusal)) => {
                let answer = ActionAnswer::Refused {
                    step: refusal.wire_step(),
                    retry: refusal.retry(),
                };
                return self.answer(epoch, send, &answer).await;
            }
            Err(error) => return Err(error),
        }
        // The identifier is remembered before its run, so a repeat is refused even if the run
        // ends without an answer.
        let execution = Execution {
            peer,
            pair,
            id,
            body: action.into_body(),
        };
        self.run(execution, &right, since, send, charge, epoch)
            .await
    }

    /// Run one recorded action and answer exactly once on `send`; the execution's charge is held
    /// until the run ends, however it ends. The execution event is emitted only when the executor
    /// answers `Ran`.
    async fn run(
        &self,
        execution: Execution,
        right: &Right,
        since: Option<Timestamp>,
        send: SendStream,
        mut charge: Charge,
        epoch: &Epoch,
    ) -> Result<(), ActionError> {
        let peer = execution.peer;
        let pair = execution.pair.clone();
        let id = execution.id;
        if epoch.stale() {
            silent(send);
            return Ok(());
        }
        let executor = self
            .executor
            .as_ref()
            .expect("the decision refuses an action when this machine has no executor");
        // The execute call runs only while this epoch is fresh; the returned future's first poll
        // is wrapped so a panic there is caught, and its run is already outside the check.
        let started = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            epoch.call(|| executor.execute(execution))
        })) {
            Ok(Some(started)) => started,
            Ok(None) => {
                silent(send);
                return Ok(());
            }
            Err(_) => {
                if epoch.stale() {
                    silent(send);
                    return Ok(());
                }
                let _ = reply(&*self.runtime, send, &ActionAnswer::Unknown).await;
                return Err(ActionError::Execution { peer });
            }
        };
        let ran = timeout(&*self.runtime, EXECUTION_BUDGET, CatchUnwind(started)).await;
        match ran {
            Some(Ok(Executed::Ran { result })) => {
                if epoch.stale() {
                    silent(send);
                    return Ok(());
                }
                event::action_executed(&pair, right, id);
                let answer = if result.len() > MAX_RESULT_BYTES || !charge.resize(result.len()) {
                    drop(result);
                    charge.resize(0);
                    ActionAnswer::RanNotCarried
                } else {
                    ActionAnswer::Ran { result }
                };
                self.answer(epoch, send, &answer).await
            }
            Some(Ok(Executed::Declined)) => {
                // A decline executed nothing, so the identifier is released before the reply,
                // unless another writer holds the memory.
                self.release_then_answer(id, since, ActionAnswer::NotRun, send, epoch)
                    .await
            }
            // A panic is a bug: the identifier stays remembered, the sender is told unknown.
            Some(Err(())) => {
                if epoch.stale() {
                    silent(send);
                    return Ok(());
                }
                let _ = reply(&*self.runtime, send, &ActionAnswer::Unknown).await;
                Err(ActionError::Execution { peer })
            }
            // Past the bound the identifier stays remembered, because the action may well have run.
            None => self.answer(epoch, send, &ActionAnswer::Unknown).await,
        }
    }

    /// Count one action against `peer`'s window at `now`, answering the delay once it is over
    /// the limit.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn admit_action(&self, peer: &Fingerprint, now: Timestamp) -> Option<Duration> {
        let epoch = self.rights.epoch(peer);
        self.windows
            .admit(now, ACTION_WINDOW, MAX_ACTIONS_PER_WINDOW, &epoch)
            .unwrap_or(None)
    }

    /// Remember one identifier as the receiver's decision does.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn remember(
        &self,
        peer: &Fingerprint,
        id: ActionId,
        now: Timestamp,
        since: Option<Timestamp>,
    ) -> Result<Remembered, ActionError> {
        let epoch = self.rights.epoch(peer);
        self.store.remember(id, now, since, &epoch)
    }

    /// Mark one identifier unknown as the sender's trace does.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn mark_unknown(
        &self,
        peer: &Fingerprint,
        id: ActionId,
        at: Timestamp,
        since: Option<Timestamp>,
    ) -> Result<(), ActionError> {
        let epoch = self.rights.epoch(peer);
        self.store.mark_unknown(id, at, since, &epoch)
    }

    /// Keep the unknown trace, naming the outcome and the storage fault when it cannot be kept.
    /// A memory another writer holds is tolerated; the mark is dated from the action's start, so
    /// its retention does not depend on how long the run took.
    fn trace(
        &self,
        id: ActionId,
        at: Timestamp,
        since: Option<Timestamp>,
        epoch: &Epoch,
    ) -> Result<(), ActionError> {
        match self.store.mark_unknown(id, at, since, epoch) {
            Ok(()) => Ok(()),
            Err(source) => Err(ActionError::Untraced {
                peer: *epoch.peer(),
                source: Box::new(source),
            }),
        }
    }

    /// Release `id`, then answer, and hand back a hard fault so it ends the service afterwards.
    async fn release_then_answer(
        &self,
        id: ActionId,
        since: Option<Timestamp>,
        answer: ActionAnswer,
        mut send: SendStream,
        epoch: &Epoch,
    ) -> Result<(), ActionError> {
        let now = self.moment.now();
        let released = self.store.forget(id, now, since, epoch);
        if epoch.stale() {
            let _ = send.reset(VarInt::from_u32(ACTION_STOP_CODE));
        } else {
            let _ = reply(&*self.runtime, send, &answer).await;
        }
        released
    }

    /// The pair's live connection, dialling first; never ready is [`ActionError::Unprepared`].
    async fn reachable(
        connections: &Connections,
        endpoint: &Endpoint,
        deadline: Instant,
        epoch: &Epoch,
    ) -> Result<Traffic, ActionError> {
        connections
            .reach(endpoint, deadline, epoch)
            .await
            .map_err(|unreached| match unreached.refusal() {
                Some(refusal) => ActionError::Refused(refusal),
                None => ActionError::Unprepared {
                    peer: *epoch.peer(),
                },
            })
    }
}

/// What became of one offer on the wire.
enum Offered {
    /// Local in-flight capacity could not admit the operation or carry its answer.
    Throttled,
    /// The request may not have left whole: no stream opened, or the write did not finish.
    NotSent,
    /// The pair was forgotten while the offer was being made.
    Forgotten,
    /// The whole frame went out and no answer came back, or the answer is not one this build reads.
    NoAnswer,
    Answer(ActionAnswer, Charge),
}

/// Offer one action over `connection` and read the answer, charging the answer frame to the
/// peer's outgoing budget by its declared size before its body is read.
async fn offer(
    runtime: &dyn Runtime,
    connection: &quinn::Connection,
    action: &Action,
    deadline: Instant,
    budget: &Arc<Budget>,
    epoch: &Epoch,
) -> Offered {
    let mut charge = match budget.charge(Direction::Outbound, 0, epoch) {
        Ok(Some(charge)) => charge,
        Ok(None) => return Offered::Throttled,
        Err(Stale) => return Offered::Forgotten,
    };
    let exchanged = stream::exchange(
        runtime,
        connection,
        &action.encode(),
        wire::ANSWER_MAGIC,
        ACTION_ANSWER_BYTES,
        deadline,
        &mut charge,
    )
    .await;
    let (bytes, incomplete) = match exchanged {
        stream::Exchange::NotSent => return Offered::NotSent,
        stream::Exchange::Throttled => return Offered::Throttled,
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
    Offered::Answer(answer, charge)
}

/// One decoded action whose right and floor were settled before its body was read.
struct Received {
    action: Action,
    allowed: (Pair, Right, Option<Timestamp>),
    now: Timestamp,
    send: SendStream,
    charge: Charge,
    epoch: Epoch,
}

/// A forget overtook the action: answer nothing, resetting the stream.
fn silent(mut send: SendStream) {
    let _ = send.reset(VarInt::from_u32(ACTION_STOP_CODE));
}

/// Write one answer back under the frame's allowance, so a four-mebibyte result is not cut off
/// on a slow path. Always answers `Ok(())`, so a caller can tail-return the call.
async fn reply(
    runtime: &dyn Runtime,
    send: SendStream,
    answer: &ActionAnswer,
) -> Result<(), ActionError> {
    stream::write_reply(runtime, send, &answer.encode(), ACTION_FRAME_BUDGET).await;
    Ok(())
}

/// The stream reset code for a request this machine would not answer because the pair was
/// forgotten.
const ACTION_STOP_CODE: u32 = 1;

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
    /// More identifiers than one bucket family may hold; refusing keeps it from forgetting one.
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
                "the record is {bytes} bytes, more than {MAX_RECORD_VALUE_BYTES}"
            ),
            Self::TooMany { entries, limit } => {
                write!(f, "it holds {entries} identifiers, more than {limit}")
            }
            Self::Framing(reason) => reason.fmt(f),
        }
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum ActionError {
    /// One action-memory record could not be reached; the source's `retry` and `person_can_help`
    /// answer apply.
    Store {
        key: String,
        source: StorageError,
    },
    /// The bytes of an action-memory record are not a memory; a person's to clear, and deleting
    /// one forgets the identifiers it remembered, so a caller repeating one would run a second time.
    Malformed {
        key: String,
        reason: ActionMalformed,
    },
    Refused(Refusal),
    Body {
        bytes: usize,
        limit: usize,
    },
    /// The request may not have left whole; nothing ran, and the call is worth making again.
    NotSent {
        peer: Fingerprint,
    },
    /// No connection to the pair was ready within the action's record read and dial; nothing was
    /// held.
    Unprepared {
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
    Rights(RightsError),
    /// The bytes are not a frame this layer writes; a frame's refusal is the sender's to mend.
    Frame {
        reason: FramingFault,
    },
}

impl ActionError {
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
            Self::Refused(refusal) => refusal.retry(),
            Self::NotSent { .. } | Self::Unprepared { .. } => Retry::Now,
            Self::Record(error) => error.retry(),
            Self::Rights(error) => error.retry(),
            Self::Malformed { .. }
            | Self::Body { .. }
            | Self::Untraced { .. }
            | Self::Execution { .. }
            | Self::Frame { .. } => Retry::Never,
        }
    }

    /// Whether this is a fault of the moment another attempt may pass: a store failure or a
    /// retryable refusal may pass; [`Self::Untraced`] above all is a decision, not a deferral.
    #[must_use]
    pub(crate) fn deferrable(&self) -> bool {
        match self {
            Self::Store { .. } => true,
            Self::Refused(refusal) => refusal.retry().possible(),
            Self::Record(error) => error.deferrable(),
            Self::Rights(error) => error.deferrable(),
            Self::Malformed { .. }
            | Self::Body { .. }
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
            Self::Store { key, source } => write!(f, "the action memory record {key}: {source}"),
            Self::Malformed { key, reason } => write!(
                f,
                "the action memory record {key} is not an action memory: {reason}; deleting it \
                 clears the damage, which forgets the operation identifiers it remembers, so a \
                 caller repeating one of them would run a second time"
            ),
            Self::Refused(refusal) => refusal.fmt(f),
            Self::Body { bytes, limit } => {
                write!(f, "the body is {bytes} bytes, more than {limit}")
            }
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
            Self::Store { source, .. } => Some(source),
            Self::Record(error) => Some(error),
            Self::Rights(error) => Some(error),
            Self::Untraced { source, .. } => Some(source.as_ref()),
            Self::Malformed { .. }
            | Self::Refused(_)
            | Self::Body { .. }
            | Self::NotSent { .. }
            | Self::Unprepared { .. }
            | Self::Execution { .. }
            | Self::Frame { .. } => None,
        }
    }
}

impl From<RecordError> for ActionError {
    fn from(error: RecordError) -> Self {
        Self::Record(error)
    }
}

impl From<RightsError> for ActionError {
    fn from(error: RightsError) -> Self {
        Self::Rights(error)
    }
}

impl ActionError {
    /// Whether a person's act can change this: a malformed memory record is a person's to clear,
    /// while a store failure or a moment's refusal is not.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Refused(refusal) => refusal.person_can_help(),
            Self::Record(error) => error.person_can_help(),
            Self::Rights(error) => error.person_can_help(),
            Self::Store { source, .. } => source.person_can_help(),
            Self::Malformed { reason, .. } => reason.person_can_help(),
            Self::Frame { .. }
            | Self::NotSent { .. }
            | Self::Unprepared { .. }
            | Self::Untraced { .. }
            | Self::Execution { .. }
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
