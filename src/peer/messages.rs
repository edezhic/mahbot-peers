//! A message one machine composes for another, and what happens to it on the way.
//!
//! One append-only journal per peer under `messages/`, named by the 64 lowercase hex of the peer's
//! key, holding the queue, the taken identifiers and the receipts; `MESSAGE_RETENTION` drops a
//! queued message and `TAKEN_RETENTION` ages identifiers and receipts. A message is delivered at
//! least once: `Deliveries::deliver` runs before the identifier is recorded; only a remembered one
//! suppresses, and a product's refusal drops it at the sender with a refusal row while a refusal a
//! retry may pass keeps it queued. The right and
//! the floor are settled before the budget; an offered body is then charged to the peer's shared
//! in-flight budget before it is read, and a body the budget cannot hold is answered `Throttled`
//! with the shortest retry wait.

mod store;
mod wire;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use quinn::{Connection, Endpoint, RecvStream, Runtime, SendStream};

use crate::beacon::{sleep, timeout};
use crate::hex;
use crate::identity::Fingerprint;
use crate::identity::access::Insecurity;
use crate::peer::MIN_THROTTLE_WAIT;
use crate::peer::access::{Pair, Right};
use crate::peer::audit::{Act, AuditError, AuditLog, DropReason, Dropped, Entry, RefusedReason};
use crate::peer::budget::{BUDGET_RETRY, Budget, Direction};
use crate::peer::connect::{Connections, TRUST_POLL, Traffic};
use crate::peer::messages::store::{MessageStore, Outcome};
use crate::peer::moment::Moment;
use crate::peer::record::{RecordError, RecordStore, Timestamp, Untrusted};
use crate::peer::recovery::ConnectFailure;
use crate::peer::rights::{Admission, Floor, Refusal, Rights, RightsError, Supplies, Writing};
use crate::peer::stream;
use crate::peer::sweep::Due;
use crate::peer::window::Windows;
use crate::private::Staging;
use crate::retry::{Retry, io_retry};

/// The magic the durable queue file opens with.
pub(crate) const QUEUE_MAGIC: &[u8] = b"mahbot-peer-messages";

/// The most bytes one message body may have.
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// The bytes in an envelope's identifier.
pub(crate) const ENVELOPE_ID_BYTES: usize = 16;

pub const MAX_QUEUE: usize = 1024;

/// How many taken identifiers one peer's memory keeps: the newest, oldest forgotten first.
pub const MAX_TAKEN: usize = 65_536;

/// How many receipts one peer's queue keeps: the newest, oldest forgotten first.
pub const MAX_RECEIPTS: usize = MAX_TAKEN;

/// One queue record's tag and four-byte length.
pub(crate) const RECORD_HEADER_BYTES: u64 = 1 + 4;

/// One queued record's fixed prefix: identifier, count, composed moment and queued moment.
pub(crate) const QUEUED_PREFIX_BYTES: usize = ENVELOPE_ID_BYTES + 3 * 8;

/// One queued message's record, framing included: its header, fixed fields and a full body.
pub(crate) const QUEUED_RECORD_BYTES: u64 =
    RECORD_HEADER_BYTES + QUEUED_PREFIX_BYTES as u64 + MAX_BODY_BYTES as u64;

/// One taken identifier's record, framing included: header, identifier, count and moment.
pub(crate) const TAKEN_RECORD_BYTES: u64 = RECORD_HEADER_BYTES + (ENVELOPE_ID_BYTES + 2 * 8) as u64;

/// One receipt's record, framing included: header, identifier and moment.
pub(crate) const RECEIPT_RECORD_BYTES: u64 = RECORD_HEADER_BYTES + (ENVELOPE_ID_BYTES + 8) as u64;

/// One cut's record, framing included: header and moment.
pub(crate) const CUT_RECORD_BYTES: u64 = RECORD_HEADER_BYTES + 8;

/// The queue file's magic, version placeholder, generation, two counts and record count.
const QUEUE_HEADER_BYTES: u64 = (QUEUE_MAGIC.len() + 1 + 4 * 8) as u64;

/// The most bytes one peer's queue may hold live: a full queue of largest bodies plus every
/// taken identifier and receipt, and one cut. The cap keeps a hostile file out of memory; a file
/// may be larger by the churn room MAX_QUEUE_FILE_BYTES adds and is refused from its declared
/// length before a byte is read.
pub const MAX_MESSAGES_BYTES: u64 = QUEUE_HEADER_BYTES
    + MAX_QUEUE as u64 * QUEUED_RECORD_BYTES
    + MAX_TAKEN as u64 * TAKEN_RECORD_BYTES
    + MAX_RECEIPTS as u64 * RECEIPT_RECORD_BYTES
    + CUT_RECORD_BYTES;

/// The dead records a full queue can leave between compactions: one full queue of bodies plus the
/// taken, receipt and cut records churn writes beside them.
pub(crate) const MAX_CHURN_BYTES: u64 = MAX_QUEUE as u64
    * (QUEUED_RECORD_BYTES + TAKEN_RECORD_BYTES + RECEIPT_RECORD_BYTES + CUT_RECORD_BYTES);

/// The most bytes one peer's queue file may have: what the queue holds plus room for the churn a
/// full queue produces before it compacts.
pub(crate) const MAX_QUEUE_FILE_BYTES: u64 = MAX_MESSAGES_BYTES + MAX_CHURN_BYTES;

/// How long a queued message waits before it is dropped.
pub const MESSAGE_RETENTION: Duration = Duration::from_hours(72);

/// How long a taken identifier is remembered; past it the same message can be delivered again.
pub const TAKEN_RETENTION: Duration = Duration::from_hours(7 * 24);

pub const MESSAGE_WINDOW: Duration = Duration::from_secs(60);

pub const MAX_OFFERS_PER_WINDOW: u32 = 1024;

/// How long the service waits between rounds when there is nothing to offer.
pub(crate) const MESSAGE_POLL: Duration = Duration::from_secs(1);

/// How long one four-mebibyte offer and its answer may take on a slow path, measured by the
/// injected runtime: about thirty-four KiB/s, the same allowance the action and folder wires give
/// one frame.
pub const MESSAGE_BUDGET: Duration = Duration::from_secs(120);

pub(crate) const MAX_MESSAGE_BYTES: usize = MAX_BODY_BYTES + 256;

// A message frame fits one stream's window, and one message both ways fits the connection's
// beside two full streams.
const _: () = assert!(
    MAX_MESSAGE_BYTES <= crate::net::MAX_STREAM_BYTES,
    "a message frame is longer than one stream's window"
);
const _: () = assert!(
    2 * MAX_MESSAGE_BYTES + 2 * crate::net::MAX_STREAM_BYTES <= crate::net::MAX_BUFFERED_BYTES,
    "a message both ways does not fit the connection window beside two full streams"
);

/// How many bytes of an answer this build reads; a longer one is no answer at all.
const ANSWER_WIRE_BYTES: usize = 256;

/// The name of an envelope: 16 bytes minted once at the sender, which a receiver deduplicates on.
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

/// One message this machine sent that the far side took: its identifier and the take's moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt {
    id: EnvelopeId,
    at: Timestamp,
}

impl Receipt {
    #[must_use]
    pub const fn id(&self) -> EnvelopeId {
        self.id
    }

    #[must_use]
    pub const fn recorded_at(&self) -> Timestamp {
        self.at
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Message {
    envelope: Envelope,
    body: Vec<u8>,
}

/// Check one body against the cap, naming the cap and the size when it is over.
fn checked_body_len(bytes: usize) -> Result<(), MessageError> {
    if bytes > MAX_BODY_BYTES {
        return Err(MessageError::Body {
            bytes,
            limit: MAX_BODY_BYTES,
        });
    }
    Ok(())
}

impl Message {
    pub fn new(envelope: Envelope, body: impl Into<Vec<u8>>) -> Result<Self, MessageError> {
        let body = body.into();
        checked_body_len(body.len())?;
        Ok(Self { envelope, body })
    }

    #[must_use]
    pub const fn envelope(&self) -> &Envelope {
        &self.envelope
    }

    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub fn encode(&self) -> Result<Vec<u8>, MessageError> {
        wire::encode_message(self)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, MessageError> {
        wire::decode_message(bytes)
    }
}

impl fmt::Debug for Message {
    /// The envelope and the body's length, never the body.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Message")
            .field("id", &self.envelope.id)
            .field("count", &self.envelope.count)
            .field("composed_at", &self.envelope.composed_at)
            .field("body_len", &self.body.len())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Answer {
    Taken,
    /// The identifier is one this machine took before; only the peer can say so.
    AlreadyTaken,
    /// The receiver decided against it: its rights or floor; the class is all the sender is told,
    /// and `retry` says whether asking again later may pass.
    Refused {
        retry: Retry,
    },
    /// The receiving machine's product refused it; the sender drops the message and audits it.
    RefusedByProduct,
    Throttled {
        /// How long until the receiver's window turns or its in-flight budget has room, at least
        /// `MIN_THROTTLE_WAIT`.
        retry_after: Duration,
    },
    /// The frame was not one this build reads; nothing was taken.
    Unreadable,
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
    pub body: Vec<u8>,
    /// How the sender's count moved before this message, when it did not move by one.
    pub gap: Option<Gap>,
}

impl fmt::Debug for Delivery {
    /// The envelope and the body's length, never the body.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Delivery")
            .field("sender", &self.sender)
            .field("envelope", &self.envelope)
            .field("body_len", &self.body.len())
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
    /// The caller could not take it now; nothing is recorded and the crate offers it again.
    NotNow,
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
    /// far side's claim; waiting here for `MESSAGE_RETENTION` drops it, with the sender's entry.
    WaitingForPair,
    Untrusted,
    Throttled {
        /// How long until the receiver's window turns or its in-flight budget has room, at least
        /// `MIN_THROTTLE_WAIT`; a relative wait, counted down to the moment `state` is called.
        retry_after: Duration,
    },
    /// There is something queued and it may be offered now; the receiver may still refuse it.
    Ready,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sweep {
    pub expired: usize,
    pub withdrawn: usize,
}

/// The message layer of one machine, built once per storage root over that root's queues.
pub struct Messages {
    pub(crate) rights: Rights,
    floor: Arc<dyn Floor>,
    moment: Arc<dyn Moment>,
    /// Where an inbound message goes; `None` on a machine that takes none.
    deliveries: Option<Arc<dyn Deliveries>>,
    runtime: Arc<dyn Runtime>,
    store: MessageStore,
    /// The sender's view of each receiver's throttle: when it may offer again.
    throttled: Mutex<BTreeMap<Fingerprint, Timestamp>>,
    /// The receiver's token buckets, one per peer, in memory only.
    windows: Windows,
    /// The bytes this peer holds in flight across every service, shared with the other layers.
    budget: Arc<Budget>,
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
        audit: AuditLog,
        floor: Arc<dyn Floor>,
        moment: Arc<dyn Moment>,
        deliveries: Option<Arc<dyn Deliveries>>,
        runtime: Arc<dyn Runtime>,
        budget: Arc<Budget>,
    ) -> Result<Self, MessageError> {
        Self::open_staged(
            root,
            records,
            audit,
            floor,
            moment,
            deliveries,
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
        deliveries: Option<Arc<dyn Deliveries>>,
        runtime: Arc<dyn Runtime>,
        budget: Arc<Budget>,
        staging: &Staging,
    ) -> Result<Self, MessageError> {
        let store = MessageStore::open_staged(root, staging)?;
        // The sink serves "write to me"; `Rights` is built from the same field, so both agree.
        let rights = Rights::new(
            records,
            audit,
            Supplies {
                write: deliveries.is_some(),
                ..Supplies::NONE
            },
            Arc::clone(&moment),
        );
        Ok(Self {
            rights,
            floor,
            moment,
            deliveries,
            runtime,
            store,
            throttled: Mutex::new(BTreeMap::new()),
            windows: Windows::new(),
            budget,
        })
    }

    pub(crate) fn take_sweep_failures(&self) -> Vec<crate::private::SweepFailure> {
        self.store.take_sweep_failures()
    }

    /// Compose a message for `peer` and queue it. The record is re-read first, so a forgotten,
    /// untrusted or closed peer is refused before anything is written; the queue appends it.
    pub(crate) fn send(&self, peer: &Fingerprint, body: &[u8]) -> Result<Envelope, MessageError> {
        if let Some(why) = self.rights.untrusted(peer)? {
            return Err(why.into());
        }
        checked_body_len(body.len())?;
        let now = self.moment.now();
        self.store.enqueue(peer, now, body)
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

    /// The receipts for `peer`: what this machine sent that the far side took, newest last.
    pub fn receipts(&self, peer: &Fingerprint) -> Result<Vec<Receipt>, MessageError> {
        self.store.receipts(peer)
    }

    /// The identifiers this machine remembers taking from `peer`, oldest first.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn taken(&self, peer: &Fingerprint) -> Result<Vec<EnvelopeId>, MessageError> {
        self.store.taken(peer)
    }

    /// The next queued message for `peer`, body included.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn head(&self, peer: &Fingerprint) -> Result<Option<Message>, MessageError> {
        self.store.head(peer)
    }

    /// Remove one queued message without a receipt, as a refused offer does.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn remove(&self, peer: &Fingerprint, id: &EnvelopeId) -> Result<(), MessageError> {
        self.store.remove(peer, id)
    }

    pub fn state(&self, peer: &Fingerprint) -> Result<QueueState, MessageError> {
        // The gate is read before the queue; "nothing to say" still outranks "not allowed".
        let now = self.moment.now();
        let writing = self.rights.writing(peer)?;
        if self.store.depth(peer)? == 0 {
            return Ok(QueueState::Empty);
        }
        Ok(match writing {
            Writing::Allowed(_) => match self.throttled_until(peer) {
                Some(until) if until > now => QueueState::Throttled {
                    retry_after: until.remaining(now),
                },
                _ => QueueState::Ready,
            },
            Writing::Unbound => QueueState::WaitingForPair,
            Writing::Untrusted => QueueState::Untrusted,
        })
    }

    /// How many messages wait for `peer`, from one read of its queue, without building envelopes.
    pub(crate) fn pending_count(&self, peer: &Fingerprint) -> Result<usize, MessageError> {
        self.store.depth(peer)
    }

    /// Drop what expired and what belongs to a withdrawn peer. Every queue is visited; one that
    /// cannot be swept does not stop the rest, and the first failure is returned.
    pub fn sweep(&self) -> Result<Sweep, MessageError> {
        let mut total = Sweep::default();
        let mut first = self.store.check_stores().err();
        for peer in self.store.peers()? {
            match self.sweep_peer(&peer) {
                Ok(sweep) => {
                    total.expired += sweep.expired;
                    total.withdrawn += sweep.withdrawn;
                }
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
            // state at the moment the offer starts.
            let message = match self.store.head(&peer) {
                Ok(Some(message)) => message,
                Ok(None) => {
                    // Nothing is waiting any more, so the next message may ask for a dial.
                    kept.asked = false;
                    sleep(&*self.runtime, MESSAGE_POLL).await;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let answer = {
                let _round = traffic.round();
                timeout(
                    &*self.runtime,
                    MESSAGE_BUDGET,
                    offer(traffic.connection(), &message),
                )
                .await
                .flatten()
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

    /// Sweep one peer's queue: a withdrawn peer's messages are dropped, and receipts still age out.
    fn sweep_peer(&self, peer: &Fingerprint) -> Result<Sweep, MessageError> {
        let now = self.moment.now();
        let withdrawn = self
            .rights
            .reread(peer)?
            .is_some_and(|record| record.is_withdrawn());
        let mut sweep = Sweep::default();
        if withdrawn {
            sweep.withdrawn = self.store.drop_queue(peer, |dropped| {
                self.note(now, dropped_acts(peer, dropped, DropReason::TrustWithdrawn));
            })?;
        } else {
            sweep.expired = self.store.drop_expired(peer, now, |expired| {
                self.note(now, dropped_acts(peer, expired, DropReason::Expired));
            })?;
        }
        self.store.expire(peer, now)?;
        Ok(sweep)
    }

    /// Write down dropped messages; best effort, and never a reason to keep bodies. The rows are
    /// already sized to fit the log's entry bound.
    fn note(&self, at: Timestamp, acts: impl IntoIterator<Item = Act>) {
        for act in acts {
            let _ = self.rights.audit().append(&Entry { at, act });
        }
    }

    /// Apply one offer's answer to the queue, answering whether the head left it. A queue that
    /// cannot be written is not a queue that lost the message, so that refusal goes to whoever
    /// started the service; a refusal's entry is written before the message leaves, so a crash
    /// repeats it and a log that will not take it keeps the message.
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
            // audits it.
            Some(Answer::Refused { retry }) if retry.possible() => {
                if let Some(wait) = retry.wait()
                    && !wait.is_zero()
                {
                    let until = now.plus(wait.clamp(MIN_THROTTLE_WAIT, MESSAGE_WINDOW));
                    self.throttled().insert(*peer, until);
                }
                return Ok(false);
            }
            Some(Answer::Refused { .. }) => Some(RefusedReason::Rights),
            Some(Answer::RefusedByProduct) => Some(RefusedReason::Product),
            Some(Answer::Unreadable) => Some(RefusedReason::Unreadable),
            // Nothing left the queue: the peer asked this machine to wait, or no answer came.
            Some(Answer::Throttled { retry_after }) => {
                let until = now.plus(retry_after);
                self.throttled().insert(*peer, until);
                return Ok(false);
            }
            None => return Ok(false),
        };
        let left = if let Some(reason) = refusal {
            self.rights.audit().append(&Entry {
                at: now,
                act: refused_act(peer, id, count, reason),
            })?;
            self.store.remove(peer, &id)
        } else {
            self.store.take(peer, &id, now)
        };
        match left {
            Ok(()) => Ok(true),
            Err(MessageError::Busy { .. }) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Answer one offer whose right and floor are already settled; `Ok(None)` is no answer, and the
    /// sender keeps its copy and offers again.
    fn handle(
        &self,
        peer: &Fingerprint,
        message: &Message,
        (pair, right): (Pair, Right),
        now: Timestamp,
    ) -> Result<Option<Answer>, MessageError> {
        // A sink is here exactly when a take is allowed, and never otherwise.
        let deliveries = self
            .deliveries
            .as_ref()
            .expect("an allowed take has a delivery sink");
        // A caller's panic is caught here, never left to unwind through the task.
        let panicked = Cell::new(false);
        let accepted = self.store.accept(peer, message, now, |delivery| {
            stream::caught_option(|| deliveries.deliver(delivery)).unwrap_or_else(|| {
                panicked.set(true);
                Acceptance::NotNow
            })
        });
        if panicked.get() {
            return Err(MessageError::Delivery { peer: *peer });
        }
        match accepted {
            Ok(Outcome::Accepted) => Ok(Some(Answer::Taken)),
            Ok(Outcome::AlreadyTaken) => Ok(Some(Answer::AlreadyTaken)),
            Ok(Outcome::Refused) => {
                self.rights
                    .audit_product_refusal(now, &pair, right.capability(), None)?;
                self.store.note_refused(peer, message.envelope().count())?;
                Ok(Some(Answer::RefusedByProduct))
            }
            // The caller could not keep it, or the queue is busy: no answer.
            Ok(Outcome::Declined | Outcome::Busy) | Err(MessageError::Busy { .. }) => Ok(None),
            // The queue cannot be read or written: a refusal of this machine.
            Err(error) => Err(error),
        }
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
    pub(crate) async fn receive(
        &self,
        peer: Fingerprint,
        send: SendStream,
        mut recv: RecvStream,
        prefix: Vec<u8>,
    ) -> Result<(), MessageError> {
        let now = self.moment.now();
        if let Some(retry_after) =
            self.windows
                .admit(&peer, now, MESSAGE_WINDOW, MAX_OFFERS_PER_WINDOW)
        {
            return reply(&*self.runtime, send, &Answer::Throttled { retry_after }).await;
        }
        let deadline = self.runtime.now() + MESSAGE_BUDGET;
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
                return reply(&*self.runtime, send, &Answer::Unreadable).await;
            }
            Err(stream::FrameFault::Lost | stream::FrameFault::NotReached) => return Ok(()),
        };
        // The right and the floor are settled before the budget, so a peer without "write to me"
        // gets the ordinary refusal whatever the budget holds.
        let allowed = match self.rights.may_take_message(&peer, &*self.floor, now) {
            Ok(Admission::Allowed { pair, right, .. }) => (pair, right),
            Ok(Admission::Refused(refusal)) => {
                return reply(
                    &*self.runtime,
                    send,
                    &Answer::Refused {
                        retry: refusal.retry(),
                    },
                )
                .await;
            }
            Ok(Admission::Unbound) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let Some(_charge) = self.budget.charge(&peer, Direction::Inbound, head.total) else {
            return reply(
                &*self.runtime,
                send,
                &Answer::Throttled {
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
                return reply(&*self.runtime, send, &Answer::Unreadable).await;
            }
            Err(stream::FrameFault::Lost | stream::FrameFault::NotReached) => return Ok(()),
        };
        let Ok(message) = Message::decode(&bytes) else {
            return reply(&*self.runtime, send, &Answer::Unreadable).await;
        };
        drop(bytes);
        if let Some(answer) = self.handle(&peer, &message, allowed, now)? {
            let _ = reply(&*self.runtime, send, &answer).await;
        }
        Ok(())
    }
}

/// Write one answer back, bounded like every other wait this crate makes. Always answers `Ok(())`,
/// so a caller can tail-return the call.
async fn reply(
    runtime: &dyn Runtime,
    send: SendStream,
    answer: &Answer,
) -> Result<(), MessageError> {
    stream::write_reply(runtime, send, &answer.encode(), MESSAGE_BUDGET).await;
    Ok(())
}

/// The rows that record a queue's drop, for the store to append between two holdings of the queue.
fn dropped_acts(peer: &Fingerprint, dropped: &[Envelope], reason: DropReason) -> Vec<Act> {
    let records: Vec<Dropped> = dropped
        .iter()
        .map(|envelope| Dropped {
            count: envelope.count(),
            id: *envelope.id().as_bytes(),
        })
        .collect();
    Act::messages_dropped(*peer, &records, reason)
}

/// The act that records a message a receiver would not take.
fn refused_act(peer: &Fingerprint, id: EnvelopeId, count: u64, reason: RefusedReason) -> Act {
    Act::MessageRefused {
        peer: *peer,
        id: *id.as_bytes(),
        count,
        reason,
    }
}

/// Which refusal names a record `trusted` rejects: `trusted` decides, this only names the reason.
impl From<Untrusted> for MessageError {
    fn from(why: Untrusted) -> Self {
        Self::Refused(why.into())
    }
}

/// Offer one message over `connection` and read the answer; `None` on any failure.
async fn offer(connection: &Connection, message: &Message) -> Option<Answer> {
    let bytes = message.encode().ok()?;
    let (mut send, mut recv) = connection.open_bi().await.ok()?;
    send.write_all(&bytes).await.ok()?;
    send.finish().ok()?;
    let reply = recv.read_to_end(ANSWER_WIRE_BYTES).await.ok()?;
    Answer::decode(&reply).ok()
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
    Audit(AuditError),
    Rights(RightsError),
    /// The bytes are not a frame this layer writes; a frame's refusal is the sender's to mend.
    Frame {
        reason: FramingFault,
    },
    Random,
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
            Self::Busy { .. } | Self::Random => Retry::Now,
            Self::Record(error) => error.retry(),
            Self::Audit(error) => error.retry(),
            Self::Rights(error) => error.retry(),
            Self::RootMissing { .. }
            | Self::Malformed { .. }
            | Self::Missing { .. }
            | Self::TooLarge { .. }
            | Self::Body { .. }
            | Self::Frame { .. } => Retry::Never,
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
            Self::Audit(error) => error.deferrable(),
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
            | Self::Random => false,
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
                write!(f, "the body is {bytes} bytes, more than {limit}")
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
            Self::Audit(error) => write!(f, "the log: {error}"),
            Self::Rights(error) => write!(f, "the decision: {error}"),
            Self::Random => f.write_str("the system's randomness is unavailable"),
        }
    }
}

impl std::error::Error for MessageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Record(error) => Some(error),
            Self::Audit(error) => Some(error),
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
            | Self::Random => None,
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

impl From<AuditError> for MessageError {
    fn from(error: AuditError) -> Self {
        match error {
            AuditError::RootMissing { path } => Self::RootMissing { path },
            AuditError::Unreadable { path, source } | AuditError::Io { path, source } => {
                Self::Io { path, source }
            }
            AuditError::Insecure { path, reason } => Self::Insecure { path, reason },
            other => Self::Audit(other),
        }
    }
}

impl From<RightsError> for MessageError {
    fn from(error: RightsError) -> Self {
        match error {
            RightsError::Record(error) => error.into(),
            RightsError::Audit(error) => error.into(),
            RightsError::Refused(refusal) => Self::Refused(refusal),
            other => Self::Rights(other),
        }
    }
}

impl MessageError {
    /// Whether a person's act can change this: a carried refusal's or malformation's rule. A
    /// permission, read-only, full-disk or wrong-kind I/O fault is a person's to repair, a busy or
    /// temporary one is not, a frame is the sender's to mend, and a missing root, an oversized body,
    /// a panicked delivery and missing randomness are not a person's to repair.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Refused(refusal) => refusal.person_can_help(),
            Self::Record(error) => error.person_can_help(),
            Self::Audit(error) => error.person_can_help(),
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
            | Self::Random
            | Self::RootMissing { .. }
            | Self::Body { .. } => false,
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
