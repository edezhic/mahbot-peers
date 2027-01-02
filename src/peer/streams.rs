//! A peer asks for one bidirectional stream under the right name its product needs, and after the
//! single answer frame both sides exchange raw bytes: no framing, no meaning and nothing durable.
//! The granting machine checks the right, the floor and the product's handler once
//! before the allowed answer leaves, then re-reads the right every `TRUST_POLL`; a withdrawal, an
//! ending, a rebind or a lost pair stops both halves, and a local stop resets the stream. Every
//! read and write is sliced by `STREAM_POLL` so a stop or a withdrawal is noticed within it, and
//! QUIC's flow-control window bounds what a fast writer can hold in memory. At most
//! [`MAX_LIVE_STREAMS`] streams are live per peer per direction: the receiving side refuses above
//! the ceiling and the opening side refuses locally, both with [`StreamError::TooManyStreams`]. A
//! stream is live from admission until its last handle drops, it is stopped, or its connection is
//! lost; EOF and finish do not release it.

mod wire;

pub(crate) use wire::REQUEST_MAGIC;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use quinn::{Connection, Endpoint, ReadError, RecvStream, Runtime, SendStream, VarInt, WriteError};

use crate::beacon::{sleep, timeout};
use crate::identity::{Fingerprint, PeerId};
use crate::peer::MIN_THROTTLE_WAIT;
use crate::peer::access::{Pair, Right, RightName};
use crate::peer::budget::Direction;
use crate::peer::connect::{Connections, REACH_BUDGET, ReachFault, TRUST_POLL, Traffic};
use crate::peer::event;
use crate::peer::forget::{Epoch, Stale};
use crate::peer::moment::Moment;
use crate::peer::record::{RecordError, RecordStore, Timestamp};
use crate::peer::refusal::{Refusal, Step};
use crate::peer::rights::{
    Admission, Floor, Operation, Recheck, Rights, RightsConfig, RightsError, Supplies,
};
use crate::peer::stream;
use crate::peer::window::Windows;
use crate::retry::Retry;

use wire::Answer;

/// How many streams one peer may start on one machine in one [`STREAM_START_WINDOW`].
pub(crate) const MAX_STREAM_STARTS: u32 = 1024;

/// The most live raw streams one peer may hold on one machine in one direction: streams it opened
/// on this machine and streams this machine opened on it are counted separately.
pub const MAX_LIVE_STREAMS: usize = 1024;

/// The window [`MAX_STREAM_STARTS`] is counted over.
pub(crate) const STREAM_START_WINDOW: Duration = Duration::from_secs(60);

/// A delay longer than the window it is measured in would hold a start back longer than the peer's
/// own limit, so a throttle is clamped to this.
pub(crate) const STREAM_THROTTLE_CAP: Duration = STREAM_START_WINDOW;

const _: () = assert!(
    MIN_THROTTLE_WAIT.as_secs() <= STREAM_START_WINDOW.as_secs(),
    "the shortest wait a stream start can name is longer than its window"
);

/// The whole start is bounded by it: the request and the answer share it.
pub(crate) const STREAM_START_BUDGET: Duration = Duration::from_secs(15);

/// How long reaching the pair may take: the record read and the dial share it.
pub const STREAM_BUDGET: Duration = REACH_BUDGET;

/// Slices every read, write and wait, so a stop, an ending or a due recheck is noticed within it.
pub(crate) const STREAM_POLL: Duration = Duration::from_millis(100);

/// The one reset code this layer uses; zero is not ours to send.
pub(crate) const STREAM_STOP_CODE: u32 = 1;

/// The product's handler for a stream a peer opened on this machine. `refuses` is asked per peer
/// and right after the right and the floor and before the stream is allowed; `opened` is
/// called once, after the allowed answer is written, and owns the handle. Every callback runs
/// inline on whatever thread is serving the stream, with no library lock held, may be called
/// concurrently from several threads and must synchronize its own state, and must not block the
/// runtime driving the machine (blocking on the host's own worker thread is fine). A panic in
/// either is caught: in `refuses` it refuses the stream, and in `opened` it stops it.
pub trait StreamHandler: Send + Sync {
    fn refuses(&self, _peer: &Fingerprint, _right: &RightName) -> bool {
        false
    }

    fn opened(&self, stream: Stream);
}

/// One open bidirectional byte stream, as the product holds it. Dropping the handle resets the
/// stream; one reader and one writer may use it at a time.
#[derive(Clone)]
pub struct Stream {
    inner: Arc<StreamInner>,
}

impl fmt::Debug for Stream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stream")
            .field("peer", &self.inner.peer)
            .field("right", &self.inner.right)
            .field("stopped", &self.inner.stopped.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl Stream {
    #[must_use]
    pub fn peer(&self) -> &Fingerprint {
        &self.inner.peer
    }

    #[must_use]
    pub fn right_name(&self) -> &RightName {
        &self.inner.right
    }

    /// Read the next bytes the remote wrote; `Ok(None)` is its clean end. An empty buffer answers
    /// `Ok(Some(0))`. Cancelling the future puts the receive half back, so the stream stays usable.
    pub async fn read(&self, into: &mut [u8]) -> Result<Option<usize>, StreamError> {
        self.inner.read(into).await
    }

    /// Write every byte in order; QUIC's flow-control window is the backpressure. Cancelling the
    /// future puts the send half back without finishing it.
    pub async fn write_all(&self, bytes: &[u8]) -> Result<(), StreamError> {
        self.inner.write_all(bytes).await
    }

    /// End this side's writing cleanly; the remote's `read` then answers `Ok(None)`. A write in
    /// flight answers [`StreamError::Busy`].
    pub fn finish(&self) -> Result<(), StreamError> {
        self.inner.finish()
    }

    /// Reset both halves and mark the stream stopped; idempotent.
    pub fn stop(&self) {
        self.inner.end_with(StreamError::Closed);
    }
}

/// Why a stream could not be opened or stopped working.
#[derive(Debug)]
#[non_exhaustive]
pub enum StreamError {
    Refused(Refusal),
    RefusedByPeer {
        step: Step,
        retry: Retry,
    },
    /// The far machine's product refused the stream; a person cannot mend it.
    RefusedByProduct,
    NotReached,
    Lost,
    Stopped,
    RightWithdrawn {
        at: Timestamp,
    },
    RightEnded {
        at: Timestamp,
    },
    Rebound,
    PairGone,
    Closed,
    Busy,
    TooManyStarts {
        retry_after: Duration,
    },
    /// This peer already holds the live-stream ceiling in this direction.
    TooManyStreams {
        limit: usize,
    },
    Unauthorised {
        retry: Retry,
    },
    Malformed,
    Record(RecordError),
    Rights(RightsError),
}

impl StreamError {
    /// The rule is [`RecordError::deferrable`]'s; a retryable refusal may pass, and every decision
    /// this layer makes itself is not deferrable.
    #[must_use]
    pub(crate) fn deferrable(&self) -> bool {
        match self {
            Self::Record(error) => error.deferrable(),
            Self::Rights(error) => error.deferrable(),
            Self::Refused(refusal) => refusal.retry().possible(),
            _ => false,
        }
    }

    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::Refused(refusal) => refusal.retry(),
            Self::Record(error) => error.retry(),
            Self::Rights(error) => error.retry(),
            Self::RefusedByPeer { retry, .. } | Self::Unauthorised { retry } => *retry,
            Self::NotReached | Self::Lost | Self::Busy => Retry::Now,
            Self::TooManyStarts { retry_after } => Retry::After(*retry_after),
            Self::TooManyStreams { .. } => Retry::Later,
            Self::RefusedByProduct
            | Self::Stopped
            | Self::RightWithdrawn { .. }
            | Self::RightEnded { .. }
            | Self::Rebound
            | Self::PairGone
            | Self::Closed
            | Self::Malformed => Retry::Never,
        }
    }

    /// Whether a person's act can change this.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Refused(refusal) => refusal.person_can_help(),
            Self::RefusedByPeer { step, .. } => step.person_can_help(),
            Self::RightWithdrawn { .. }
            | Self::RightEnded { .. }
            | Self::Rebound
            | Self::PairGone
            | Self::Unauthorised { .. } => true,
            Self::Record(error) => error.person_can_help(),
            Self::Rights(error) => error.person_can_help(),
            Self::NotReached
            | Self::Lost
            | Self::Stopped
            | Self::Closed
            | Self::Busy
            | Self::TooManyStarts { .. }
            | Self::TooManyStreams { .. }
            | Self::Malformed
            | Self::RefusedByProduct => false,
        }
    }
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => refusal.fmt(f),
            Self::RefusedByPeer { step, .. } => write!(f, "the peer refused the stream at {step}"),
            Self::RefusedByProduct => f.write_str("the other machine's product refused the stream"),
            Self::NotReached => f.write_str("the stream could not reach the peer"),
            Self::Lost => f.write_str("the stream's connection was lost"),
            Self::Stopped => f.write_str("the stream was stopped"),
            Self::RightWithdrawn { at } => write!(
                f,
                "the right was withdrawn at {} and the stream ended",
                at.unix_seconds()
            ),
            Self::RightEnded { at } => write!(
                f,
                "the right ended at {} and the stream ended",
                at.unix_seconds()
            ),
            Self::Rebound => f.write_str("the pair was rebound and the stream ended"),
            Self::PairGone => f.write_str("the pair no longer exists and the stream ended"),
            Self::Closed => f.write_str("the stream is closed"),
            Self::Busy => f.write_str("the stream already has a reader or a writer"),
            Self::TooManyStarts { retry_after } => {
                write!(f, "too many streams started; try again in {retry_after:?}")
            }
            Self::TooManyStreams { limit } => {
                write!(f, "this peer already holds {limit} live streams")
            }
            Self::Unauthorised { .. } => f.write_str("the stream could not be authorised"),
            Self::Malformed => f.write_str("the stream's frame is not one this build reads"),
            Self::Record(error) => error.fmt(f),
            Self::Rights(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for StreamError {}

impl From<RecordError> for StreamError {
    fn from(error: RecordError) -> Self {
        Self::Record(error)
    }
}

/// A copy of `error`'s cause, for an ending that more than one reader or writer observes. Only
/// the cloneable causes are ever stored as an ending; the file-backed ones answer as unauthorised.
fn repeated(error: &StreamError) -> StreamError {
    match error {
        StreamError::Refused(refusal) => StreamError::Refused(refusal.clone()),
        StreamError::RefusedByPeer { step, retry } => StreamError::RefusedByPeer {
            step: *step,
            retry: *retry,
        },
        StreamError::RefusedByProduct => StreamError::RefusedByProduct,
        StreamError::NotReached => StreamError::NotReached,
        StreamError::Lost => StreamError::Lost,
        StreamError::Stopped => StreamError::Stopped,
        StreamError::RightWithdrawn { at } => StreamError::RightWithdrawn { at: *at },
        StreamError::RightEnded { at } => StreamError::RightEnded { at: *at },
        StreamError::Rebound => StreamError::Rebound,
        StreamError::PairGone => StreamError::PairGone,
        StreamError::Closed => StreamError::Closed,
        StreamError::Busy => StreamError::Busy,
        StreamError::TooManyStarts { retry_after } => StreamError::TooManyStarts {
            retry_after: *retry_after,
        },
        StreamError::TooManyStreams { limit } => StreamError::TooManyStreams { limit: *limit },
        StreamError::Unauthorised { retry } => StreamError::Unauthorised { retry: *retry },
        StreamError::Malformed => StreamError::Malformed,
        StreamError::Record(error) => StreamError::Unauthorised {
            retry: error.retry(),
        },
        StreamError::Rights(error) => StreamError::Unauthorised {
            retry: error.retry(),
        },
    }
}

/// The live streams and the places reserved while an open is being decided. A place is reserved
/// under the same lock that counts live streams, so concurrent opens cannot pass the ceiling.
#[derive(Default)]
struct LiveTable {
    next: u64,
    live: BTreeMap<u64, (PeerId, Direction)>,
    /// Each pending place by its own id: a stale reservation releases only the place it took, so
    /// it cannot decrement a fresh pair's place after a forget.
    pending: BTreeMap<u64, (PeerId, Direction)>,
}

impl LiveTable {
    fn at_ceiling(&self, peer: PeerId, direction: Direction) -> bool {
        let live = self
            .live
            .values()
            .filter(|(held, way)| *held == peer && *way == direction)
            .count();
        let pending = self
            .pending
            .values()
            .filter(|(held, way)| *held == peer && *way == direction)
            .count();
        live + pending >= MAX_LIVE_STREAMS
    }

    fn reserve(&mut self, peer: PeerId, direction: Direction) -> Option<u64> {
        if self.at_ceiling(peer, direction) {
            return None;
        }
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        self.pending.insert(id, (peer, direction));
        Some(id)
    }

    fn release_pending(&mut self, id: u64) {
        self.pending.remove(&id);
    }

    fn insert(&mut self, key: (PeerId, Direction)) -> u64 {
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        self.live.insert(id, key);
        id
    }

    fn commit(&mut self, reservation: u64, key: (PeerId, Direction)) -> u64 {
        self.release_pending(reservation);
        self.insert(key)
    }

    fn seed(&mut self, peer: PeerId, direction: Direction) -> bool {
        if self.at_ceiling(peer, direction) {
            return false;
        }
        self.insert((peer, direction));
        true
    }

    fn release(&mut self, id: u64) {
        self.live.remove(&id);
    }

    fn clear(&mut self) {
        self.live.clear();
        self.pending.clear();
    }
}

/// A reserved place for one live stream, given back unless committed.
struct Reservation {
    live: Arc<Mutex<LiveTable>>,
    id: u64,
    key: (PeerId, Direction),
    armed: bool,
    epoch: Epoch,
}

impl Reservation {
    /// Turn the place into a live slot; `None` when a forget overtook the reservation, so no slot
    /// is re-inserted after the forget cleared the table.
    fn commit(mut self) -> Option<LiveSlot> {
        let mut table = self.live.lock().expect("the live streams are not poisoned");
        self.armed = false;
        if self.epoch.stale() {
            table.release_pending(self.id);
            return None;
        }
        let id = table.commit(self.id, self.key);
        Some(LiveSlot {
            live: Arc::clone(&self.live),
            id,
            released: AtomicBool::new(false),
        })
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.armed {
            self.live
                .lock()
                .expect("the live streams are not poisoned")
                .release_pending(self.id);
        }
    }
}

/// One live stream's place, released when the stream stops or its last handle drops.
struct LiveSlot {
    live: Arc<Mutex<LiveTable>>,
    id: u64,
    released: AtomicBool,
}

impl LiveSlot {
    fn release(&self) {
        if !self.released.swap(true, Ordering::SeqCst) {
            self.live
                .lock()
                .expect("the live streams are not poisoned")
                .release(self.id);
        }
    }
}

impl Drop for LiveSlot {
    fn drop(&mut self) {
        self.release();
    }
}

/// The byte-stream layer of one machine: the right, the live-stream ceiling and the window that
/// gate opens, and the handler that receives an opened stream.
pub(crate) struct Streams {
    pub(crate) rights: Rights,
    floor: Arc<dyn Floor>,
    moment: Arc<dyn Moment>,
    handler: Option<Arc<dyn StreamHandler>>,
    runtime: Arc<dyn Runtime>,
    windows: Windows,
    live: Arc<Mutex<LiveTable>>,
}

impl fmt::Debug for Streams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Streams")
            .field("handler", &self.handler.is_some())
            .finish_non_exhaustive()
    }
}

impl Streams {
    /// Build the layer over the records; a supplied handler serves the stream operation, and
    /// without one every open is refused at the floor step as unsupplied.
    pub(crate) fn open(
        records: RecordStore,
        floor: Arc<dyn Floor>,
        moment: Arc<dyn Moment>,
        handler: Option<Arc<dyn StreamHandler>>,
        config: RightsConfig,
        runtime: Arc<dyn Runtime>,
    ) -> Self {
        let supplies = Supplies::streams(handler.is_some());
        Self {
            rights: Rights::new(records, supplies, config, Arc::clone(&moment)),
            floor,
            moment,
            handler,
            runtime,
            windows: Windows::new(),
            live: Arc::new(Mutex::new(LiveTable::default())),
        }
    }

    /// Drop this peer's live streams, pending reservations and open window; answers whether any
    /// existed. A live stream itself ends when its connection closes.
    pub(crate) fn forget(&self, peer: &PeerId) -> bool {
        let mut found = self.windows.forget(peer);
        let mut table = self.live.lock().expect("the live streams are not poisoned");
        let live = table.live.len();
        table.live.retain(|_, (held, _)| held != peer);
        if table.live.len() != live {
            found = true;
        }
        let pending = table.pending.len();
        table.pending.retain(|_, (held, _)| held != peer);
        if table.pending.len() != pending {
            found = true;
        }
        found
    }

    fn reserve(&self, direction: Direction, epoch: &Epoch) -> Result<Option<Reservation>, Stale> {
        let mut table = self.live.lock().expect("the live streams are not poisoned");
        if epoch.stale() {
            return Err(Stale);
        }
        let peer = *epoch.peer();
        let Some(id) = table.reserve(peer, direction) else {
            return Ok(None);
        };
        Ok(Some(Reservation {
            live: Arc::clone(&self.live),
            id,
            key: (peer, direction),
            armed: true,
            epoch: epoch.clone(),
        }))
    }

    fn seed(&self, peer: PeerId, direction: Direction) -> bool {
        self.live
            .lock()
            .expect("the live streams are not poisoned")
            .seed(peer, direction)
    }

    /// Fill one live stream one peer opened on this machine; the ceiling witness uses it to reach
    /// the bound.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn seed_inbound_stream(&self, peer: PeerId) -> bool {
        self.seed(peer, Direction::Inbound)
    }

    /// Fill one live stream this machine opened on a peer; the ceiling witness uses it to reach
    /// the bound.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn seed_outbound_stream(&self, peer: PeerId) -> bool {
        self.seed(peer, Direction::Outbound)
    }

    /// Forget every live stream and pending reservation; the ceiling witness uses it to reset
    /// between directions.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn clear_live_streams(&self) {
        self.live
            .lock()
            .expect("the live streams are not poisoned")
            .clear();
    }

    /// Open one stream to `peer` under the right the product mapped to opening a byte stream,
    /// answering the handle this machine drives.
    pub(crate) async fn start(
        &self,
        connections: &Arc<Connections>,
        endpoint: &Endpoint,
        peer: &Fingerprint,
    ) -> Result<Stream, StreamError> {
        let epoch = self.rights.epoch(peer);
        let Some(right) = self.rights.right_for(Operation::OpenStream).cloned() else {
            return Err(StreamError::Refused(Refusal::Unmapped {
                operation: Operation::OpenStream,
            }));
        };
        let reservation = match self.reserve(Direction::Outbound, &epoch) {
            Ok(Some(reservation)) => reservation,
            Ok(None) => {
                return Err(StreamError::TooManyStreams {
                    limit: MAX_LIVE_STREAMS,
                });
            }
            Err(Stale) => return Err(StreamError::Refused(Refusal::NotPaired)),
        };
        let now = self.runtime.now();
        let (traffic, _) = connections
            .reach_vouched(endpoint, now, &epoch)
            .await
            .map_err(|fault| match fault {
                ReachFault::Unusable(error) => error.into(),
                ReachFault::Refused(refusal) => StreamError::Refused(refusal),
                ReachFault::NotReached => StreamError::NotReached,
            })?;
        if epoch.stale() {
            return Err(StreamError::Refused(Refusal::NotPaired));
        }
        let _round = traffic.round();
        let connection = traffic.connection().clone();
        let runtime = Arc::clone(&self.runtime);
        let start = runtime.now() + STREAM_START_BUDGET;
        let left = || start.saturating_duration_since(runtime.now());
        let Some(Ok((mut send, mut recv))) = timeout(&*runtime, left(), connection.open_bi()).await
        else {
            return Err(StreamError::NotReached);
        };
        let request = wire::encode_request(&right);
        let answer = if stream::write_whole(&*runtime, &mut send, &request, left()).await {
            match stream::read_frame(
                &*runtime,
                &mut recv,
                wire::ANSWER_MAGIC,
                wire::FRAME_CAP,
                Vec::new(),
                start,
            )
            .await
            {
                Ok(frame) => wire::decode_answer(&frame).ok_or(StreamError::Malformed),
                Err(stream::FrameFault::Malformed) => Err(StreamError::Malformed),
                Err(stream::FrameFault::Lost) => Err(StreamError::Lost),
                Err(stream::FrameFault::NotReached) => Err(StreamError::NotReached),
            }
        } else {
            Err(StreamError::NotReached)
        };
        let error = if epoch.stale() {
            StreamError::Refused(Refusal::NotPaired)
        } else {
            match answer {
                Ok(Answer::Allowed) => {
                    let Some(slot) = reservation.commit() else {
                        stream::abandon(send, recv, STREAM_STOP_CODE);
                        return Err(StreamError::Refused(Refusal::NotPaired));
                    };
                    traffic.took();
                    let inner = Arc::new(StreamInner::new(
                        *peer,
                        right,
                        Arc::clone(&self.runtime),
                        Arc::clone(&self.moment),
                        None,
                        slot,
                        connection.clone(),
                        send,
                        recv,
                    ));
                    self.watch(&inner);
                    return Ok(Stream { inner });
                }
                Ok(Answer::TooManyStreams) => StreamError::TooManyStreams {
                    limit: MAX_LIVE_STREAMS,
                },
                Ok(Answer::Refused { step, retry }) => StreamError::RefusedByPeer { step, retry },
                Ok(Answer::RefusedByProduct) => StreamError::RefusedByProduct,
                Ok(Answer::SlowDown { retry_after }) => StreamError::TooManyStarts { retry_after },
                Ok(Answer::Malformed) => StreamError::Malformed,
                Ok(Answer::Unauthorised { retry }) => StreamError::Unauthorised { retry },
                Err(error) => error,
            }
        };
        stream::abandoned(send, recv, STREAM_STOP_CODE, error)
    }

    /// Serve one request a peer opened on this machine; the handler owns the stream that follows.
    pub(crate) async fn receive(
        &self,
        epoch: Epoch,
        traffic: Traffic,
        mut send: SendStream,
        mut recv: RecvStream,
        prefix: Vec<u8>,
    ) -> Result<(), StreamError> {
        let deadline = self.runtime.now() + STREAM_START_BUDGET;
        let Some(frame) = self
            .admit_frame(&epoch, deadline, prefix, &mut send, &mut recv)
            .await?
        else {
            return Ok(());
        };
        let Some((pair, right, requested, slot)) = self
            .answer_open(&epoch, deadline, frame, &mut send, &mut recv)
            .await?
        else {
            return Ok(());
        };
        self.take_stream(Serving {
            traffic,
            pair,
            right,
            requested,
            slot,
            send,
            recv,
            epoch: &epoch,
        });
        Ok(())
    }

    /// Read one open's frame, or answer and end the stream. `None` means the stream is done.
    async fn admit_frame(
        &self,
        epoch: &Epoch,
        deadline: Instant,
        prefix: Vec<u8>,
        send: &mut SendStream,
        recv: &mut RecvStream,
    ) -> Result<Option<Vec<u8>>, StreamError> {
        let now = self.moment.now();
        let left = || deadline.saturating_duration_since(self.runtime.now());
        let Ok(admitted) = self
            .windows
            .admit(now, STREAM_START_WINDOW, MAX_STREAM_STARTS, epoch)
        else {
            stop_open(send, recv);
            return Ok(None);
        };
        if let Some(retry_after) = admitted {
            if epoch.stale() {
                stop_open(send, recv);
                return Ok(None);
            }
            refuse(
                &*self.runtime,
                send,
                recv,
                &Answer::SlowDown { retry_after },
                left(),
            )
            .await;
            return Ok(None);
        }
        let frame = match stream::read_frame(
            &*self.runtime,
            recv,
            wire::REQUEST_MAGIC,
            wire::REQUEST_CAP,
            prefix,
            deadline,
        )
        .await
        {
            Ok(frame) => frame,
            Err(stream::FrameFault::Malformed) => {
                if epoch.stale() {
                    stop_open(send, recv);
                } else {
                    refuse(&*self.runtime, send, recv, &Answer::Malformed, left()).await;
                }
                return Ok(None);
            }
            Err(stream::FrameFault::Lost | stream::FrameFault::NotReached) => {
                stop_open(send, recv);
                return Ok(None);
            }
        };
        if epoch.stale() {
            stop_open(send, recv);
            return Ok(None);
        }
        Ok(Some(frame))
    }

    /// Decide one open, answer it and return everything the stream handler needs; `None` means the
    /// stream was answered or a forget overtook it and nothing runs.
    async fn answer_open(
        &self,
        epoch: &Epoch,
        deadline: Instant,
        frame: Vec<u8>,
        send: &mut SendStream,
        recv: &mut RecvStream,
    ) -> Result<Option<(Pair, Right, RightName, LiveSlot)>, StreamError> {
        let left = || deadline.saturating_duration_since(self.runtime.now());
        let Some(requested) = wire::decode_request(&frame) else {
            refuse(&*self.runtime, send, recv, &Answer::Malformed, left()).await;
            return Ok(None);
        };
        let (pair, right, slot) = match self.decide(&requested, epoch) {
            Opened::Allowed { pair, right, slot } => (pair, right, slot),
            Opened::Forgotten => {
                stop_open(send, recv);
                return Ok(None);
            }
            Opened::Answer(_) | Opened::Failed(_) if epoch.stale() => {
                stop_open(send, recv);
                return Ok(None);
            }
            Opened::Answer(answer) => {
                refuse(&*self.runtime, send, recv, &answer, left()).await;
                return Ok(None);
            }
            Opened::Failed(error) => {
                refuse(
                    &*self.runtime,
                    send,
                    recv,
                    &Answer::Unauthorised {
                        retry: error.retry(),
                    },
                    left(),
                )
                .await;
                return Err(error);
            }
        };
        if epoch.stale() {
            stop_open(send, recv);
            return Ok(None);
        }
        let allowed = wire::encode_answer(&Answer::Allowed);
        if !stream::write_whole(&*self.runtime, send, &allowed, left()).await {
            stop_open(send, recv);
            return Ok(None);
        }
        if epoch.stale() {
            stop_open(send, recv);
            return Ok(None);
        }
        Ok(Some((pair, right, requested, slot)))
    }

    /// Hand one allowed stream to the product handler and emit the opened event.
    fn take_stream(&self, serving: Serving<'_>) {
        let Serving {
            traffic,
            pair,
            right,
            requested,
            slot,
            send,
            recv,
            epoch,
        } = serving;
        let peer = *epoch.peer();
        traffic.took();
        let guard = StreamGuard {
            rights: self.rights.clone(),
            pair: pair.clone(),
            right: requested.clone(),
            checked: Mutex::new(self.runtime.now()),
        };
        let inner = Arc::new(StreamInner::new(
            peer,
            requested,
            Arc::clone(&self.runtime),
            Arc::clone(&self.moment),
            Some(guard),
            slot,
            traffic.connection().clone(),
            send,
            recv,
        ));
        self.watch(&inner);
        let stream = Stream { inner };
        let guard_handle = stream.clone();
        let handler = self
            .handler
            .as_ref()
            .expect("a stream handler gates admission");
        // A forget that overtook this open refuses to call the product handler at all.
        let Some(opened) = epoch.call(|| stream::caught_option(|| handler.opened(stream))) else {
            guard_handle.stop();
            return;
        };
        // A handler that panics may not hold its stream, so it is stopped here; the event names
        // only a stream the handler actually took.
        if opened.is_none() || epoch.stale() {
            guard_handle.stop();
        } else {
            event::stream_opened(&pair, &right);
        }
    }

    /// Decide one open, carrying the allowed right to be emitted once the handler takes the
    /// stream.
    fn decide(&self, requested: &RightName, epoch: &Epoch) -> Opened {
        let peer = epoch.peer();
        let now = self.moment.now();
        let (pair, right) = match self
            .rights
            .may_open_stream(epoch, requested, &*self.floor, now)
        {
            Ok(Admission::Allowed { pair, right, .. }) => (pair, right),
            Ok(Admission::Stale) => return Opened::Forgotten,
            Ok(Admission::Unbound) => {
                if epoch.stale() {
                    return Opened::Forgotten;
                }
                return Opened::Answer(Answer::Refused {
                    step: Step::Authenticate,
                    retry: Retry::Later,
                });
            }
            Ok(Admission::Refused(refusal)) => {
                if epoch.stale() {
                    return Opened::Forgotten;
                }
                return Opened::Answer(Answer::Refused {
                    step: refusal.wire_step(),
                    retry: refusal.retry(),
                });
            }
            Err(error) if epoch.stale() => {
                drop(error);
                return Opened::Forgotten;
            }
            Err(error) => return Opened::Failed(StreamError::Rights(error)),
        };
        let reservation = match self.reserve(Direction::Inbound, epoch) {
            Ok(Some(reservation)) => reservation,
            Ok(None) => {
                if epoch.stale() {
                    return Opened::Forgotten;
                }
                return Opened::Answer(Answer::TooManyStreams);
            }
            Err(Stale) => return Opened::Forgotten,
        };
        let Some(refuses) = epoch.call(|| self.refuses(peer, requested)) else {
            return Opened::Forgotten;
        };
        if epoch.stale() {
            return Opened::Forgotten;
        }
        if refuses {
            event::refused(
                &pair,
                Some(requested),
                Operation::OpenStream,
                &Refusal::Product,
                None,
            );
            return Opened::Answer(Answer::RefusedByProduct);
        }
        let Some(slot) = reservation.commit() else {
            return Opened::Forgotten;
        };
        Opened::Allowed { pair, right, slot }
    }

    /// Re-read the served stream's right and watch its connection every `STREAM_POLL` until the
    /// stream ends or is dropped.
    fn watch(&self, inner: &Arc<StreamInner>) {
        let weak = Arc::downgrade(inner);
        let runtime = Arc::clone(&self.runtime);
        self.runtime.spawn(Box::pin(async move {
            loop {
                sleep(&*runtime, STREAM_POLL).await;
                let Some(inner) = weak.upgrade() else {
                    break;
                };
                if inner.stopped.load(Ordering::SeqCst) {
                    break;
                }
                if let Err(reason) = inner.due() {
                    inner.end_with(reason);
                    break;
                }
            }
        }));
    }
}

/// One allowed open on its way to the product handler.
struct Serving<'a> {
    traffic: Traffic,
    pair: Pair,
    right: Right,
    requested: RightName,
    slot: LiveSlot,
    send: SendStream,
    recv: RecvStream,
    epoch: &'a Epoch,
}

/// What deciding one open answered, before the answer leaves or the handler is called.
enum Opened {
    Allowed {
        pair: Pair,
        right: Right,
        slot: LiveSlot,
    },
    /// A forget overtook the open: answer nothing and abandon the stream.
    Forgotten,
    Answer(Answer),
    Failed(StreamError),
}

impl Streams {
    fn refuses(&self, peer: &Fingerprint, right: &RightName) -> bool {
        let Some(handler) = &self.handler else {
            return false;
        };
        stream::caught(|| handler.refuses(peer, right), true)
    }
}

/// The far side's right, re-read while its stream is live.
struct StreamGuard {
    rights: Rights,
    pair: Pair,
    right: RightName,
    checked: Mutex<Instant>,
}

/// Re-read the right when a `TRUST_POLL` has passed since the last read.
fn recheck_due(
    guard: &StreamGuard,
    runtime_now: Instant,
    moment_now: Timestamp,
) -> Result<(), StreamError> {
    {
        let mut checked = guard
            .checked
            .lock()
            .expect("a stream's check time is not poisoned");
        if runtime_now.saturating_duration_since(*checked) < TRUST_POLL {
            return Ok(());
        }
        *checked = runtime_now;
    }
    match guard
        .rights
        .recheck(guard.pair.peer(), &guard.pair, &guard.right, moment_now)
    {
        Ok(Recheck::Holds) => Ok(()),
        Ok(Recheck::Withdrawn { at }) => Err(StreamError::RightWithdrawn { at }),
        Ok(Recheck::Ended { at }) => Err(StreamError::RightEnded { at }),
        Ok(Recheck::Rebound) => Err(StreamError::Rebound),
        Ok(Recheck::Gone) => Err(StreamError::PairGone),
        Err(error) if error.deferrable() => Ok(()),
        Err(error) => Err(StreamError::Unauthorised {
            retry: error.retry(),
        }),
    }
}

struct StreamInner {
    peer: Fingerprint,
    right: RightName,
    runtime: Arc<dyn Runtime>,
    moment: Arc<dyn Moment>,
    guard: Option<StreamGuard>,
    live: LiveSlot,
    connection: Connection,
    send: Mutex<Option<SendStream>>,
    recv: Mutex<Option<RecvStream>>,
    reading: AtomicBool,
    writing: AtomicBool,
    stopped: AtomicBool,
    ended: Mutex<Option<StreamError>>,
}

impl StreamInner {
    #[expect(
        clippy::too_many_arguments,
        reason = "one field per stream part, named at the two call sites that build a stream"
    )]
    fn new(
        peer: Fingerprint,
        right: RightName,
        runtime: Arc<dyn Runtime>,
        moment: Arc<dyn Moment>,
        guard: Option<StreamGuard>,
        live: LiveSlot,
        connection: Connection,
        send: SendStream,
        recv: RecvStream,
    ) -> Self {
        Self {
            peer,
            right,
            runtime,
            moment,
            guard,
            live,
            connection,
            send: Mutex::new(Some(send)),
            recv: Mutex::new(Some(recv)),
            reading: AtomicBool::new(false),
            writing: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            ended: Mutex::new(None),
        }
    }

    /// Watch the connection and re-read the right when a `TRUST_POLL` has passed; a caller-side
    /// stream has no guard.
    fn due(&self) -> Result<(), StreamError> {
        if self.connection.close_reason().is_some() {
            return Err(StreamError::Lost);
        }
        match &self.guard {
            Some(guard) => recheck_due(guard, self.runtime.now(), self.moment.now()),
            None => Ok(()),
        }
    }

    /// Record `reason` as the ending unless one already stands, and return the ending that now
    /// applies: the first ending wins.
    fn end(&self, reason: StreamError) -> StreamError {
        self.end_with(reason);
        self.ended_error().expect("an ending is recorded")
    }

    fn ended_error(&self) -> Option<StreamError> {
        self.ended
            .lock()
            .expect("a stream's end is not poisoned")
            .as_ref()
            .map(repeated)
    }

    fn stopped_error(&self) -> StreamError {
        self.ended_error().unwrap_or(StreamError::Stopped)
    }

    fn end_with(&self, reason: StreamError) {
        {
            let mut ended = self.ended.lock().expect("a stream's end is not poisoned");
            if ended.is_none() {
                *ended = Some(reason);
            }
        }
        self.stopped.store(true, Ordering::SeqCst);
        self.live.release();
        if let Some(mut send) = self
            .send
            .lock()
            .expect("a stream's send half is not poisoned")
            .take()
        {
            let _ = send.reset(VarInt::from_u32(STREAM_STOP_CODE));
        }
        if let Some(mut recv) = self
            .recv
            .lock()
            .expect("a stream's receive half is not poisoned")
            .take()
        {
            let _ = recv.stop(VarInt::from_u32(STREAM_STOP_CODE));
        }
    }

    fn store_recv(&self, mut recv: RecvStream) -> Result<(), StreamError> {
        let mut slot = self
            .recv
            .lock()
            .expect("a stream's receive half is not poisoned");
        if self.stopped.load(Ordering::SeqCst) {
            drop(slot);
            let _ = recv.stop(VarInt::from_u32(STREAM_STOP_CODE));
            return Err(self.stopped_error());
        }
        *slot = Some(recv);
        Ok(())
    }

    fn store_send(&self, mut send: SendStream) -> Result<(), StreamError> {
        let mut slot = self
            .send
            .lock()
            .expect("a stream's send half is not poisoned");
        if self.stopped.load(Ordering::SeqCst) {
            drop(slot);
            let _ = send.reset(VarInt::from_u32(STREAM_STOP_CODE));
            return Err(self.stopped_error());
        }
        *slot = Some(send);
        Ok(())
    }

    async fn read(&self, into: &mut [u8]) -> Result<Option<usize>, StreamError> {
        if into.is_empty() {
            return Ok(Some(0));
        }
        if self.stopped.load(Ordering::SeqCst) {
            return Err(self.stopped_error());
        }
        let _reading = Claim::take(&self.reading).ok_or(StreamError::Busy)?;
        let recv = {
            let mut slot = self
                .recv
                .lock()
                .expect("a stream's receive half is not poisoned");
            match slot.take() {
                Some(recv) => recv,
                None if self.stopped.load(Ordering::SeqCst) => return Err(self.stopped_error()),
                None => return Err(StreamError::Busy),
            }
        };
        let mut half = RecvHalf {
            inner: self,
            recv: Some(recv),
        };
        loop {
            if self.stopped.load(Ordering::SeqCst) {
                let error = self.stopped_error();
                half.stop();
                return Err(error);
            }
            if let Err(reason) = self.due() {
                half.stop();
                // A due recheck reports its own reason, even when an ending already stands.
                let error = repeated(&reason);
                self.end_with(reason);
                return Err(error);
            }
            match timeout(&*self.runtime, STREAM_POLL, half.recv_mut().read(into)).await {
                Some(Ok(read)) => {
                    if let Some(recv) = half.take() {
                        self.store_recv(recv)?;
                    }
                    return Ok(read);
                }
                Some(Err(error)) => {
                    half.stop();
                    let reason = match error {
                        ReadError::Reset(code) if code == VarInt::from_u32(STREAM_STOP_CODE) => {
                            StreamError::Stopped
                        }
                        _ => StreamError::Lost,
                    };
                    return Err(self.end(reason));
                }
                None => {}
            }
        }
    }

    async fn write_all(&self, bytes: &[u8]) -> Result<(), StreamError> {
        if bytes.is_empty() {
            return Ok(());
        }
        if self.stopped.load(Ordering::SeqCst) {
            return Err(self.stopped_error());
        }
        let _writing = Claim::take(&self.writing).ok_or(StreamError::Busy)?;
        let send = {
            let mut slot = self
                .send
                .lock()
                .expect("a stream's send half is not poisoned");
            match slot.take() {
                Some(send) => send,
                None if self.stopped.load(Ordering::SeqCst) => return Err(self.stopped_error()),
                None => return Err(StreamError::Closed),
            }
        };
        let mut half = SendHalf {
            inner: self,
            send: Some(send),
        };
        let mut offset = 0;
        while offset < bytes.len() {
            if self.stopped.load(Ordering::SeqCst) {
                let error = self.stopped_error();
                half.reset();
                return Err(error);
            }
            if let Err(reason) = self.due() {
                half.reset();
                // A due recheck reports its own reason, even when an ending already stands.
                let error = repeated(&reason);
                self.end_with(reason);
                return Err(error);
            }
            match timeout(
                &*self.runtime,
                STREAM_POLL,
                half.send_mut().write(&bytes[offset..]),
            )
            .await
            {
                Some(Ok(0)) => {
                    half.reset();
                    return Err(self.end(StreamError::Lost));
                }
                Some(Ok(n)) => offset += n,
                Some(Err(error)) => {
                    half.reset();
                    return Err(match error {
                        WriteError::ClosedStream => {
                            self.ended_error().unwrap_or(StreamError::Closed)
                        }
                        WriteError::Stopped(_) => self.end(StreamError::Stopped),
                        _ => self.end(StreamError::Lost),
                    });
                }
                None => {}
            }
        }
        if let Some(send) = half.take() {
            self.store_send(send)?;
        }
        Ok(())
    }

    fn finish(&self) -> Result<(), StreamError> {
        if let Some(error) = self.ended_error() {
            return Err(error);
        }
        let _writing = Claim::take(&self.writing).ok_or(StreamError::Busy)?;
        let taken = {
            let mut slot = self
                .send
                .lock()
                .expect("a stream's send half is not poisoned");
            slot.take()
        };
        let Some(mut send) = taken else {
            return self.ended_error().map_or(Ok(()), Err);
        };
        match send.finish() {
            Ok(()) => Ok(()),
            Err(_) => Err(self.ended_error().unwrap_or(StreamError::Closed)),
        }
    }
}

/// A receive half taken out of its slot; dropping it puts the half back, so cancelling a read
/// leaves the stream usable rather than losing the half.
struct RecvHalf<'a> {
    inner: &'a StreamInner,
    recv: Option<RecvStream>,
}

impl RecvHalf<'_> {
    fn take(&mut self) -> Option<RecvStream> {
        self.recv.take()
    }

    fn recv_mut(&mut self) -> &mut RecvStream {
        self.recv.as_mut().expect("a read guard holds its half")
    }

    fn stop(&mut self) {
        if let Some(mut recv) = self.take() {
            let _ = recv.stop(VarInt::from_u32(STREAM_STOP_CODE));
        }
    }
}

impl Drop for RecvHalf<'_> {
    fn drop(&mut self) {
        if let Some(recv) = self.recv.take() {
            let _ = self.inner.store_recv(recv);
        }
    }
}

/// A send half taken out of its slot; dropping it puts the half back, so cancelling a write does
/// not finish the peer's stream mid-write.
struct SendHalf<'a> {
    inner: &'a StreamInner,
    send: Option<SendStream>,
}

impl SendHalf<'_> {
    fn take(&mut self) -> Option<SendStream> {
        self.send.take()
    }

    fn send_mut(&mut self) -> &mut SendStream {
        self.send.as_mut().expect("a write guard holds its half")
    }

    fn reset(&mut self) {
        if let Some(mut send) = self.take() {
            let _ = send.reset(VarInt::from_u32(STREAM_STOP_CODE));
        }
    }
}

impl Drop for SendHalf<'_> {
    fn drop(&mut self) {
        if let Some(send) = self.send.take() {
            let _ = self.inner.store_send(send);
        }
    }
}

impl Drop for StreamInner {
    fn drop(&mut self) {
        if self.stopped.load(Ordering::SeqCst) {
            return;
        }
        if let Ok(mut send) = self.send.lock()
            && let Some(mut send) = send.take()
        {
            let _ = send.reset(VarInt::from_u32(STREAM_STOP_CODE));
        }
        if let Ok(mut recv) = self.recv.lock()
            && let Some(mut recv) = recv.take()
        {
            let _ = recv.stop(VarInt::from_u32(STREAM_STOP_CODE));
        }
    }
}

/// One concurrent reader or writer at a time; the flag is given back when the claim drops.
struct Claim<'a>(&'a AtomicBool);

impl<'a> Claim<'a> {
    fn take(flag: &'a AtomicBool) -> Option<Self> {
        (!flag.swap(true, Ordering::SeqCst)).then_some(Self(flag))
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Answer a request that will not open a stream, finish the send half and stop the receive half
/// with this layer's code.
async fn refuse(
    runtime: &dyn Runtime,
    send: &mut SendStream,
    recv: &mut RecvStream,
    answer: &Answer,
    budget: Duration,
) {
    let _ = stream::write_whole(runtime, send, &wire::encode_answer(answer), budget).await;
    let _ = send.finish();
    let _ = recv.stop(VarInt::from_u32(STREAM_STOP_CODE));
}

/// Reset both halves of a stream this machine stops answering.
fn stop_open(send: &mut SendStream, recv: &mut RecvStream) {
    let _ = send.reset(VarInt::from_u32(STREAM_STOP_CODE));
    let _ = recv.stop(VarInt::from_u32(STREAM_STOP_CODE));
}
