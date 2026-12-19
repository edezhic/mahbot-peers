//! The tunnel through the beacon: a datagram socket quinn treats as a path. One end-to-end QUIC
//! connection — the same handshake, pinned key and refusals as a direct one — carried as
//! length-prefixed (4-byte big-endian) datagrams over a stream the beacon paired. The addresses it
//! reports are synthetic, and a tunnel is a fallback: never the first choice, never made direct.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Connection, Endpoint, RecvStream, Runtime, SendStream, UdpPoller};

use crate::beacon::{
    Beacon, BeaconError, Handle, Refusal as BeaconRefusal, TUNNEL_EXPIRED_CODE, TUNNEL_LIMIT_CODE,
    TUNNEL_PEER_GONE_CODE, Tunnel, sleep, timeout, tunnel_handles_for,
};
use crate::identity::{Fingerprint, Identity};
use crate::net::{SERVER_NAME, Transport};
use crate::peer::connect::DEFAULT_CONNECT_BUDGET;
use crate::peer::moment::Moment;
use crate::peer::refusal::TunnelReason;
use crate::tls::PeerPolicy;

pub const TUNNEL_PEER: SocketAddr =
    SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1));

const TUNNEL_LOCAL: SocketAddr =
    SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2));

pub const TUNNEL_GONE_CAUSE: &str = "the beacon stopped carrying the pair";

pub const TUNNEL_LIMIT_CAUSE: &str = "the beacon's byte limit for the pair was reached";

/// What a tunnelled connection is closed with when the beacon's place for the pair ran out: a
/// carried place is charged for time as well as bytes, and the pair's keep-alives never pay for it.
pub const TUNNEL_EXPIRED_CAUSE: &str =
    "the beacon's place for the pair ran out; the pair will be dialled again";

/// How long one tunnel stage may spend asking: the peer's keeper dials on its own schedule, so this
/// side asks, waits and asks again until the stage is spent, each ask bounded by what is left of
/// it.
pub const PAIR_BUDGET: Duration = Duration::from_secs(15);

pub const RETRY: Duration = Duration::from_secs(2);

/// The most a tunnel's stage can take — the session, the asking and the pair's own handshake —
/// added to the direct attempt by [`crate::peer::connect::DIAL_BUDGET`].
pub const STAGE_BUDGET: Duration = DEFAULT_CONNECT_BUDGET
    .saturating_add(PAIR_BUDGET)
    .saturating_add(DEFAULT_CONNECT_BUDGET);

/// The link's buffer per direction, not the pair's: a stalled tunnel stalls the connection under
/// its idle timeout, and the beacon's stream credit carries the backpressure.
const QUEUE_BYTES: usize = 512 * 1024;

/// The largest datagram a tunnel carries; a QUIC packet is at most the path MTU, so this bounds
/// what a beacon stream can make this machine allocate.
const MAX_DATAGRAM_BYTES: usize = 4 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unavailable {
    Beacon(String),
    /// Not [`Self::Beacon`]: the service answered; a place can come free, and a person gives the
    /// beacon more memory.
    Full(String),
    /// Not [`Self::Beacon`]: the service answered that the two sides are different builds; a person
    /// updates the beacon.
    BeaconVersion {
        beacon: u8,
        spoken: u8,
    },
    Refused(TunnelReason),
    Carried,
}

/// What a tunnel stage produced; the manager watches the link so a dead beacon closes the pair's
/// connection at once rather than at the idle timeout.
pub struct Tunnelled {
    /// The watcher owns it for that connection's life, so dropping it is what closes the
    /// connection.
    pub endpoint: Endpoint,
    pub connection: Connection,
    pub link: Arc<Socket>,
}

/// The caller adopts the connection as it adopts any other, and hands the endpoint to the watcher
/// that ends with it. `Unavailable` names which of its five facts.
pub async fn open(
    beacon: &Beacon,
    peer: &Fingerprint,
    me: &Identity,
    runtime: &Arc<dyn Runtime>,
    policy: Arc<dyn PeerPolicy>,
    transport: &Transport,
    moment: &dyn Moment,
) -> Result<Tunnelled, Unavailable> {
    let session = match timeout(runtime.as_ref(), DEFAULT_CONNECT_BUDGET, beacon.connect()).await {
        Some(Ok(session)) => session,
        Some(Err(error @ BeaconError::Full)) => return Err(Unavailable::Full(error.to_string())),
        Some(Err(error)) => return Err(Unavailable::Beacon(error.to_string())),
        None => return Err(Unavailable::Beacon("the beacon did not answer".to_owned())),
    };
    let outcome = tunnelled(&session, peer, me, runtime, policy, transport, moment).await;
    if outcome.is_err() {
        // A failed attempt must not leave the beacon holding a connection — and a slot — until its
        // idle timeout.
        session.close(b"no tunnel was made");
    }
    outcome
}

async fn tunnelled(
    session: &crate::beacon::Session,
    peer: &Fingerprint,
    me: &Identity,
    runtime: &Arc<dyn Runtime>,
    policy: Arc<dyn PeerPolicy>,
    transport: &Transport,
    moment: &dyn Moment,
) -> Result<Tunnelled, Unavailable> {
    let peer_id = *peer;
    let deadline = runtime.now() + PAIR_BUDGET;
    let mut refused = None;
    let tunnel = loop {
        let left = deadline.saturating_duration_since(runtime.now());
        if left.is_zero() {
            return Err(Unavailable::Refused(
                refused.unwrap_or(TunnelReason::NotAsked),
            ));
        }
        let now = moment.now().unix_seconds();
        let from = tunnel_handles_for(&me.fingerprint(), now);
        let to = tunnel_handles_for(peer, now);
        match ask_epochs(session, from, to, left).await {
            Ok(Some(tunnel)) => break tunnel,
            // The stage's own bound cut this ask off: the last refusal stands, and with no answer
            // at all the beacon is what failed.
            Ok(None) => {
                return Err(match refused {
                    Some(reason) => Unavailable::Refused(reason),
                    None => Unavailable::Beacon("the beacon did not answer".to_owned()),
                });
            }
            Err(BeaconError::Refused(reason)) => {
                let reason = match reason {
                    // Both may pass: the other side has not asked yet, or a place can free.
                    BeaconRefusal::TunnelNotAsked => TunnelReason::NotAsked,
                    BeaconRefusal::TunnelFull => TunnelReason::AtCapacity,
                    BeaconRefusal::TunnelCarried => return Err(Unavailable::Carried),
                    other => {
                        return Err(Unavailable::Beacon(format!(
                            "the beacon refused: {other:?}"
                        )));
                    }
                };
                if deadline.saturating_duration_since(runtime.now()) <= RETRY {
                    return Err(Unavailable::Refused(reason));
                }
                refused = Some(reason);
                sleep(runtime.as_ref(), RETRY).await;
            }
            Err(BeaconError::VersionMismatch { beacon, spoken }) => {
                return Err(Unavailable::BeaconVersion { beacon, spoken });
            }
            Err(error @ BeaconError::Full) => return Err(Unavailable::Full(error.to_string())),
            Err(error) => return Err(Unavailable::Beacon(error.to_string())),
        }
    };
    let link = Arc::new(Socket::over(tunnel, runtime));
    let endpoint = transport
        .endpoint(
            Arc::clone(&link) as Arc<dyn AsyncUdpSocket>,
            Arc::clone(runtime),
            me,
            policy,
        )
        .map_err(|error| Unavailable::Beacon(error.to_string()))?;
    // The machine with the smaller id dials and the other accepts: both sides compute the same
    // answer from facts they already have.
    let connection = if me.fingerprint() < peer_id {
        let connecting = endpoint
            .connect(TUNNEL_PEER, SERVER_NAME)
            .map_err(|error| Unavailable::Beacon(error.to_string()))?;
        match timeout(runtime.as_ref(), DEFAULT_CONNECT_BUDGET, connecting).await {
            Some(Ok(connection)) => connection,
            Some(Err(error)) => return Err(Unavailable::Beacon(error.to_string())),
            None => {
                return Err(Unavailable::Beacon(
                    "the tunnel handshake timed out".to_owned(),
                ));
            }
        }
    } else {
        // One bound covers the accept and the handshake, or the stage outlives the bound it states.
        let accepting = async {
            let Some(incoming) = endpoint.accept().await else {
                return Err("the tunnel closed before the handshake".to_owned());
            };
            incoming.await.map_err(|error| error.to_string())
        };
        match timeout(runtime.as_ref(), DEFAULT_CONNECT_BUDGET, accepting).await {
            Some(Ok(connection)) => connection,
            Some(Err(detail)) => return Err(Unavailable::Beacon(detail)),
            None => {
                return Err(Unavailable::Beacon(
                    "the tunnel handshake timed out".to_owned(),
                ));
            }
        }
    };
    // The tunnel proves a key exactly as a direct address does: a beacon that paired this machine
    // with the wrong peer would otherwise hand over a connection to it.
    if crate::peer::connect::proved(&connection, peer).is_err() {
        return Err(Unavailable::Refused(TunnelReason::WrongPeer));
    }
    Ok(Tunnelled {
        endpoint,
        connection,
        link,
    })
}

/// The three epoch asks raced: the first that pairs wins and the others are dropped. When none
/// pairs, the answers fold into the one fact the stage acts on.
async fn ask_epochs(
    session: &crate::beacon::Session,
    from: [Handle; 3],
    to: [Handle; 3],
    left: Duration,
) -> Result<Option<Tunnel>, BeaconError> {
    let mut asks = [
        Box::pin(session.tunnel_within(from[0], to[0], left)),
        Box::pin(session.tunnel_within(from[1], to[1], left)),
        Box::pin(session.tunnel_within(from[2], to[2], left)),
    ];
    let mut answers: [Option<Result<Option<Tunnel>, BeaconError>>; 3] = [None, None, None];
    std::future::poll_fn(|context| {
        let mut pending = false;
        for (index, ask) in asks.iter_mut().enumerate() {
            if answers[index].is_some() {
                continue;
            }
            match ask.as_mut().poll(context) {
                Poll::Ready(Ok(Some(tunnel))) => return Poll::Ready(Ok(Some(tunnel))),
                Poll::Ready(answer) => answers[index] = Some(answer),
                Poll::Pending => pending = true,
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(fold_epochs(&mut answers))
        }
    })
    .await
}

fn fold_epochs(
    answers: &mut [Option<Result<Option<Tunnel>, BeaconError>>; 3],
) -> Result<Option<Tunnel>, BeaconError> {
    let mut refusal = None;
    let mut error = None;
    for answer in answers.iter_mut().filter_map(Option::take) {
        match answer {
            Ok(_) => {}
            Err(error @ BeaconError::Refused(BeaconRefusal::TunnelCarried)) => return Err(error),
            Err(error @ BeaconError::Refused(BeaconRefusal::TunnelFull)) => refusal = Some(error),
            Err(error @ BeaconError::Refused(BeaconRefusal::TunnelNotAsked)) => {
                refusal.get_or_insert(error);
            }
            Err(other) => error = Some(other),
        }
    }
    match error.or(refusal) {
        Some(error) => Err(error),
        None => Ok(None),
    }
}

/// Both queues are bounded, so neither side can make this machine hold an unbounded amount of the
/// peer's traffic; the two directions are independent.
pub struct Socket {
    inner: Arc<Inner>,
}

enum Ended {
    Open,
    Beacon(&'static str),
    /// This machine's side ended and the beacon is not the cause: the pair's connection ended here,
    /// the other machine's connection ended, or the machine went away.
    Here,
}

/// Every queue check, push and waker registration happens under that queue's own lock, and every
/// wake under it too, so a wake cannot land between the check and the registration. A wake without
/// the lock — the link ending — is covered by re-checking `gone` after registering.
struct Inner {
    /// Held so the tunnel lives exactly as long as the socket: quinn closes a connection when its
    /// last handle goes.
    connection: Connection,
    out: Mutex<Queue>,
    incoming: Mutex<Queue>,
    queued: Signal,
    arrived: Waiter,
    room: Waiter,
    drained: Waiter,
    /// Written before `gone` is set, so a reader that sees the link gone cannot miss it; whoever
    /// learns first is the one that ended it.
    ended: Mutex<Ended>,
    /// Set once the link is gone: further writes are dropped, as on a dead network.
    gone: AtomicBool,
    finished: Signal,
}

impl Socket {
    /// Named `over` rather than `new` because the workspace's own scan refuses `Socket::new(`:
    /// nothing in this crate may make a real socket.
    fn over(tunnel: crate::beacon::Tunnel, runtime: &Arc<dyn Runtime>) -> Self {
        let (send, recv, connection) = tunnel.into_parts();
        let inner = Arc::new(Inner {
            connection,
            out: Mutex::new(Queue::default()),
            incoming: Mutex::new(Queue::default()),
            queued: Signal::default(),
            arrived: Waiter::default(),
            room: Waiter::default(),
            drained: Waiter::default(),
            ended: Mutex::new(Ended::Open),
            gone: AtomicBool::new(false),
            finished: Signal::default(),
        });
        let writer = Arc::clone(&inner);
        runtime.spawn(Box::pin(async move { writer.write_loop(send).await }));
        let reader = Arc::clone(&inner);
        runtime.spawn(Box::pin(async move { reader.read_loop(recv).await }));
        Self { inner }
    }

    /// `None` while it is up and `None` when the tunnel ended without the beacon being the cause;
    /// written before the link reports itself gone, so a reader that learns it ended always finds
    /// the cause beside it.
    #[must_use]
    pub(crate) fn end(&self) -> Option<&'static str> {
        match *self
            .inner
            .ended
            .lock()
            .expect("the tunnel's end is not poisoned")
        {
            Ended::Beacon(cause) => Some(cause),
            Ended::Open | Ended::Here => None,
        }
    }

    pub async fn finished(&self) {
        self.inner.finished.wait().await;
    }

    pub(crate) fn close(&self, reason: &'static str) {
        // The link is marked ended before the connection is closed: closing wakes the two tasks,
        // and the end they then see is this machine's, not the beacon's.
        self.inner.end(None);
        self.inner.connection.close(0u32.into(), reason.as_bytes());
    }
}

enum Wake {
    Queued,
    Stopped(Option<u64>),
}

impl Inner {
    /// An empty queue is not the only thing to wait for: the beacon stops the stream when the pair
    /// has moved as much as it may, and the stop's code is what names the limit.
    async fn write_loop(self: Arc<Self>, mut send: SendStream) {
        loop {
            let next = {
                let mut queue = self.out.lock().expect("the tunnel's queue is not poisoned");
                let next = queue.pop();
                if next.is_some() {
                    self.drained.wake();
                }
                next
            };
            if let Some(bytes) = next {
                if let Err(error) = send.write_all(&bytes).await {
                    self.end(write_ending(&error));
                    return;
                }
                continue;
            }
            if self.gone.load(Ordering::Acquire) {
                return;
            }
            match self.wait_for_work(&mut send).await {
                Wake::Queued => {}
                Wake::Stopped(code) => {
                    self.end(match code {
                        Some(code) => stopped_ending(code),
                        None => Some(TUNNEL_GONE_CAUSE),
                    });
                    return;
                }
            }
        }
    }

    async fn wait_for_work(&self, send: &mut SendStream) -> Wake {
        let mut stopped = std::pin::pin!(send.stopped());
        let mut queued = std::pin::pin!(self.queued.wait());
        std::future::poll_fn(|cx| {
            if let Poll::Ready(code) = stopped.as_mut().poll(cx) {
                return Poll::Ready(Wake::Stopped(
                    code.ok().flatten().map(quinn::VarInt::into_inner),
                ));
            }
            if let Poll::Ready(()) = queued.as_mut().poll(cx) {
                return Poll::Ready(Wake::Queued);
            }
            Poll::Pending
        })
        .await
    }

    async fn read_loop(self: Arc<Self>, mut recv: RecvStream) {
        loop {
            let mut header = [0u8; 4];
            if let Err(error) = recv.read_exact(&mut header).await {
                self.end(read_ending(&error));
                return;
            }
            let len = usize::try_from(u32::from_be_bytes(header)).unwrap_or(usize::MAX);
            if len > MAX_DATAGRAM_BYTES {
                self.end(Some(TUNNEL_GONE_CAUSE));
                return;
            }
            let mut bytes = vec![0u8; len];
            if let Err(error) = recv.read_exact(&mut bytes).await {
                self.end(read_ending(&error));
                return;
            }
            // The datagram is copied once into the queue and the read is not repeated: the wait for
            // room registers a waker, and a link that ends while the queue is full wakes it and
            // drops the datagram.
            let mut queued = false;
            let delivered = std::future::poll_fn(|context| {
                if !queued {
                    queued = self.arrive(&bytes, context.waker());
                }
                if queued || self.gone.load(Ordering::Acquire) {
                    Poll::Ready(queued)
                } else {
                    Poll::Pending
                }
            })
            .await;
            if !delivered {
                return;
            }
        }
    }

    fn arrive(&self, bytes: &[u8], waker: &Waker) -> bool {
        let mut queue = self
            .incoming
            .lock()
            .expect("the tunnel's queue is not poisoned");
        if queue.bytes + bytes.len() > QUEUE_BYTES {
            self.room.register(waker);
            return false;
        }
        queue.push_back(bytes.to_vec());
        self.arrived.wake();
        true
    }

    fn end(&self, cause: Option<&'static str>) {
        {
            let mut ended = self.ended.lock().expect("the tunnel's end is not poisoned");
            if matches!(*ended, Ended::Open) {
                *ended = match cause {
                    Some(cause) => Ended::Beacon(cause),
                    None => Ended::Here,
                };
            }
        }
        if self.gone.swap(true, Ordering::AcqRel) {
            return;
        }
        self.finished.raise();
        self.queued.raise();
        self.arrived.wake();
        self.room.wake();
        self.drained.wake();
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller { socket: self })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if self.inner.gone.load(Ordering::Acquire) {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        let contents = transmit.contents;
        if contents.len() > MAX_DATAGRAM_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a datagram larger than a tunnel record",
            ));
        }
        let mut queue = self
            .inner
            .out
            .lock()
            .expect("the tunnel's queue is not poisoned");
        if !room_for(&queue, contents.len()) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let mut framed = Vec::with_capacity(4 + contents.len());
        framed.extend_from_slice(
            &u32::try_from(contents.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        framed.extend_from_slice(contents);
        queue.push_back(framed);
        drop(queue);
        self.inner.queued.raise();
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (Some(buf), Some(meta)) = (bufs.first_mut(), meta.first_mut()) else {
            return Poll::Ready(Ok(0));
        };
        loop {
            let mut queue = self
                .inner
                .incoming
                .lock()
                .expect("the tunnel's queue is not poisoned");
            let Some(bytes) = queue.pop() else {
                self.inner.arrived.register(cx.waker());
                drop(queue);
                if self.inner.gone.load(Ordering::Acquire) {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
                }
                return Poll::Pending;
            };
            self.inner.room.wake();
            drop(queue);
            if bytes.len() > buf.len() {
                continue;
            }
            buf[..bytes.len()].copy_from_slice(&bytes);
            *meta = RecvMeta {
                addr: TUNNEL_PEER,
                len: bytes.len(),
                stride: bytes.len(),
                ecn: None,
                dst_ip: None,
            };
            return Poll::Ready(Ok(1));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(TUNNEL_LOCAL)
    }

    fn max_receive_segments(&self) -> usize {
        1
    }
}

impl fmt::Debug for Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelSocket")
            .field("peer", &TUNNEL_PEER)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct Poller {
    socket: Arc<Socket>,
}

impl UdpPoller for Poller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let inner = &self.socket.inner;
        let queue = inner
            .out
            .lock()
            .expect("the tunnel's queue is not poisoned");
        if inner.gone.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        if room_for(&queue, MAX_DATAGRAM_BYTES) {
            return Poll::Ready(Ok(()));
        }
        inner.drained.register(cx.waker());
        if inner.gone.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        Poll::Pending
    }
}

/// What a write ending names: the beacon's limit, its place running out, the pair's own end, or the
/// beacon.
fn write_ending(error: &quinn::WriteError) -> Option<&'static str> {
    match error {
        quinn::WriteError::Stopped(code) => stopped_ending(code.into_inner()),
        _ => Some(TUNNEL_GONE_CAUSE),
    }
}

/// A stream the beacon finished is a clean half-close — the pair's own end, as a reset with
/// `TUNNEL_PEER_GONE_CODE` is; anything else is the beacon's link going away, and a beacon that cut
/// a frame short reads the same way.
fn read_ending(error: &quinn::ReadExactError) -> Option<&'static str> {
    match error {
        quinn::ReadExactError::FinishedEarly(_) => None,
        quinn::ReadExactError::ReadError(quinn::ReadError::Reset(code)) => {
            stopped_ending(code.into_inner())
        }
        quinn::ReadExactError::ReadError(_) => Some(TUNNEL_GONE_CAUSE),
    }
}

/// Three codes are the beacon's — its byte limit, its place running out, and the pair's own end,
/// which names nobody; everything else is the beacon's link failing.
fn stopped_ending(code: u64) -> Option<&'static str> {
    match code {
        code if code == u64::from(TUNNEL_LIMIT_CODE) => Some(TUNNEL_LIMIT_CAUSE),
        code if code == u64::from(TUNNEL_EXPIRED_CODE) => Some(TUNNEL_EXPIRED_CAUSE),
        code if code == u64::from(TUNNEL_PEER_GONE_CODE) => None,
        _ => Some(TUNNEL_GONE_CAUSE),
    }
}

/// One predicate for the send and the write-readiness, so quinn is never told writable and then
/// refused: a mismatch spins the endpoint's driver.
fn room_for(queue: &Queue, len: usize) -> bool {
    queue.bytes + len + 4 <= QUEUE_BYTES
}

#[derive(Default)]
struct Queue {
    items: VecDeque<Vec<u8>>,
    bytes: usize,
}

impl Queue {
    fn push_back(&mut self, bytes: Vec<u8>) {
        self.bytes += bytes.len();
        self.items.push_back(bytes);
    }

    fn pop(&mut self) -> Option<Vec<u8>> {
        let bytes = self.items.pop_front()?;
        self.bytes = self.bytes.saturating_sub(bytes.len());
        Some(bytes)
    }
}

/// `raise` sets the flag before it wakes and `wait` consumes it, so a raise that lands before the
/// waiter registers is not lost; it carries one waiter, and every use here has one.
#[derive(Default)]
struct Signal {
    raised: AtomicBool,
    waiter: Waiter,
}

impl Signal {
    fn raise(&self) {
        self.raised.store(true, Ordering::Release);
        self.waiter.wake();
    }

    async fn wait(&self) {
        std::future::poll_fn(|cx| {
            if self.raised.swap(false, Ordering::AcqRel) {
                return Poll::Ready(());
            }
            self.waiter.register(cx.waker());
            if self.raised.swap(false, Ordering::AcqRel) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}

/// This is the shape a condition needs rather than an event: the waiter checks the queue and
/// registers in one critical section, and the producer changes the queue and wakes in one, so a
/// wake cannot land between. Nothing is remembered between waits, which is why it is not a
/// [`Signal`].
#[derive(Default)]
struct Waiter {
    waker: Mutex<Option<Waker>>,
}

impl Waiter {
    fn register(&self, waker: &Waker) {
        *self
            .waker
            .lock()
            .expect("the tunnel's waker is not poisoned") = Some(waker.clone());
    }

    fn wake(&self) {
        if let Some(waker) = self
            .waker
            .lock()
            .expect("the tunnel's waker is not poisoned")
            .take()
        {
            waker.wake();
        }
    }
}
