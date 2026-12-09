//! The tunnel through the beacon: a datagram socket quinn treats as a path.
//!
//! When two machines cannot reach each other directly, they ask the beacon to carry
//! their bytes. What it carries is one end-to-end QUIC connection — the same TLS
//! handshake, the same pinned key, the same refusals, rights, floor and audit entries a
//! direct connection produces — so the beacon is a link, not a party. It forwards
//! datagrams it cannot read; the pair's own connection does the rest.
//!
//! This module is the link. [`Socket`] implements `quinn::AsyncUdpSocket` over a
//! paired stream to the beacon: a datagram written to it is length-prefixed onto the
//! stream, and a length-prefixed record read from the stream is a datagram delivered to
//! the endpoint. The endpoint is built by the ordinary [`Transport`](crate::net::Transport),
//! so a tunnelled connection has exactly the flow control, idle timeout and keep-alive a
//! direct one has.
//!
//! Two consequences are the design. A tunnel has exactly one other end, so the socket
//! sends every datagram to that end whatever destination quinn names: the addresses it
//! reports are synthetic and are never dialled, never written to a record and never
//! shown to a product. And the tunnel is a *fallback*: [`open`] is called only after
//! every direct address failed, and a tunnelled connection is never converted into a
//! direct one — a live connection cannot be moved. The next attempt starts from the
//! direct path again.
//!
//! The beacon's place for a pair is not free to hold. It is free again when either machine's
//! connection to the beacon ends, when a direction passes the beacon's byte quota, or when the
//! tunnel carries nothing for the beacon's hold: the pair's keep-alives travel through the tunnel
//! as real bytes, but a few hundred every ten seconds never pay for the place. A tunnel that loses
//! its place is reset with the beacon's own code, which this module reads as
//! [`TUNNEL_EXPIRED_CAUSE`] and reports as
//! [`TunnelLost`](crate::peer::Refusal::TunnelLost) — the beacon's place for the pair ran out,
//! and the pair will be dialled again. Nothing else happens to the pair: it is not refused, its
//! recovery dials from the direct path as it always does, and a transfer that was moving resumes
//! from the offset the receiving machine states.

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
    Beacon, BeaconError, Refusal as BeaconRefusal, TUNNEL_EXPIRED_CODE, TUNNEL_LIMIT_CODE,
    TUNNEL_PEER_GONE_CODE, sleep, timeout,
};
use crate::identity::{Fingerprint, Identity};
use crate::net::{SERVER_NAME, Transport};
use crate::peer::connect::DEFAULT_CONNECT_BUDGET;
use crate::peer::refusal::TunnelReason;
use crate::tls::PeerPolicy;

/// The address the far end of a tunnel is named by, and the address this end reports
/// as its own. They are the only two ends a tunnel has and neither is a place: the
/// socket sends everything to the one peer it was paired with, so these values exist
/// only because quinn's socket interface names addresses.
pub const TUNNEL_PEER: SocketAddr =
    SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1));

/// See [`TUNNEL_PEER`].
const TUNNEL_LOCAL: SocketAddr =
    SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2));

/// What a tunnelled connection is closed with when the beacon stopped carrying the pair.
pub const TUNNEL_GONE_CAUSE: &str = "the beacon stopped carrying the pair";

/// What a tunnelled connection is closed with when the beacon's byte limit for the pair was
/// reached.
pub const TUNNEL_LIMIT_CAUSE: &str = "the beacon's byte limit for the pair was reached";

/// What a tunnelled connection is closed with when the beacon's place for the pair ran out.
///
/// A carried place is charged for time as well as for bytes: a tunnel that carries nothing for the
/// beacon's hold — and the pair's keep-alives alone never pay for it — loses the place, and the
/// pair is told so rather than left waiting on a stream that will never move again.
pub const TUNNEL_EXPIRED_CAUSE: &str =
    "the beacon's place for the pair ran out; the pair will be dialled again";

/// How long one tunnel stage may spend asking. The peer's keeper dials on its own
/// schedule, so this side asks, waits, and asks again until the stage is spent: two
/// machines whose direct attempts failed at different moments still meet inside one
/// stage. Every ask is bounded by what is left of it, so no ask outlives the stage.
pub const PAIR_BUDGET: Duration = Duration::from_secs(15);

/// How long to wait between tunnel requests while the peer has not asked yet.
pub const RETRY: Duration = Duration::from_secs(2);

/// The most a tunnel's stage can take: the session it is asked on, the asking, and the
/// pair's own handshake through the beacon. [`crate::peer::connect::DIAL_BUDGET`] adds it
/// to the direct attempt.
pub const STAGE_BUDGET: Duration = DEFAULT_CONNECT_BUDGET
    .saturating_add(PAIR_BUDGET)
    .saturating_add(DEFAULT_CONNECT_BUDGET);

/// How many bytes of datagrams this side may queue for the tunnel before quinn is told
/// to wait, in each direction. It is the link's buffer, not the pair's: a stalled
/// tunnel stalls the connection under its own idle timeout, and the beacon's stream
/// credit is what carries the backpressure to the other machine.
const QUEUE_BYTES: usize = 512 * 1024;

/// The largest datagram a tunnel carries. A QUIC packet is at most the path MTU, so
/// this is a sanity bound on what the beacon's stream can make this machine allocate.
const MAX_DATAGRAM_BYTES: usize = 4 * 1024;

/// Why a tunnel could not be established.
///
/// Five answers, which a product shows differently: the beacon could not be asked, it has no room
/// for another connection, it is another build, it refused the pair, or it already carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unavailable {
    /// The beacon could not be asked, or stopped answering.
    Beacon(String),
    /// The beacon answered that it has no room for another connection.
    ///
    /// Not [`Self::Beacon`]: the service answered. A place can come free, and a person gives the
    /// beacon a machine with more memory.
    Full(String),
    /// The beacon speaks another version of the beacon protocol.
    ///
    /// Not [`Self::Beacon`]: the service answered, and what it answered is that the two sides are
    /// different builds. A person updates the beacon, and the attempt may be made again.
    BeaconVersion {
        /// The version the beacon speaks.
        beacon: u8,
        /// The version this machine speaks.
        spoken: u8,
    },
    /// The beacon would not carry the pair.
    Refused(TunnelReason),
    /// The beacon already carries a tunnel for this pair, so a second request had nothing to pair
    /// with. A status and not a refusal: see `ConnectFailure::Carried`.
    Carried,
}

/// What a tunnel stage produced: the endpoint the connection runs on, the connection,
/// and the link, which the manager watches so a dead beacon closes the pair's
/// connection at once rather than at the transport's idle timeout.
pub struct Tunnelled {
    /// The endpoint the connection runs on. The watcher the manager starts for a tunnelled
    /// connection owns it for that connection's life, so dropping it is what closes the
    /// connection.
    pub endpoint: Endpoint,
    /// The pair's connection, end to end through the beacon.
    pub connection: Connection,
    /// The link under it.
    pub link: Arc<Socket>,
}

/// Ask the beacon for a tunnel to `peer` and build the endpoint it carries.
///
/// The answer is the endpoint and the connection on it: the caller adopts the
/// connection as it adopts any other, and hands the endpoint to the watcher that ends with
/// the connection.
///
/// # Errors
///
/// `Unavailable` says which of its five facts: the beacon could not be reached or answered, it has
/// no room for another connection, it speaks another version of its protocol, it declined to carry
/// the pair, or it already carries it.
pub async fn open(
    beacon: &Beacon,
    peer: &Fingerprint,
    me: &Identity,
    runtime: &Arc<dyn Runtime>,
    policy: Arc<dyn PeerPolicy>,
    transport: &Transport,
) -> Result<Tunnelled, Unavailable> {
    let session = match timeout(runtime.as_ref(), DEFAULT_CONNECT_BUDGET, beacon.connect()).await {
        Some(Ok(session)) => session,
        Some(Err(error @ BeaconError::Full)) => return Err(Unavailable::Full(error.to_string())),
        Some(Err(error)) => return Err(Unavailable::Beacon(error.to_string())),
        None => return Err(Unavailable::Beacon("the beacon did not answer".to_owned())),
    };
    let outcome = tunnelled(&session, peer, me, runtime, policy, transport).await;
    if outcome.is_err() {
        // The session was opened for this attempt alone, and a failed attempt must not leave
        // the beacon holding a connection — and a slot — until its idle timeout.
        session.close(b"no tunnel was made");
    }
    outcome
}

/// The half of [`open`] that runs on a session the caller closes when it fails.
async fn tunnelled(
    session: &crate::beacon::Session,
    peer: &Fingerprint,
    me: &Identity,
    runtime: &Arc<dyn Runtime>,
    policy: Arc<dyn PeerPolicy>,
    transport: &Transport,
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
        match session.tunnel_within(peer_id, left).await {
            Ok(Some(tunnel)) => break tunnel,
            // The stage's own bound cut this ask off. The beacon answered a moment ago, so the
            // last refusal stands; with no answer at all, the beacon is what failed.
            Ok(None) => {
                return Err(match refused {
                    Some(reason) => Unavailable::Refused(reason),
                    None => Unavailable::Beacon("the beacon did not answer".to_owned()),
                });
            }
            Err(BeaconError::Refused(reason)) => {
                let reason = match reason {
                    // Both are worth asking again: the peer may start asking, and a place may
                    // come free. A consent the beacon will not accept is not — it is the same
                    // signature every time — so it is answered at once.
                    BeaconRefusal::TunnelNotAsked => TunnelReason::NotAsked,
                    BeaconRefusal::TunnelFull => TunnelReason::AtCapacity,
                    BeaconRefusal::TunnelCarried => return Err(Unavailable::Carried),
                    BeaconRefusal::TunnelSignature => {
                        return Err(Unavailable::Refused(TunnelReason::Refused));
                    }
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
    // The machine with the smaller id dials and the other accepts: both sides compute
    // the same answer from facts they already have, so the tunnel needs no exchange to
    // decide who speaks first.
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
        // One bound covers the accept and the handshake: a peer that pairs a tunnel and then
        // stalls its handshake must not spend two, or the stage outlives the bound it states.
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
    // The tunnel proves a key exactly as a direct address does, and the check is the same one:
    // a beacon that paired this machine with another of its peers would otherwise hand over a
    // connection to the wrong machine, and every layer above would believe it is the peer.
    if crate::peer::connect::proved(&connection, peer).is_err() {
        return Err(Unavailable::Refused(TunnelReason::WrongPeer));
    }
    Ok(Tunnelled {
        endpoint,
        connection,
        link,
    })
}

/// One tunnelled link, as quinn's socket interface sees it.
///
/// The two directions are independent: what quinn writes is queued and handed to a
/// writer task on the injected runtime, and what the beacon writes is read by a reader
/// task and queued for quinn. Both queues are bounded, so neither side can make this
/// machine hold an unbounded amount of the peer's traffic.
pub struct Socket {
    inner: Arc<Inner>,
}

/// What ended a link, recorded once.
enum Ended {
    /// Nothing has ended it yet.
    Open,
    /// The beacon ended it, in the words a product reads.
    Beacon(&'static str),
    /// This machine's side ended and the beacon is not the cause: the pair's connection ended
    /// here, the other machine's connection ended, or the machine went away.
    Here,
}

/// What the socket's two tasks and quinn share.
struct Inner {
    /// The beacon connection the tunnel is a stream of, held so the tunnel lives exactly as
    /// long as the socket: quinn closes a connection when its last handle goes, and the two
    /// stream halves the tasks own are handles of their own but not the whole story.
    connection: Connection,
    /// Datagrams waiting to be written to the beacon, and how many bytes they are.
    out: Mutex<Queue>,
    /// Datagrams waiting to be read by quinn, and how many bytes they are.
    incoming: Mutex<Queue>,
    /// The writer task's wake-up: something is in `out`.
    queued: Signal,
    /// quinn's wake-up: something is in `incoming`.
    arrived: Waiter,
    /// The reader task's wake-up: `incoming` has room again.
    room: Waiter,
    /// The writer's wake-up: `out` has room again.
    drained: Waiter,
    /// What ended the link, written before `gone` is set so a reader that sees the link gone
    /// cannot miss it. Whoever learns first is the one that ended it: a link this machine closed
    /// is not later reported as the beacon's doing.
    ended: Mutex<Ended>,
    /// Set once the link is gone: further writes are dropped, as on a dead network.
    gone: AtomicBool,
    /// Raised when the link is gone, so the manager can close the connection on it.
    finished: Signal,
}

impl Socket {
    /// Wrap a paired tunnel, spawning the two tasks that drive it.
    ///
    /// It is named `over` rather than `new` because the workspace's own scan refuses
    /// `Socket::new(`: nothing in this crate may make a real socket, and this one makes a
    /// link out of a stream the beacon already paired.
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

    /// Why the beacon ended the link, in the words the manager names it by: `None` while it is
    /// up, and `None` when the tunnel ended without the beacon being the cause — this machine
    /// closed it, or the other machine's connection ended — because nothing is invented in the
    /// beacon's place.
    ///
    /// The answer is written before the link reports itself gone, so a reader that learns the
    /// link ended — however it learns it — always finds the cause beside it.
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

    /// Wait until the link is gone: the beacon closed it, the pair stopped, or the beacon's
    /// limit was reached.
    pub async fn finished(&self) {
        self.inner.finished.wait().await;
    }

    /// Close the link, and the beacon's connection with it, so the beacon frees the pair's
    /// slot at once rather than at the transport's idle timeout.
    pub(crate) fn close(&self, reason: &'static str) {
        // The link is marked ended before the connection is closed: closing it wakes the two
        // tasks that drive the link, and the end they then see is this machine's, not the
        // beacon's.
        self.inner.end(None);
        self.inner.connection.close(0u32.into(), reason.as_bytes());
    }
}

/// What woke the writer: a datagram to write, or the peer ending its side.
enum Wake {
    Queued,
    Stopped(Option<u64>),
}

impl Inner {
    /// Write what quinn has queued onto the tunnel's stream, waiting when it is empty.
    ///
    /// An empty queue is not the only thing to wait for: the beacon stops the writer's
    /// stream when the pair has moved as much as it may, and a writer parked on an empty
    /// queue would never learn it. So the wait is for either — a datagram to write, or the
    /// far end stopping the stream — and the stop's code is what names the limit.
    async fn write_loop(self: Arc<Self>, mut send: SendStream) {
        loop {
            let next = {
                let mut queue = self.out.lock().expect("the tunnel's queue is not poisoned");
                let next = queue.pop();
                if next.is_some() {
                    // Woken while the outbox's lock is held, which is where the poller
                    // registers its waiter: a wake cannot land between the two.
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

    /// Wait for a datagram to write, or for the far end to stop this direction.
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

    /// Read the tunnel's stream into the queue quinn drains, waiting when it is full.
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
            // The datagram is copied once, into the queue, and the read is not repeated: the
            // wait for room registers a waker rather than re-entering the read. A link that ends
            // while the queue is full wakes that waiter, and the datagram is dropped with the
            // link rather than holding the task for the process's life.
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

    /// Queue one datagram for quinn, registering `waker` for room when the queue is full.
    ///
    /// The check and the registration happen under the queue's own lock, and the reader of
    /// the queue wakes under it too, so a wake cannot land between the two.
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

    /// Mark the link gone, once, naming the beacon's cause when there is one.
    ///
    /// The cause is written first: everything that learns the link ended reads it, and quinn's
    /// driver can end the connection on the socket error in the same instant `gone` is set. The
    /// first answer is the one that ended the link — a link this machine closed keeps that fact,
    /// so a task that notices the close afterwards cannot report it as the beacon's doing.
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
        // A reader parked for room in the inbound queue has to learn that there will be none:
        // without this it holds its datagram, its queue and the stream for the process's life.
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
            // The one answer a gone link gives, here and in `poll_writable`: quinn treats it as
            // the socket failure it is and ends the connection, which is what the watcher is
            // about to do anyway.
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
                // The waker is registered and the queue read again under the same lock, so a
                // datagram that arrived in between is not missed — and a failed pop under this
                // lock is proof the queue is empty, so there is nothing to re-check before
                // parking.
                self.inner.arrived.register(cx.waker());
                drop(queue);
                if self.inner.gone.load(Ordering::Acquire) {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
                }
                return Poll::Pending;
            };
            // Woken under the queue's lock, which is where the reader registers its waiter.
            self.inner.room.wake();
            drop(queue);
            // A datagram larger than the caller's buffer is dropped, not truncated: a
            // truncated datagram would read as corruption rather than as the loss it is.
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

/// Write-readiness for a tunnel: writable while the outbox has room for a datagram.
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
        // The same predicate the send uses, for the largest datagram the send accepts: quinn is
        // never told the socket is writable and then refused, which is what would spin its
        // driver.
        if room_for(&queue, MAX_DATAGRAM_BYTES) {
            return Poll::Ready(Ok(()));
        }
        // Registered under the outbox's lock, which is where the writer wakes it, so the wake
        // cannot land between the check and the registration.
        inner.drained.register(cx.waker());
        if inner.gone.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        Poll::Pending
    }
}

/// What a write ending names: the beacon's limit, its place running out, the pair's own end, or
/// the beacon.
fn write_ending(error: &quinn::WriteError) -> Option<&'static str> {
    match error {
        quinn::WriteError::Stopped(code) => stopped_ending(code.into_inner()),
        _ => Some(TUNNEL_GONE_CAUSE),
    }
}

/// What a read ending names: the beacon's limit, its place running out, the pair's own end, or the
/// beacon.
///
/// A stream the beacon finished is a clean half-close — the pair's own end, as a reset with
/// [`TUNNEL_PEER_GONE_CODE`] is. Anything else is the beacon's own link going away, which is the
/// one case worth blaming it for. A beacon that cut a frame short reads the same way: the contract
/// lets it drop bytes, and a tunnel that lost one fails on its own connection either way.
fn read_ending(error: &quinn::ReadExactError) -> Option<&'static str> {
    match error {
        quinn::ReadExactError::FinishedEarly(_) => None,
        quinn::ReadExactError::ReadError(quinn::ReadError::Reset(code)) => {
            stopped_ending(code.into_inner())
        }
        quinn::ReadExactError::ReadError(_) => Some(TUNNEL_GONE_CAUSE),
    }
}

/// What a stream the far side ended names, by the code it was ended with.
///
/// Three codes are the beacon's: its byte limit for the pair ([`TUNNEL_LIMIT_CAUSE`]), its place
/// for the pair running out ([`TUNNEL_EXPIRED_CAUSE`]), and the pair's own end, which names
/// nobody. Everything else is the beacon's link failing, and the pair reads it as
/// [`TUNNEL_GONE_CAUSE`].
fn stopped_ending(code: u64) -> Option<&'static str> {
    match code {
        code if code == u64::from(TUNNEL_LIMIT_CODE) => Some(TUNNEL_LIMIT_CAUSE),
        code if code == u64::from(TUNNEL_EXPIRED_CODE) => Some(TUNNEL_EXPIRED_CAUSE),
        code if code == u64::from(TUNNEL_PEER_GONE_CODE) => None,
        _ => Some(TUNNEL_GONE_CAUSE),
    }
}

/// Whether a queue has room for a datagram of `len` bytes.
///
/// One predicate for the two places that ask — the send and the write-readiness — so quinn is
/// never told the socket is writable and then refused: a mismatch between them spins the
/// endpoint's driver.
fn room_for(queue: &Queue, len: usize) -> bool {
    queue.bytes + len + 4 <= QUEUE_BYTES
}

/// Datagrams queued for one direction, with the bytes they hold.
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

/// A one-bit notification: a flag and at most one waiter.
///
/// `raise` sets the flag before it wakes, and `wait` consumes it, so a raise that lands
/// before the waiter registers is not lost: the waiter reads the flag again after it has
/// registered. It carries one waiter, and every use here has one — one task waits on the
/// outbox and one on the link's end.
#[derive(Default)]
struct Signal {
    raised: AtomicBool,
    waiter: Waiter,
}

impl Signal {
    /// Raise the flag and wake whoever waits on it.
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

/// The one waiter a queue direction has, registered under the queue's own lock.
///
/// This is the shape a condition needs rather than an event: the waiter checks the queue and
/// registers in one critical section, and the producer changes the queue and wakes in one, so a
/// wake cannot land between the check and the registration. A link that ends wakes without that
/// lock; the waiter re-checks the link's own flag after registering, so that wake cannot be lost
/// either. Nothing is remembered between waits, which is why it is not a [`Signal`].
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
