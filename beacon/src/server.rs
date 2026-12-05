//! The QUIC side: accept a connection, prove who is calling, answer one frame per
//! stream, push introductions to live connections, and carry a pair's bytes when the
//! two machines have asked for each other.
//!
//! The endpoint, the runtime and the clock are the caller's — this module creates
//! no socket, spawns on no ambient executor and reads no clock of its own — so the
//! same loop runs against a real UDP socket in the binary and against the
//! harness's simulated link in a test.
//!
//! Every wait for a peer's next message is bounded by the injected runtime's
//! timer: a half-open handshake, a peer that opens a stream and never finishes its
//! frame, a recipient that never reads what is pushed to it, an answer that
//! cannot be written, and a tunnel request waiting for its peer all end at a bound
//! instead of holding a connection slot or parking a task for the life of the
//! process. A stalled recipient therefore cannot stall the sender's own request
//! loop, which is what keeps a registration refreshable. The accept loop itself
//! waits for the next stream of a live connection for as long as that connection
//! lives, which is what a connection is for.
//!
//! A tunnel is one stream of each machine, paired, with the beacon copying bytes
//! between them: the pair's own encrypted QUIC connection, which the beacon cannot
//! read. What bounds it is [`TUNNEL_RATE`] per direction and [`TUNNEL_QUOTA`] per
//! direction — a rate so one pair cannot take the beacon's link, and a quota larger
//! than the largest transfer the peer layer allows, so no transfer is refused for
//! being large. A tunnel that stops moving bytes is not the beacon's problem: the
//! pair's own transfer layer abandons it under its stall rule. The cap on carried
//! tunnels is [`crate::core::MAX_TUNNELS`], on waiting requests in all
//! [`crate::core::MAX_PENDING_TUNNELS`] and per asking machine
//! [`crate::core::MAX_PENDING_PER_CALLER`]; a request waits at most
//! [`crate::core::TUNNEL_CONSENT`] for its peer, and ends sooner when the machine that asked has
//! gone. A carried tunnel keeps its place for as long as the pair's own connection lives — the
//! pair's keep-alives keep it moving, so it is never idle in the transport's sense — which makes
//! the cap a cap on pairs carried at once and not on requests served. The two tunnel caps sit
//! inside [`DEFAULT_MAX_CONNECTIONS`]: a waiting request is one machine's connection and a carried
//! tunnel is two, so both caps at once come to 768 connections — 512 requests and 128 pairs — which
//! the beacon's 1024 serves, leaving room for the machines that are only registered.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::Poll;
use std::time::Duration;

use mahbot_peers::identity::{PeerId, PublicKey};
use mahbot_peers::internals::beacon::timeout;
use mahbot_peers::internals::beacon::wire;
use mahbot_peers::internals::beacon::{
    BeaconError, Frame, Refusal, Request, Response, TUNNEL_LIMIT_CODE, TUNNEL_PEER_GONE_CODE,
    TUNNEL_STREAM_WINDOW, sleep,
};
use quinn::{Connection, Endpoint, RecvStream, Runtime, SendStream};
use rustls::pki_types::CertificateDer;

use crate::clock::Clock;
use crate::core::{Action, Carried, ConnectionId, Registry, TUNNEL_CONSENT};

/// How long one exchange may take: reading a request, writing an answer, or
/// handing a frame to a recipient. The runtime's timer measures it, so a test
/// moves it and the server never reads a clock of its own. An introduction passes
/// through all three in sequence, so the client's request bound is more than three
/// times this one and a live but slow beacon is not reported as dead; the
/// harness's recorded case `deadlines_are_ordered` pins the ordering.
pub const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(3);

/// The most connections the beacon serves at once, handshakes in flight included.
/// The beacon is the only internet-facing piece of the design, so what it keeps is
/// capped rather than left to whatever arrives.
pub const DEFAULT_MAX_CONNECTIONS: usize = 1024;

/// How many bytes one tunnel may carry in one direction per second.
///
/// A tunnel is the beacon's bandwidth, and the beacon is one machine on one link, so
/// one pair is paced rather than allowed to take it. Four mebibytes a second carries
/// the largest transfer the peer layer allows — one gibibyte — in about four minutes,
/// well inside the transfer layer's own wait, and it leaves the link usable by other
/// pairs and by the beacon's own requests. What keeps the pace reachable is the
/// transport's receive window, [`TUNNEL_STREAM_WINDOW`]: at this rate a window smaller
/// than a quarter second of it would cap the tunnel below the pace, so the assert below
/// ties the two together.
pub const TUNNEL_RATE: u64 = 4 * 1024 * 1024;

/// A quarter second of [`TUNNEL_RATE`]: the window a tunnel needs for the advertised pace to be
/// reachable on a link whose round trip is up to that.
const _: () = assert!(
    TUNNEL_STREAM_WINDOW >= TUNNEL_RATE / 4,
    "a tunnel's window must hold a quarter second of the rate it advertises"
);

/// How many bytes one tunnel may carry in one direction before the beacon ends it.
///
/// It is four maximal files in each direction — four times the largest transfer the peer layer
/// allows — so a file that size is never refused for being large. What it stops is a pair that
/// treats the beacon as a transport of its own. The next attempt opens a fresh tunnel with a
/// fresh quota, which is the honest bound a stateless beacon can offer.
pub const TUNNEL_QUOTA: u64 = 4 * 1024 * 1024 * 1024;

// The rule that limits never make an allowed transfer impossible, as a compile-time fact: one
// direction carries four maximal transfers, so a maximal file is never refused for being large.
const _: () = assert!(TUNNEL_QUOTA >= 4 * mahbot_peers::internals::peer::MAX_TRANSFER_BYTES);

// The other half of the same rule, as a compile-time fact: at the advertised pace the largest file
// the transfer layer allows crosses in minutes, not hours. The bound is the beacon's own, because
// the transfer layer's waits are budgets for a pair that is not moving, which a moving transfer
// spends none of.
const TUNNEL_MAX_FILE: Duration = Duration::from_mins(10);
const _: () = assert!(
    mahbot_peers::internals::peer::MAX_TRANSFER_BYTES / TUNNEL_RATE <= TUNNEL_MAX_FILE.as_secs()
);

/// The most a tunnel may send at once after a quiet spell: one second of [`TUNNEL_RATE`]. The
/// pacing is a token bucket, so an idle tunnel cannot bank credit and then spend it.
const TUNNEL_BURST: Duration = Duration::from_secs(1);

/// The beacon, bound to one endpoint, one runtime and one clock.
pub struct BeaconServer {
    endpoint: Endpoint,
    shared: Arc<Shared>,
    max_connections: usize,
}

/// One side of a tunnel request waiting for its peer: the connection it came in on, and the
/// two halves of its stream.
type WaitingStreams = (ConnectionId, SendStream, RecvStream);

/// What the accept loop and every task it spawns share.
struct Shared {
    runtime: Arc<dyn Runtime>,
    clock: Arc<dyn Clock>,
    registry: Arc<Mutex<Registry>>,
    connections: Arc<Mutex<HashMap<ConnectionId, Connection>>>,
    /// How fast one tunnel's direction is paced, and how many bytes it may carry; see
    /// [`TUNNEL_RATE`] and [`TUNNEL_QUOTA`].
    tunnel_rate: AtomicU64,
    tunnel_quota: AtomicU64,
    /// The streams of tunnel requests waiting for their peer, filed under the pair.
    /// A side that pairs takes the other's streams from here and copies bytes
    /// between them; nothing here is ever read by the beacon.
    pending: Mutex<HashMap<(PeerId, PeerId), WaitingStreams>>,
}

impl BeaconServer {
    /// Serve on an endpoint the caller built, over a registry the caller can
    /// inspect. The endpoint carries the beacon's TLS configuration, so its key
    /// is the key clients pin; the runtime is where every task is spawned.
    #[must_use]
    pub fn new(
        endpoint: Endpoint,
        runtime: Arc<dyn Runtime>,
        clock: Arc<dyn Clock>,
        registry: Arc<Mutex<Registry>>,
    ) -> Self {
        Self {
            endpoint,
            shared: Arc::new(Shared {
                runtime,
                clock,
                registry,
                connections: Arc::new(Mutex::new(HashMap::new())),
                tunnel_rate: AtomicU64::new(TUNNEL_RATE),
                tunnel_quota: AtomicU64::new(TUNNEL_QUOTA),
                pending: Mutex::new(HashMap::new()),
            }),
            max_connections: DEFAULT_MAX_CONNECTIONS,
        }
    }

    /// Serve at most `max` connections at once; a further one is refused.
    #[must_use]
    pub fn with_max_connections(mut self, max: usize) -> Self {
        self.max_connections = max;
        self
    }

    /// Pace each tunnel at `bytes` per second per direction instead of [`TUNNEL_RATE`].
    #[must_use]
    pub fn with_tunnel_rate(self, bytes: u64) -> Self {
        self.shared.tunnel_rate.store(bytes, Ordering::Relaxed);
        self
    }

    /// End each tunnel's direction at `bytes` instead of [`TUNNEL_QUOTA`].
    #[must_use]
    pub fn with_tunnel_quota(self, bytes: u64) -> Self {
        self.shared.tunnel_quota.store(bytes, Ordering::Relaxed);
        self
    }

    /// Accept and serve until the endpoint closes.
    ///
    /// Each incoming connection is handed to its own task before its handshake is
    /// awaited, so a peer that stalls mid-handshake cannot delay the next one; the
    /// handshake itself is bounded, so it cannot hold its slot either.
    pub async fn run(self) {
        let shared = self.shared;
        let serving = Arc::new(AtomicUsize::new(0));
        let mut next = 0u64;
        while let Some(incoming) = self.endpoint.accept().await {
            if serving.load(Ordering::Relaxed) >= self.max_connections {
                incoming.refuse();
                continue;
            }
            serving.fetch_add(1, Ordering::Relaxed);
            let id = ConnectionId(next);
            next += 1;
            let slot = Slot(Arc::clone(&serving));
            let shared = Arc::clone(&shared);
            let runtime = Arc::clone(&shared.runtime);
            runtime.spawn(Box::pin(async move {
                let _slot = slot;
                // quinn has no handshake timeout of its own: without this bound a
                // peer that sends an Initial and walks away holds its slot until
                // the idle timeout, and enough of them deny service. quinn offers
                // no way to abort a half-open connection, so its transport state
                // stays until that timeout; the slot — what the cap protects — is
                // released here, and a handshake that completes after this point
                // is never served.
                let Some(Ok(connection)) =
                    timeout(&*shared.runtime, EXCHANGE_TIMEOUT, async move {
                        incoming.accept()?.await
                    })
                    .await
                else {
                    return;
                };
                let Some(caller) = caller_of(&connection) else {
                    connection.close(0u32.into(), b"no identity");
                    return;
                };
                lock(&shared.connections).insert(id, connection.clone());
                serve(&shared, connection, caller, id).await;
            }));
        }
    }
}

/// Hold one connection's place in the cap until its task ends, whatever ended it.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn serve(shared: &Arc<Shared>, connection: Connection, caller: PublicKey, id: ConnectionId) {
    let alive = Arc::new(AtomicBool::new(true));
    loop {
        let Ok((send, recv)) = connection.accept_bi().await else {
            break;
        };
        // One stream, one task: a peer that opens a stream and stalls it holds
        // only that task, not the loop that serves its registration refresh.
        let shared = Arc::clone(shared);
        let connection = connection.clone();
        let runtime = Arc::clone(&shared.runtime);
        let alive = Arc::clone(&alive);
        let caller = caller.clone();
        runtime.spawn(Box::pin(async move {
            exchange(&shared, &connection, &alive, &caller, id, send, recv).await;
        }));
    }
    // A stream accepted just before the close may still be read by its task after
    // this point. The flag is set before the disconnect, and `handle` reads it
    // under the registry lock, so an exchange either sees the connection gone or
    // has its registration removed by the disconnect that follows.
    alive.store(false, Ordering::Release);
    lock(&shared.registry).disconnect(id);
    lock(&shared.connections).remove(&id);
    // A tunnel request this connection was waiting on goes with it: its streams are
    // reset by the drop, which is what the peer sees as the request it can retry.
    lock(&shared.pending).retain(|_, (waiter, _, _)| *waiter != id);
}

async fn exchange(
    shared: &Arc<Shared>,
    connection: &Connection,
    alive: &AtomicBool,
    caller: &PublicKey,
    id: ConnectionId,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    let frame = match timeout(&*shared.runtime, EXCHANGE_TIMEOUT, Frame::read(&mut recv)).await {
        Some(Ok(frame)) => frame,
        // A reset or a lost connection is a dead exchange: there is nobody left
        // to answer, and a refusal would be written into a closed stream.
        Some(Err(BeaconError::Unavailable)) => return,
        Some(Err(_)) => {
            answer(shared, &mut send, Response::Refused(Refusal::Malformed)).await;
            return;
        }
        None => {
            answer(shared, &mut send, Response::Refused(Refusal::Slow)).await;
            return;
        }
    };
    match handle(shared, connection, alive, caller, id, &frame) {
        Some(Action::Reply(response)) => answer(shared, &mut send, response).await,
        Some(Action::Deliver {
            connection: target,
            peer,
            frame,
        }) => relay(shared, send, target, peer, frame),
        Some(Action::Pair { key, carried }) => {
            // The side that asked first may have gone in the instant before this request was
            // handled: its streams are then dead, and pairing would spend this side's whole
            // handshake on them. A connection that has closed is not a side to pair with.
            let asking = lock(&shared.connections)
                .get(&carried.first)
                .is_some_and(|connection| connection.close_reason().is_none());
            // The entry was removed under the registry lock, so the streams are this task's to
            // take — but only the ones that asked first, and only if they are published yet.
            let theirs = asking
                .then(|| take(&shared.pending, key, carried.first))
                .flatten();
            if let Some((their_send, their_recv)) = theirs {
                tunnel(shared, key, carried, (send, recv), (their_send, their_recv)).await;
            } else {
                // The side that asked has not published its streams yet, or has gone: it
                // answers the same refusal to itself when it looks, and this side's slot is
                // free again.
                lock(&shared.registry).tunnel_ended(key, carried);
                answer(
                    shared,
                    &mut send,
                    Response::Refused(Refusal::TunnelNotAsked),
                )
                .await;
            }
        }
        Some(Action::Wait { key }) => wait(shared, id, key, send, recv).await,
        None => {}
    }
}

/// Take the streams filed under `key`, if they are `id`'s.
///
/// The map is shared by both sides of a pair, and a connection that goes away can leave its
/// entry behind for an instant, so a caller takes only what it can prove is its own.
fn take(
    pending: &Mutex<HashMap<(PeerId, PeerId), WaitingStreams>>,
    key: (PeerId, PeerId),
    id: ConnectionId,
) -> Option<(SendStream, RecvStream)> {
    let mut pending = lock(pending);
    if !pending
        .get(&key)
        .is_some_and(|(waiter, _, _)| *waiter == id)
    {
        return None;
    }
    pending.remove(&key).map(|(_, send, recv)| (send, recv))
}

/// Hold a tunnel request for [`TUNNEL_CONSENT`], then answer it if the peer never
/// asked.
///
/// The streams are published for the pairing side before the wait, so the two sides
/// meet on whichever of them asks second. The registry is asked again right after they are
/// published: a peer that asked in the instant before found nothing to pair with and was
/// answered [`Refusal::TunnelNotAsked`], and this side then answers the same instead of
/// waiting out the window. A side that pairs takes the streams from the map and answers on
/// them; a side that gave up takes them back and answers `TunnelNotAsked`.
async fn wait(
    shared: &Arc<Shared>,
    id: ConnectionId,
    key: (PeerId, PeerId),
    send: SendStream,
    recv: RecvStream,
) {
    let mut ours = Some((send, recv));
    let published = {
        let mut pending = lock(&shared.pending);
        match pending.entry(key) {
            // A peer's request that published first owns the pair: this side is the one nobody
            // is waiting for.
            Entry::Occupied(_) => false,
            Entry::Vacant(slot) => {
                let (send, recv) = ours.take().expect("the streams are published once");
                slot.insert((id, send, recv));
                true
            }
        }
    };
    if !published {
        let (mut send, _recv) = ours.take().expect("unpublished streams are this task's");
        answer(
            shared,
            &mut send,
            Response::Refused(Refusal::TunnelNotAsked),
        )
        .await;
        return;
    }
    if !lock(&shared.registry).waiting(key, id) {
        // The peer asked in the instant before these streams were published and was answered as
        // one nobody had asked for. This side answers the same, and both ask again.
        if let Some((mut send, _recv)) = take(&shared.pending, key, id) {
            answer(
                shared,
                &mut send,
                Response::Refused(Refusal::TunnelNotAsked),
            )
            .await;
        }
        return;
    }
    // The client may abandon the request: its own stage bound passes, and it drops the streams
    // and closes its connection. Watching the connection ends this wait at once, so a peer that
    // asks in this window is not paired with streams nobody will answer on.
    let connection = lock(&shared.connections).get(&id).cloned();
    if let Some(connection) = connection {
        let _ = timeout(&*shared.runtime, TUNNEL_CONSENT, connection.closed()).await;
    } else {
        sleep(&*shared.runtime, TUNNEL_CONSENT).await;
    }
    let mine = {
        let mut registry = lock(&shared.registry);
        if registry.give_up(key, id) {
            take(&shared.pending, key, id)
        } else {
            None
        }
    };
    let Some((mut send, _recv)) = mine else {
        // The peer asked and is answering on these streams: this side's bytes are
        // already the other task's to copy.
        return;
    };
    answer(
        shared,
        &mut send,
        Response::Refused(Refusal::TunnelNotAsked),
    )
    .await;
}

/// Carry one paired tunnel until either side stops.
///
/// Each side's streams are the beacon's copy of the other's: `mine.1` is what this
/// caller wrote and `theirs.0` is where the peer reads it, and the other direction is
/// the same pair the other way round. `carried` is the registry's own record of the two
/// connections, handed back to it when the tunnel ends. Both answers are written before a byte is
/// copied, and both directions are paced and bounded by [`TUNNEL_RATE`] and [`TUNNEL_QUOTA`]. The
/// beacon reads nothing it copies: the bytes are the pair's own encrypted connection.
async fn tunnel(
    shared: &Arc<Shared>,
    key: (PeerId, PeerId),
    carried: Carried,
    mine: (SendStream, RecvStream),
    theirs: (SendStream, RecvStream),
) {
    let (mut mine_send, mine_recv) = mine;
    let (mut their_send, their_recv) = theirs;
    let ready = Response::Tunneled.encode();
    let answered = async {
        let first = timeout(
            &*shared.runtime,
            EXCHANGE_TIMEOUT,
            wire::write_open(&mut mine_send, &ready),
        )
        .await;
        let second = timeout(
            &*shared.runtime,
            EXCHANGE_TIMEOUT,
            wire::write_open(&mut their_send, &ready),
        )
        .await;
        matches!(first, Some(Ok(()))) && matches!(second, Some(Ok(())))
    };
    if !answered.await {
        lock(&shared.registry).tunnel_ended(key, carried);
        return;
    }
    // Both directions run in this task, so the pair's slot is freed only when neither is
    // moving bytes any more: a fresh tunnel for the same pair cannot overlap the old one's
    // last direction.
    let now = shared.runtime.now();
    let rate = shared.tunnel_rate.load(Ordering::Relaxed);
    let quota = shared.tunnel_quota.load(Ordering::Relaxed);
    both(
        copy(
            Arc::clone(&shared.runtime),
            their_recv,
            mine_send,
            Budget::new(now, quota, rate),
            rate,
        ),
        copy(
            Arc::clone(&shared.runtime),
            mine_recv,
            their_send,
            Budget::new(now, quota, rate),
            rate,
        ),
    )
    .await;
    lock(&shared.registry).tunnel_ended(key, carried);
}

/// Run both directions of one tunnel to their ends.
///
/// A direction that hits the beacon's byte limit resets the stream with the limit's code and
/// stops the writer's stream with it, which is how each end learns the limit rather than a
/// dead link; a direction whose machine goes away says so with [`TUNNEL_PEER_GONE_CODE`], so the
/// side that survives does not name the beacon for an end the pair caused. Nothing else is said:
/// the beacon writes no bytes of its own inside a tunnel, and the connection is left to close
/// when the pair's own does.
async fn both(first: impl Future<Output = ()>, second: impl Future<Output = ()>) {
    let mut first = std::pin::pin!(first);
    let mut second = std::pin::pin!(second);
    let mut done = [false, false];
    std::future::poll_fn(|context| {
        if !done[0] && first.as_mut().poll(context).is_ready() {
            done[0] = true;
        }
        if !done[1] && second.as_mut().poll(context).is_ready() {
            done[1] = true;
        }
        if done[0] && done[1] {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

/// How much of a tunnel's quota is left, and the token bucket that paces it, for one
/// direction.
struct Budget {
    remaining: u64,
    /// Bytes this direction may write right now, refilled by the rate as time passes.
    credit: u64,
    /// The runtime instant `credit` was last refilled from.
    last: std::time::Instant,
}

impl Budget {
    fn new(now: std::time::Instant, quota: u64, rate: u64) -> Self {
        Self {
            remaining: quota,
            // One burst of credit to begin with, so a quiet tunnel's first bytes are not
            // delayed and a busy one settles at the rate.
            credit: rate.saturating_mul(TUNNEL_BURST.as_secs()),
            last: now,
        }
    }

    /// Refill the bucket from the time that has passed, never past one burst.
    fn refill(&mut self, now: std::time::Instant, rate: u64) {
        let elapsed = now.saturating_duration_since(self.last);
        self.last = now;
        let added = u64::try_from(u128::from(rate) * elapsed.as_nanos() / 1_000_000_000)
            .unwrap_or(u64::MAX);
        self.credit = self
            .credit
            .saturating_add(added)
            .min(rate.saturating_mul(TUNNEL_BURST.as_secs()));
    }
}

/// Copy one direction, pacing it and stopping at the quota.
///
/// The pacing is a token bucket refilled by [`TUNNEL_RATE`], so a tunnel's average is the rate
/// and a burst of one second is the most it may send at once: an idle tunnel cannot bank an
/// hour of credit and then spend it.
async fn copy(
    runtime: Arc<dyn Runtime>,
    mut from: RecvStream,
    mut to: SendStream,
    mut budget: Budget,
    rate: u64,
) {
    let rate = rate.max(1);
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        let read = match from.read(&mut buffer).await {
            Ok(Some(read)) => read,
            // The machine at this end finished writing: the far side reads the end of the bytes
            // and nothing else.
            Ok(None) => {
                let _ = to.finish();
                return;
            }
            // It went away instead. The other direction's stream says so with its own code, so
            // the side that survives does not read this as the beacon going away.
            Err(_) => {
                let _ = to.reset(quinn::VarInt::from_u32(TUNNEL_PEER_GONE_CODE));
                return;
            }
        };
        let read = u64::try_from(read).unwrap_or(u64::MAX);
        if read > budget.remaining {
            // The quota is spent: reset both ends so neither side waits for bytes
            // that will not come, and let the peer name the limit.
            let _ = to.reset(quinn::VarInt::from_u32(TUNNEL_LIMIT_CODE));
            let _ = from.stop(quinn::VarInt::from_u32(TUNNEL_LIMIT_CODE));
            return;
        }
        budget.remaining -= read;
        budget.refill(runtime.now(), rate);
        if budget.credit < read {
            let short = read - budget.credit;
            let wait = Duration::from_nanos(
                u64::try_from(u128::from(short) * 1_000_000_000 / u128::from(rate))
                    .unwrap_or(u64::MAX),
            );
            sleep(&*runtime, wait).await;
            budget.credit = 0;
            budget.last = runtime.now();
        } else {
            budget.credit -= read;
        }
        if to
            .write_all(&buffer[..usize::try_from(read).unwrap_or(0)])
            .await
            .is_err()
        {
            // The machine at the far end has gone: the writer's stream is told the same thing,
            // so it does not name the beacon for an end the pair caused.
            let _ = from.stop(quinn::VarInt::from_u32(TUNNEL_PEER_GONE_CODE));
            return;
        }
    }
}

fn handle(
    shared: &Shared,
    connection: &Connection,
    alive: &AtomicBool,
    caller: &PublicKey,
    id: ConnectionId,
    frame: &Frame,
) -> Option<Action> {
    if frame.require_version().is_err() {
        return Some(Action::Reply(Response::Refused(Refusal::VersionMismatch)));
    }
    let request = match Request::decode(frame) {
        Ok(request) => request,
        Err(BeaconError::UnknownMessage(_)) => {
            return Some(Action::Reply(Response::Refused(Refusal::UnknownMessage)));
        }
        Err(BeaconError::PayloadTooLarge(_)) => {
            return Some(Action::Reply(Response::Refused(Refusal::PayloadTooLarge)));
        }
        Err(_) => return Some(Action::Reply(Response::Refused(Refusal::Malformed))),
    };
    // The liveness check and the insert happen under the same lock the
    // disconnect takes, so a request read on a connection that has just gone is
    // dropped instead of registering an id nothing can reach.
    let mut registry = lock(&shared.registry);
    if !alive.load(Ordering::Acquire) {
        return None;
    }
    Some(registry.handle(
        caller,
        id,
        connection.remote_address(),
        shared.clock.now(),
        request,
    ))
}

/// Hand one frame to a live connection, then answer the sender, in a task of its
/// own: the sender's loop goes straight back to serving its own requests.
///
/// The write is bounded by [`EXCHANGE_TIMEOUT`]. A recipient that never reads its
/// streams stops granting stream credit, so a push that cannot complete answers
/// `UnknownPeer` — never leaving the sender waiting on a third party. Nothing is
/// forgotten: the recipient's registration is its own, and a failed push says
/// nothing about whether it is still there. `Delivered` means the frame was written
/// to the recipient's connection, not that its application read it: delivery is
/// at-least-once, and idempotency belongs to whatever the payload sets up.
fn relay(
    shared: &Arc<Shared>,
    mut send: SendStream,
    target: ConnectionId,
    peer: PeerId,
    frame: Vec<u8>,
) {
    let shared = Arc::clone(shared);
    let runtime = Arc::clone(&shared.runtime);
    runtime.spawn(Box::pin(async move {
        let recipient = lock(&shared.connections).get(&target).cloned();
        let delivered = match recipient {
            Some(recipient) => {
                timeout(&*shared.runtime, EXCHANGE_TIMEOUT, push(&recipient, &frame)).await
                    == Some(Ok(()))
            }
            None => false,
        };
        let response = if delivered {
            Response::Delivered
        } else {
            Response::UnknownPeer(peer)
        };
        answer(&shared, &mut send, response).await;
    }));
}

/// Write one answer, bounded: a peer that never reads cannot park the task.
async fn answer(shared: &Shared, send: &mut SendStream, response: Response) {
    let bytes = response.encode();
    let _ = timeout(
        &*shared.runtime,
        EXCHANGE_TIMEOUT,
        wire::write(send, &bytes),
    )
    .await;
}

async fn push(connection: &Connection, frame: &[u8]) -> Result<(), ()> {
    let mut send = connection.open_uni().await.map_err(|_| ())?;
    send.write_all(frame).await.map_err(|_| ())?;
    send.finish().map_err(|_| ())
}

/// The caller's key, as the handshake proved it. Under raw public keys the single certificate is
/// the 1334-byte SubjectPublicKeyInfo, so the caller is the key itself — and its name is the
/// digest of it — never a value the request carried.
fn caller_of(connection: &Connection) -> Option<PublicKey> {
    let identity = connection.peer_identity()?;
    let certificates = identity.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    PublicKey::from_spki(certificates.first()?.as_ref())
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("beacon state is not poisoned")
}
