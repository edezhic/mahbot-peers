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
//! read. What bounds it is [`TUNNEL_RATE`] per direction, [`TUNNEL_QUOTA`] per
//! direction — a rate so one pair cannot take the beacon's link, and a quota larger
//! than the largest transfer the peer layer allows, so no transfer is refused for
//! being large — and [`TUNNEL_HOLD`], the time a place is held without the tunnel
//! carrying bytes. A carried place is free again in exactly three ways: either
//! machine's connection to the beacon ends, a direction passes [`TUNNEL_QUOTA`], or
//! the tunnel carries nothing for [`TUNNEL_HOLD`]. The last is what makes a place
//! cost something. It used to cost nothing: the pair's keep-alives — a few hundred
//! bytes every ten seconds — travel through the tunnel as real bytes, so a quiet pair
//! kept its place for as long as it kept its connection, at no charge to itself and at
//! the cost of the place to everyone else. Every [`TUNNEL_CREDIT_BYTES`] a tunnel
//! actually carries now extends its hold by another [`TUNNEL_HOLD`], so a pair that is
//! moving bytes keeps its place and a pair that is not spends it; the keep-alives alone
//! never reach the credit, which is the point.
//!
//! A transfer that is stalled is never charged away underneath itself: the hold outlasts the peer
//! layer's own stall bound, as the assertion below pins. A slow transfer is not so protected —
//! [`TUNNEL_CREDIT_BYTES`] states which ones spend their place — and when one does, its connection
//! drops, its recovery dials again, and it resumes from the offset the receiving machine states, so
//! what it loses is time and not bytes.
//!
//! The cap on carried tunnels is [`crate::core::MAX_TUNNELS`] and on waiting requests in all
//! [`crate::core::MAX_PENDING_TUNNELS`], both ceilings on a machine with enough memory. One asking
//! identity may be a side of one in [`crate::core::CARRIED_SHARE`] of the connections the beacon
//! serves as carried tunnels and hold one in [`crate::core::PENDING_SHARE`] of them as waiting
//! requests — [`crate::core::MAX_CARRIED_PER_CALLER`] and
//! [`crate::core::MAX_PENDING_PER_CALLER`] at the fixed ceiling — and a request waits at most
//! [`crate::core::TUNNEL_CONSENT`] for its peer, and ends sooner when the machine that asked has
//! gone. A carried tunnel keeps its place while the pair's connection lives, while it carries
//! less than its quota and while it keeps carrying bytes — so the cap is a cap on pairs carried
//! at once, and a place is not held for ever by a pair that has stopped using it. The two tunnel
//! caps sit inside [`crate::capacity::MAX_CONNECTIONS`] on a machine with enough memory: a waiting
//! request is one machine's connection and a carried tunnel is two, so both caps at once come to
//! 768 connections — 512 requests and 128 pairs — which the beacon's 1024 serves, leaving room for
//! the machines that are only registered. A machine with less memory serves fewer connections,
//! and every cap it serves follows from that: the global tunnel and waiting caps are bounded by the
//! connections they consume, the shares one identity may take are proportions of the count, and the
//! count itself comes from [`crate::capacity::Capacity`], a quarter of the machine's memory at one
//! window in each direction per connection.
//!
//! The count is a hard cap: a connection past it is closed with [`FULL_CODE`], which a client
//! reads as the beacon being full, and only a bounded number are taken at a time to say it,
//! because the transport's own refusal is what a beacon that is stopping sends too. Past that bound
//! the endpoint refuses the connection with QUIC's `CONNECTION_REFUSED`, which says no more than
//! that it was refused. Everything already admitted keeps running, and the beacon does not grow
//! past its share of the memory — the transport's own per-connection overhead and the operating
//! system's socket buffers are small, bounded, and not counted.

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
    BeaconError, FULL_CODE, FULL_REASON, Frame, Refusal, Request, Response, TUNNEL_EXPIRED_CODE,
    TUNNEL_LIMIT_CODE, TUNNEL_PEER_GONE_CODE, TUNNEL_STREAM_WINDOW, sleep,
};
use quinn::{Connection, Endpoint, RecvStream, Runtime, SendStream};
use rustls::pki_types::CertificateDer;

use crate::capacity::{Capacity, TUNNEL_COPY_BYTES};
use crate::clock::Clock;
use crate::core::{Action, Carried, ConnectionId, Registry, TUNNEL_CONSENT};

/// How long one exchange may take: reading a request, writing an answer, or
/// handing a frame to a recipient. The runtime's timer measures it, so a test
/// moves it and the server never reads a clock of its own. An introduction passes
/// through all three in sequence, so the client's request bound is more than three
/// times this one and a live but slow beacon is not reported as dead; the
/// harness's recorded case `deadlines_are_ordered` pins the ordering.
pub const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(3);

/// The most connections the beacon takes just to tell a peer it is full.
///
/// Saying "full" needs the handshake: the transport's own refusal is what a beacon that is
/// stopping sends too, so it cannot say it. That is work a refusal exists to avoid, so only this
/// many are taken at once; past it the endpoint refuses cheaply and a peer learns no more than
/// that it was refused. The bound is what keeps an attacker from making the beacon do the
/// handshake it would otherwise spend on a machine it serves.
const REFUSALS_IN_FLIGHT: usize = 16;

/// How long an orderly shutdown waits, after [`close`], for the endpoint to be finished with its
/// connections — quinn's `wait_idle`, the good-faith effort its own documentation asks for before
/// a process exits, so the closes are sent rather than cut off with the runtime.
///
/// It is bounded because a process that will not exit is one a service manager kills, which is
/// the wait this removes: a close still in flight at the bound is abandoned, and the client that
/// missed it waits its own bound as it does today.
pub const SHUTDOWN_BOUND: Duration = Duration::from_secs(5);

/// What every connection is closed with when the beacon is going away; the code beside it is zero,
/// the transport's ordinary close rather than [`FULL_CODE`]'s answer that the beacon is full.
const SHUTDOWN_REASON: &[u8] = b"the beacon is shutting down";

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

/// How long a carried place is held without the tunnel carrying bytes.
///
/// A place used to be free to hold: it lived as long as the pair's connection, and the pair's
/// keep-alives — a few hundred bytes every ten seconds — travel through the tunnel as real
/// bytes, so a quiet pair held a place for ever at no cost to itself and at the cost of the place
/// to every pair that needed the fallback. The hold is what a place costs in time: a tunnel that
/// carries nothing for it is reset and its place goes back.
pub const TUNNEL_HOLD: Duration = Duration::from_secs(300);

/// How many bytes a tunnel must carry to earn another [`TUNNEL_HOLD`]: every whole chunk
/// actually carried extends the hold, counted from the bytes that earned it.
///
/// It is what separates a pair that is using its place from one that is only keeping it:
/// keep-alives alone are a few hundred bytes every ten seconds and never reach a chunk. The stall
/// bound the peer layer holds a transfer to is a bound on no progress at all, not on a chunk per
/// hold, so a transfer moving less than one chunk per [`TUNNEL_HOLD`] — below about 218 bytes a
/// second — does spend its place and is dialled again; it resumes from the offset the receiving
/// machine states, so it loses time and no bytes.
pub const TUNNEL_CREDIT_BYTES: u64 = mahbot_peers::internals::peer::TRANSFER_CHUNK as u64;

// One hold's credit is no more than the progress one stall bound allows, and the hold outlasts that
// bound: a transfer that moves a chunk within every stall bound earns the next hold before this one
// runs out, and one that stalls for the whole of its bound is never charged away at all. A transfer
// slower than that does spend its place; TUNNEL_CREDIT_BYTES states which ones do.
const _: () = assert!(
    TUNNEL_HOLD.as_secs() > mahbot_peers::internals::peer::TRANSFER_STALL.as_secs()
        && TUNNEL_CREDIT_BYTES * mahbot_peers::internals::peer::TRANSFER_STALL.as_secs()
            <= (mahbot_peers::internals::peer::TRANSFER_CHUNK as u64) * TUNNEL_HOLD.as_secs(),
    "a tunnel's hold is shorter than the peer layer's stall bound, or one hold's credit is more \
     than the progress one stall bound allows"
);

// The same rule for one action: a request waits at most its budget for an outcome, and a request
// is a few frames rather than a stream of bytes, so the hold must outlast the whole budget or an
// action that is merely slow would be cut off by the beacon rather than by its own bound.
const _: () = assert!(
    TUNNEL_HOLD.as_secs() > mahbot_peers::internals::peer::ACTION_BUDGET.as_secs(),
    "a tunnel's hold is shorter than one action's budget: a slow action would lose its place"
);

/// The beacon, bound to one endpoint, one runtime and one clock.
pub struct BeaconServer {
    endpoint: Endpoint,
    shared: Arc<Shared>,
    capacity: Capacity,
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
    /// inspect, as many connections as `capacity` allows. The endpoint carries the beacon's TLS
    /// configuration, so its key is the key clients pin; the runtime is where every task is
    /// spawned. `capacity` is the host's memory rule, derived by [`Capacity::of`] from the figure
    /// the program that runs the beacon supplies.
    #[must_use]
    pub fn new(
        endpoint: Endpoint,
        runtime: Arc<dyn Runtime>,
        clock: Arc<dyn Clock>,
        registry: Arc<Mutex<Registry>>,
        capacity: Capacity,
    ) -> Self {
        let shared = Arc::new(Shared {
            runtime,
            clock,
            registry,
            connections: Arc::new(Mutex::new(HashMap::new())),
            tunnel_rate: AtomicU64::new(TUNNEL_RATE),
            tunnel_quota: AtomicU64::new(TUNNEL_QUOTA),
            pending: Mutex::new(HashMap::new()),
        });
        Self {
            endpoint,
            shared,
            capacity,
        }
    }

    /// Serve at most `max` connections at once; a further one is refused. An explicit limit means
    /// what it says, and the capacity's own figure caps it rather than replacing it: the smaller of
    /// the two is what the beacon serves.
    #[must_use]
    pub fn with_max_connections(mut self, max: usize) -> Self {
        self.capacity = self.capacity.capped(max);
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

    /// Accept and serve until the endpoint closes, then wait, at most [`SHUTDOWN_BOUND`], for the
    /// endpoint to go idle. Answers whether it went idle within the bound.
    ///
    /// Each incoming connection is handed to its own task before its handshake is
    /// awaited, so a peer that stalls mid-handshake cannot delay the next one; the
    /// handshake itself is bounded, so it cannot hold its slot either. A connection past the
    /// capacity is told so: a bounded number are taken at a time and closed with [`FULL_CODE`], and
    /// past that the endpoint refuses them with QUIC's `CONNECTION_REFUSED`. Nothing already
    /// admitted is disturbed to make room for one.
    pub async fn run(self) -> bool {
        // The registry's per-identity shares are proportions of what the beacon serves, so it
        // learns the count once, before the first admission.
        lock(&self.shared.registry).serve(self.capacity.connections());
        let shared = self.shared;
        let serving = Arc::new(AtomicUsize::new(0));
        let refusals = Arc::new(AtomicUsize::new(0));
        let mut next = 0u64;
        while let Some(incoming) = self.endpoint.accept().await {
            if serving.load(Ordering::Relaxed) >= self.capacity.connections() {
                // The endpoint's own refusal is what a beacon that is stopping sends too, so it
                // cannot say "full"; the close below can. Taking the handshake to say it is work a
                // refusal exists to avoid, so it is bounded.
                if refusals.fetch_add(1, Ordering::Relaxed) >= REFUSALS_IN_FLIGHT {
                    refusals.fetch_sub(1, Ordering::Relaxed);
                    incoming.refuse();
                    continue;
                }
                let slot = Slot(Arc::clone(&refusals));
                let shared = Arc::clone(&shared);
                let runtime = Arc::clone(&shared.runtime);
                runtime.spawn(Box::pin(async move {
                    let _slot = slot;
                    let Some(Ok(connection)) =
                        timeout(&*shared.runtime, EXCHANGE_TIMEOUT, async move {
                            incoming.accept()?.await
                        })
                        .await
                    else {
                        return;
                    };
                    connection.close(FULL_CODE.into(), FULL_REASON);
                }));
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
        timeout(&*shared.runtime, SHUTDOWN_BOUND, self.endpoint.wait_idle())
            .await
            .is_some()
    }
}

/// Tell every connection the beacon is going away and stop accepting: what a stop signal runs.
pub fn close(endpoint: &Endpoint) {
    endpoint.close(0u32.into(), SHUTDOWN_REASON);
}

/// Keep one count raised until the task that raised it ends, whatever ended it: an admitted
/// connection's place, or one of the bounded refusal handshakes.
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
/// copied, and both directions are paced and bounded by [`TUNNEL_RATE`] and [`TUNNEL_QUOTA`] and
/// charged against the one [`Hold`] they share. The beacon reads nothing it copies: the bytes are
/// the pair's own encrypted connection.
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
    // Both directions run in this task, so the pair's slot is freed only when both have ended —
    // by their machines, by the quota, or by the hold running out — and a fresh tunnel for the
    // same pair cannot overlap the old one's last direction.
    let now = shared.runtime.now();
    let rate = shared.tunnel_rate.load(Ordering::Relaxed);
    let quota = shared.tunnel_quota.load(Ordering::Relaxed);
    // One hold for both directions: the place belongs to the pair, not to a direction, so a byte
    // carried either way pays for it.
    let hold = Mutex::new(Hold::new(now));
    both(
        copy(
            Arc::clone(&shared.runtime),
            their_recv,
            mine_send,
            Budget::new(now, quota, rate),
            rate,
            &hold,
        ),
        copy(
            Arc::clone(&shared.runtime),
            mine_recv,
            their_send,
            Budget::new(now, quota, rate),
            rate,
            &hold,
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
/// side that survives does not name the beacon for an end the pair caused; and a tunnel whose
/// hold ran out resets both streams with [`TUNNEL_EXPIRED_CODE`], so the pair learns that its
/// place is gone rather than waiting for bytes that will not come. Nothing else is said:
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

/// What one carried place has left before the beacon charges it away, for both directions.
///
/// The deadline is the injected runtime's instant, never a clock read here, so a test moves the
/// hold by moving time. Bytes are what pay for it: every [`TUNNEL_CREDIT_BYTES`] the tunnel
/// actually carries moves the deadline a whole [`TUNNEL_HOLD`] further on, so the holds a pair has
/// are the ones its bytes earned, and a tunnel that carries nothing earns none.
struct Hold {
    /// The instant the place is charged away unless the tunnel carries more bytes.
    deadline: std::time::Instant,
    /// Bytes carried since the last whole [`TUNNEL_CREDIT_BYTES`] was earned.
    carried: u64,
}

impl Hold {
    fn new(now: std::time::Instant) -> Self {
        Self {
            deadline: now + TUNNEL_HOLD,
            carried: 0,
        }
    }

    /// How long the place is still held, measured from `now`.
    fn remaining(&self, now: std::time::Instant) -> Duration {
        self.deadline.saturating_duration_since(now)
    }

    /// Charge `bytes` the tunnel carried, extending the hold by one [`TUNNEL_HOLD`] for each whole
    /// [`TUNNEL_CREDIT_BYTES`] they complete.
    fn charge(&mut self, now: std::time::Instant, bytes: u64) {
        self.carried = self.carried.saturating_add(bytes);
        while self.carried >= TUNNEL_CREDIT_BYTES {
            self.carried -= TUNNEL_CREDIT_BYTES;
            self.deadline = self.deadline.max(now) + TUNNEL_HOLD;
        }
    }
}

/// Copy one direction, pacing it, stopping at the quota and charged against the pair's hold.
///
/// The pacing is a token bucket refilled by [`TUNNEL_RATE`], so a tunnel's average is the rate
/// and a burst of one second is the most it may send at once: an idle tunnel cannot bank an
/// hour of credit and then spend it. Each read waits at most what the hold has left, and a wait
/// that ends is read against the hold again before the place is charged away — the other
/// direction may have paid for it in the meantime — so a tunnel that carries nothing for a whole
/// hold is reset with [`TUNNEL_EXPIRED_CODE`] rather than sitting on its place.
async fn copy(
    runtime: Arc<dyn Runtime>,
    mut from: RecvStream,
    mut to: SendStream,
    mut budget: Budget,
    rate: u64,
    hold: &Mutex<Hold>,
) {
    let rate = rate.max(1);
    let mut buffer =
        vec![0u8; usize::try_from(TUNNEL_COPY_BYTES).expect("a copy buffer fits a usize")];
    loop {
        let left = lock(hold).remaining(runtime.now());
        // A read that is ready in the instant the hold runs out would copy its bytes and keep the
        // place alive on a trickle that never earns a hold, so a hold with nothing left is charged
        // before the read: no hold, no bytes.
        let read = if left.is_zero() {
            None
        } else {
            timeout(&*runtime, left, from.read(&mut buffer)).await
        };
        let read = match read {
            Some(Ok(Some(read))) => read,
            // The machine at this end finished writing: the far side reads the end of the bytes
            // and nothing else.
            Some(Ok(None)) => {
                let _ = to.finish();
                return;
            }
            // It went away instead. The other direction's stream says so with its own code, so
            // the side that survives does not read this as the beacon going away.
            Some(Err(_)) => {
                let _ = to.reset(quinn::VarInt::from_u32(TUNNEL_PEER_GONE_CODE));
                return;
            }
            // The wait ended with no bytes, and the hold may have run out. The other direction can
            // have paid for another hold while this one waited — a transfer that only sends
            // extends the place from the side that is moving — so the hold is read again before
            // the place is charged away.
            None => {
                if !lock(hold).remaining(runtime.now()).is_zero() {
                    continue;
                }
                // Nothing was carried for the whole hold, so the beacon stops carrying the pair
                // and both streams say which end this is: the pair knows its place is gone rather
                // than waiting for bytes that will not come.
                let _ = to.reset(quinn::VarInt::from_u32(TUNNEL_EXPIRED_CODE));
                let _ = from.stop(quinn::VarInt::from_u32(TUNNEL_EXPIRED_CODE));
                return;
            }
        };
        let read = u64::try_from(read).unwrap_or(u64::MAX);
        lock(hold).charge(runtime.now(), read);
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
