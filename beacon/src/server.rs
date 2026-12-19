//! The QUIC side: accept a connection, answer one frame per stream, push introductions, and carry a
//! pair's bytes when both machines have asked. The endpoint, the runtime and the clock are the
//! caller's, so this module creates no socket, executor or clock of its own. A tunnel is one stream
//! of each machine, paired, carrying the pair's own encrypted QUIC connection, which the beacon
//! cannot read. The server asks a caller for no key at all: it knows nobody behind a handle.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::Poll;
use std::time::Duration;

use mahbot_peers::internals::beacon::Handle;
use mahbot_peers::internals::beacon::timeout;
use mahbot_peers::internals::beacon::wire;
use mahbot_peers::internals::beacon::{
    BeaconError, FULL_CODE, FULL_REASON, Frame, Refusal, Request, Response, TUNNEL_EXPIRED_CODE,
    TUNNEL_LIMIT_CODE, TUNNEL_PEER_GONE_CODE, TUNNEL_STREAM_WINDOW, sleep,
};
use mahbot_peers::internals::net::InFlight;
use mahbot_peers::internals::peer::{ACCEPT_IN_FLIGHT, handshake_rate};
use mahbot_peers::internals::rate::Rate;
use quinn::{Connection, Endpoint, RecvStream, Runtime, SendStream};

use crate::capacity::{Capacity, TUNNEL_COPY_BYTES};
use crate::clock::Clock;
use crate::core::{Action, Carried, ConnectionId, Registry, TUNNEL_CONSENT};

/// An introduction passes through three of these, so the client's bound is more than three times
/// it.
pub const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(3);

/// Saying "full" needs the handshake, which is work a refusal exists to avoid, so this many at
/// once.
const REFUSALS_IN_FLIGHT: usize = 16;

/// Bounded because a process that will not exit is one a service manager kills.
pub const SHUTDOWN_BOUND: Duration = Duration::from_secs(5);

const SHUTDOWN_REASON: &[u8] = b"the beacon is shutting down";

/// One pair is paced rather than allowed to take the beacon's one link: 4 MiB/s carries the largest
/// transfer the peer layer allows in about four minutes. The window below makes that pace
/// reachable.
pub const TUNNEL_RATE: u64 = 4 * 1024 * 1024;

/// A quarter second of [`TUNNEL_RATE`]: the window a tunnel needs for the pace to be reachable.
const _: () = assert!(
    TUNNEL_STREAM_WINDOW >= TUNNEL_RATE / 4,
    "a tunnel's window must hold a quarter second of the rate it advertises"
);

/// Four maximal files each direction, so a file that size is never refused for being large.
pub const TUNNEL_QUOTA: u64 = 4 * 1024 * 1024 * 1024;

const _: () = assert!(TUNNEL_QUOTA >= 4 * mahbot_peers::internals::peer::MAX_TRANSFER_BYTES);

const TUNNEL_MAX_FILE: Duration = Duration::from_mins(10);
const _: () = assert!(
    mahbot_peers::internals::peer::MAX_TRANSFER_BYTES / TUNNEL_RATE <= TUNNEL_MAX_FILE.as_secs()
);

/// The pacing is a token bucket, so an idle tunnel cannot bank credit and then spend it.
const TUNNEL_BURST: Duration = Duration::from_secs(1);

/// A tunnel that carries nothing for the hold is reset: the hold is what a place costs in time.
pub const TUNNEL_HOLD: Duration = Duration::from_secs(300);

/// Keep-alives never reach a chunk, so a pair that is only keeping its place spends it.
pub const TUNNEL_CREDIT_BYTES: u64 = mahbot_peers::internals::peer::TRANSFER_CHUNK as u64;

const _: () = assert!(
    TUNNEL_HOLD.as_secs() > mahbot_peers::internals::peer::TRANSFER_STALL.as_secs()
        && TUNNEL_CREDIT_BYTES * mahbot_peers::internals::peer::TRANSFER_STALL.as_secs()
            <= (mahbot_peers::internals::peer::TRANSFER_CHUNK as u64) * TUNNEL_HOLD.as_secs(),
    "a tunnel's hold is shorter than the peer layer's stall bound, or one hold's credit is more \
     than the progress one stall bound allows"
);

const _: () = assert!(
    TUNNEL_HOLD.as_secs() > mahbot_peers::internals::peer::ACTION_BUDGET.as_secs(),
    "a tunnel's hold is shorter than one action's budget: a slow action would lose its place"
);

pub struct BeaconServer {
    endpoint: Endpoint,
    shared: Arc<Shared>,
    capacity: Capacity,
}

type WaitingStreams = (ConnectionId, u64, SendStream, RecvStream);

struct Shared {
    runtime: Arc<dyn Runtime>,
    clock: Arc<dyn Clock>,
    registry: Arc<Mutex<Registry>>,
    connections: Arc<Mutex<HashMap<ConnectionId, Connection>>>,
    tunnel_rate: AtomicU64,
    tunnel_quota: AtomicU64,
    /// The streams of tunnel requests waiting for their peer, filed under the pair.
    pending: Mutex<HashMap<(Handle, Handle), WaitingStreams>>,
    /// The coarse limit on new handshakes, the same shape the machine endpoint applies.
    handshakes: Mutex<Rate<IpAddr>>,
    /// How many handshakes are in flight, bounded like the machine endpoint's accept loop.
    handshakes_in_flight: Arc<AtomicUsize>,
}

impl BeaconServer {
    #[must_use]
    pub fn new(
        endpoint: Endpoint,
        runtime: Arc<dyn Runtime>,
        clock: Arc<dyn Clock>,
        registry: Arc<Mutex<Registry>>,
        capacity: Capacity,
    ) -> Self {
        let now = runtime.now();
        let shared = Arc::new(Shared {
            runtime,
            clock,
            registry,
            connections: Arc::new(Mutex::new(HashMap::new())),
            tunnel_rate: AtomicU64::new(TUNNEL_RATE),
            tunnel_quota: AtomicU64::new(TUNNEL_QUOTA),
            pending: Mutex::new(HashMap::new()),
            handshakes: Mutex::new(handshake_rate(now)),
            handshakes_in_flight: Arc::new(AtomicUsize::new(0)),
        });
        Self {
            endpoint,
            shared,
            capacity,
        }
    }

    /// An explicit limit is capped by the capacity's own figure rather than replacing it.
    #[must_use]
    pub fn with_max_connections(mut self, max: usize) -> Self {
        self.capacity = self.capacity.capped(max);
        self
    }

    #[must_use]
    pub fn with_tunnel_rate(self, bytes: u64) -> Self {
        self.shared.tunnel_rate.store(bytes, Ordering::Relaxed);
        self
    }

    #[must_use]
    pub fn with_tunnel_quota(self, bytes: u64) -> Self {
        self.shared.tunnel_quota.store(bytes, Ordering::Relaxed);
        self
    }

    /// Each connection gets its own task before its handshake is awaited; one past the capacity is
    /// closed with [`FULL_CODE`] or refused with `CONNECTION_REFUSED`.
    pub async fn run(self) -> bool {
        // The registry's per-connection shares are proportions of what the beacon serves.
        lock(&self.shared.registry).serve(self.capacity.connections());
        let shared = self.shared;
        let serving = Arc::new(AtomicUsize::new(0));
        let refusals = Arc::new(AtomicUsize::new(0));
        let mut next = 0u64;
        while let Some(incoming) = self.endpoint.accept().await {
            let Some(place) = InFlight::take(&shared.handshakes_in_flight, ACCEPT_IN_FLIGHT) else {
                incoming.refuse();
                continue;
            };
            let now = shared.runtime.now();
            if !lock(&shared.handshakes).admit(incoming.remote_address().ip(), now) {
                incoming.refuse();
                continue;
            }
            if serving.load(Ordering::Relaxed) >= self.capacity.connections() {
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
                    let accepted = timeout(&*shared.runtime, EXCHANGE_TIMEOUT, async move {
                        incoming.accept()?.await
                    })
                    .await;
                    drop(place);
                    let Some(Ok(connection)) = accepted else {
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
                // quinn has no handshake timeout and cannot abort a half-open connection.
                let accepted = timeout(&*shared.runtime, EXCHANGE_TIMEOUT, async move {
                    incoming.accept()?.await
                })
                .await;
                drop(place);
                let Some(Ok(connection)) = accepted else {
                    return;
                };
                lock(&shared.connections).insert(id, connection.clone());
                serve(&shared, connection, id).await;
            }));
        }
        timeout(&*shared.runtime, SHUTDOWN_BOUND, self.endpoint.wait_idle())
            .await
            .is_some()
    }
}

pub fn close(endpoint: &Endpoint) {
    endpoint.close(0u32.into(), SHUTDOWN_REASON);
}

struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn serve(shared: &Arc<Shared>, connection: Connection, id: ConnectionId) {
    let alive = Arc::new(AtomicBool::new(true));
    loop {
        let Ok((send, recv)) = connection.accept_bi().await else {
            break;
        };
        // One stream, one task: a stalled stream holds only that task, not the registration loop.
        let shared = Arc::clone(shared);
        let connection = connection.clone();
        let runtime = Arc::clone(&shared.runtime);
        let alive = Arc::clone(&alive);
        runtime.spawn(Box::pin(async move {
            exchange(&shared, &connection, &alive, id, send, recv).await;
        }));
    }
    // A stream accepted just before the close may still be read by its task: the flag is set before
    // the disconnect, which `handle` reads under the registry lock.
    alive.store(false, Ordering::Release);
    lock(&shared.registry).disconnect(id);
    lock(&shared.connections).remove(&id);
    // A tunnel request this connection was waiting on goes with it: the drop resets its streams.
    lock(&shared.pending).retain(|_, (waiter, _, _, _)| *waiter != id);
}

async fn exchange(
    shared: &Arc<Shared>,
    connection: &Connection,
    alive: &AtomicBool,
    id: ConnectionId,
    mut send: SendStream,
    mut recv: RecvStream,
) {
    let frame = match timeout(&*shared.runtime, EXCHANGE_TIMEOUT, Frame::read(&mut recv)).await {
        Some(Ok(frame)) => frame,
        // A reset or a lost connection is a dead exchange: there is nobody left to answer.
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
    match handle(shared, connection, alive, id, &frame) {
        Some(Action::Reply(response)) => answer(shared, &mut send, response).await,
        Some(Action::Deliver {
            connection: target,
            peer,
            frame,
        }) => relay(shared, send, target, peer, frame),
        Some(Action::Pair {
            key,
            carried,
            token,
        }) => {
            // The side that asked first may have gone in the instant before this request was
            // handled.
            let asking = lock(&shared.connections)
                .get(&carried.first)
                .is_some_and(|connection| connection.close_reason().is_none());
            // The entry was removed under the registry lock, so only this task's streams are taken.
            let theirs = asking
                .then(|| take(&shared.pending, key, carried.first, token))
                .flatten();
            if let Some((their_send, their_recv)) = theirs {
                tunnel(shared, key, carried, (send, recv), (their_send, their_recv)).await;
            } else {
                // The side that asked has not published its streams yet, or has gone.
                lock(&shared.registry).tunnel_ended(key, carried);
                answer(
                    shared,
                    &mut send,
                    Response::Refused(Refusal::TunnelNotAsked),
                )
                .await;
            }
        }
        Some(Action::Wait { key, token }) => wait(shared, id, key, token, send, recv).await,
        None => {}
    }
}

/// The map is shared by both sides of a pair, so a caller takes only what it can prove is its own.
fn take(
    pending: &Mutex<HashMap<(Handle, Handle), WaitingStreams>>,
    key: (Handle, Handle),
    id: ConnectionId,
    token: u64,
) -> Option<(SendStream, RecvStream)> {
    let mut pending = lock(pending);
    if pending
        .get(&key)
        .is_none_or(|(waiter, held, _, _)| *waiter != id || *held != token)
    {
        return None;
    }
    pending.remove(&key).map(|(_, _, send, recv)| (send, recv))
}

/// The streams are published before the wait, so the two sides meet on whichever asks second.
async fn wait(
    shared: &Arc<Shared>,
    id: ConnectionId,
    key: (Handle, Handle),
    token: u64,
    send: SendStream,
    recv: RecvStream,
) {
    let stopped = send.stopped();
    let mut ours = Some((send, recv));
    let published = {
        let mut pending = lock(&shared.pending);
        match pending.entry(key) {
            // A peer's request that published first owns the pair.
            Entry::Occupied(_) => false,
            Entry::Vacant(slot) => {
                let (send, recv) = ours.take().expect("the streams are published once");
                slot.insert((id, token, send, recv));
                true
            }
        }
    };
    if !published {
        // Another stream already holds the pair's place: this wait cannot be served, and its
        // waiting entry must not linger to block the connection's retry.
        lock(&shared.registry).give_up(key, id, token);
        let (mut send, _recv) = ours.take().expect("unpublished streams are this task's");
        answer(
            shared,
            &mut send,
            Response::Refused(Refusal::TunnelNotAsked),
        )
        .await;
        return;
    }
    if !lock(&shared.registry).waiting(key, id, token) {
        if let Some((mut send, _recv)) = take(&shared.pending, key, id, token) {
            answer(
                shared,
                &mut send,
                Response::Refused(Refusal::TunnelNotAsked),
            )
            .await;
        }
        return;
    }
    // Watching the connection and the requester's receive side ends this wait at once, so no peer
    // is paired with unanswerable streams.
    let connection = lock(&shared.connections).get(&id).cloned();
    let closed = async move {
        match connection {
            Some(connection) => {
                connection.closed().await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    let mut closed = std::pin::pin!(closed);
    let mut stopped = std::pin::pin!(stopped);
    let _ = timeout(
        &*shared.runtime,
        TUNNEL_CONSENT,
        std::future::poll_fn(|context| {
            if closed.as_mut().poll(&mut *context).is_ready()
                || stopped.as_mut().poll(&mut *context).is_ready()
            {
                return Poll::Ready(());
            }
            Poll::Pending
        }),
    )
    .await;
    let mine = {
        let mut registry = lock(&shared.registry);
        if registry.give_up(key, id, token) {
            take(&shared.pending, key, id, token)
        } else {
            None
        }
    };
    let Some((mut send, _recv)) = mine else {
        return;
    };
    answer(
        shared,
        &mut send,
        Response::Refused(Refusal::TunnelNotAsked),
    )
    .await;
}

/// Each side's streams are the beacon's copy of the other's, answered before a byte is copied.
async fn tunnel(
    shared: &Arc<Shared>,
    key: (Handle, Handle),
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
    // Both directions run in this task, so the pair's slot is freed only when both have ended.
    let now = shared.runtime.now();
    let rate = shared.tunnel_rate.load(Ordering::Relaxed);
    let quota = shared.tunnel_quota.load(Ordering::Relaxed);
    // One hold for both directions: the place belongs to the pair, so a byte either way pays for
    // it.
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

/// A direction at the byte limit resets with [`TUNNEL_LIMIT_CODE`], a machine that goes away with
/// [`TUNNEL_PEER_GONE_CODE`], and an expired hold with [`TUNNEL_EXPIRED_CODE`].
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

struct Budget {
    remaining: u64,
    /// Bytes this direction may write right now, refilled by the rate as time passes.
    credit: u64,
    last: std::time::Instant,
}

impl Budget {
    fn new(now: std::time::Instant, quota: u64, rate: u64) -> Self {
        Self {
            remaining: quota,
            // One burst of credit to begin with, so a quiet tunnel's first bytes are not delayed.
            credit: rate.saturating_mul(TUNNEL_BURST.as_secs()),
            last: now,
        }
    }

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

/// The deadline is the injected runtime's instant, never a clock read here. Every
/// [`TUNNEL_CREDIT_BYTES`] carried moves the deadline a whole [`TUNNEL_HOLD`] further on.
struct Hold {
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

    fn remaining(&self, now: std::time::Instant) -> Duration {
        self.deadline.saturating_duration_since(now)
    }

    fn charge(&mut self, now: std::time::Instant, bytes: u64) {
        self.carried = self.carried.saturating_add(bytes);
        while self.carried >= TUNNEL_CREDIT_BYTES {
            self.carried -= TUNNEL_CREDIT_BYTES;
            self.deadline = self.deadline.max(now) + TUNNEL_HOLD;
        }
    }
}

/// A token bucket refilled by [`TUNNEL_RATE`]: one second is the most sent at once, and each read
/// waits at most what the hold has left.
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
        // A hold with nothing left is charged before the read: no hold, no bytes.
        let read = if left.is_zero() {
            None
        } else {
            timeout(&*runtime, left, from.read(&mut buffer)).await
        };
        let read = match read {
            Some(Ok(Some(read))) => read,
            Some(Ok(None)) => {
                let _ = to.finish();
                return;
            }
            // The other direction's stream says so with its own code, so the surviving side does
            // not read this as the beacon going away.
            Some(Err(_)) => {
                let _ = to.reset(quinn::VarInt::from_u32(TUNNEL_PEER_GONE_CODE));
                return;
            }
            None => {
                if !lock(hold).remaining(runtime.now()).is_zero() {
                    continue;
                }
                let _ = to.reset(quinn::VarInt::from_u32(TUNNEL_EXPIRED_CODE));
                let _ = from.stop(quinn::VarInt::from_u32(TUNNEL_EXPIRED_CODE));
                return;
            }
        };
        let read = u64::try_from(read).unwrap_or(u64::MAX);
        lock(hold).charge(runtime.now(), read);
        if read > budget.remaining {
            // The quota is spent: reset both ends so neither side waits for bytes that will not
            // come.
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
            let _ = from.stop(quinn::VarInt::from_u32(TUNNEL_PEER_GONE_CODE));
            return;
        }
    }
}

fn handle(
    shared: &Shared,
    connection: &Connection,
    alive: &AtomicBool,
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
    // The liveness check and the insert share the lock the disconnect takes, so a request on a gone
    // connection is dropped.
    let mut registry = lock(&shared.registry);
    if !alive.load(Ordering::Acquire) {
        return None;
    }
    Some(registry.handle(id, connection.remote_address(), shared.clock.now(), request))
}

/// The write is bounded by [`EXCHANGE_TIMEOUT`]: a recipient that never reads stops granting
/// credit, so a push that cannot complete answers `UnknownPeer` rather than stalling the sender.
fn relay(
    shared: &Arc<Shared>,
    mut send: SendStream,
    target: ConnectionId,
    peer: Handle,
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

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("beacon state is not poisoned")
}
