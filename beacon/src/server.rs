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
use std::task::{Poll, Waker};
use std::time::Duration;

use mahbot_peers::internals::beacon::{
    BeaconError, CONNECTION_WINDOW, FULL_CODE, FULL_REASON, Frame, Handle, MIN_CONNECTION_WINDOW,
    Refusal, Request, Response, TUNNEL_EXPIRED_CODE, TUNNEL_LIMIT_CODE, TUNNEL_PEER_GONE_CODE,
    TUNNEL_STREAM_WINDOW, sleep, timeout, wire,
};
use mahbot_peers::internals::net::InFlight;
use mahbot_peers::internals::peer::{ACCEPT_IN_FLIGHT, handshake_rate};
use mahbot_peers::internals::rate::Rate;
use quinn::{Connection, Endpoint, Incoming, RecvStream, Runtime, SendStream};

use crate::capacity::{
    ACTIVE_CONNECTION_WINDOW_CHARGE, FRAME_BUFFER_BYTES, Ledger, TUNNEL_COPY_BYTES,
    TUNNEL_MANDATORY_CHARGE,
};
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

/// Each direction of a pair is paced rather than allowed to take the beacon's one link: 4 MiB/s per
/// direction carries the largest transfer the peer layer allows in about four minutes. The window
/// below makes that pace reachable.
pub const TUNNEL_RATE: u64 = 4 * 1024 * 1024;

/// A quarter second of [`TUNNEL_RATE`]: the window a tunnel needs for the pace to be reachable.
const _: () = assert!(
    TUNNEL_STREAM_WINDOW >= TUNNEL_RATE / 4,
    "a tunnel's window must hold a quarter second of the rate it advertises"
);

/// Four maximal files each direction, so a file that size is never refused for being large.
pub const TUNNEL_QUOTA: u64 = 4 * 1024 * 1024 * 1024;

const _: () = assert!(TUNNEL_QUOTA >= 4 * mahbot_peers::internals::peer::MAX_TRANSFER_BYTES);

const TUNNEL_MAX_FILE_TIME: Duration = Duration::from_mins(10);
const _: () = assert!(
    mahbot_peers::internals::peer::MAX_TRANSFER_BYTES / TUNNEL_RATE
        <= TUNNEL_MAX_FILE_TIME.as_secs()
);

/// The pacing is a token bucket capped at one second's burst, so an idle tunnel banks at most that
/// burst and then spends it.
const TUNNEL_BURST: Duration = Duration::from_secs(1);

/// A tunnel that carries nothing for the hold is reset: the hold is what a place costs in time.
/// Any byte either way — a keep-alive included — moves the shared deadline a whole hold further on,
/// so a tunnel that keeps carrying traffic has no maximum lifetime while its connection lives. A
/// direction whose write accepts no bytes for the hold is reset too — including a pacing wait
/// longer than the hold — even when the opposite direction is busy; the per-direction byte quota
/// and rate are unchanged.
pub const TUNNEL_HOLD: Duration = Duration::from_secs(300);

const _: () = assert!(
    TUNNEL_HOLD.as_secs() > mahbot_peers::internals::peer::TRANSFER_STALL.as_secs(),
    "a tunnel's hold is not longer than the peer layer's stall bound"
);

const _: () = assert!(
    TUNNEL_HOLD.as_secs() > mahbot_peers::internals::net::DEFAULT_KEEP_ALIVE.as_secs(),
    "a tunnel's hold is not shorter than the keep-alive interval that renews it"
);

pub struct BeaconServer {
    endpoint: Endpoint,
    shared: Arc<Shared>,
}

type WaitingStreams = (ConnectionId, u64, SendStream, RecvStream);

struct Shared {
    runtime: Arc<dyn Runtime>,
    clock: Arc<dyn Clock>,
    registry: Arc<Mutex<Registry>>,
    ledger: Arc<Ledger>,
    connections: Mutex<HashMap<ConnectionId, Connection>>,
    windows: WindowCredits,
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
    ) -> Self {
        let now = runtime.now();
        let ledger = lock(&registry).ledger();
        let windows = WindowCredits::new(Arc::clone(&ledger));
        let shared = Arc::new(Shared {
            runtime,
            clock,
            registry,
            ledger,
            connections: Mutex::new(HashMap::new()),
            windows,
            tunnel_rate: AtomicU64::new(TUNNEL_RATE),
            tunnel_quota: AtomicU64::new(TUNNEL_QUOTA),
            pending: Mutex::new(HashMap::new()),
            handshakes: Mutex::new(handshake_rate(now)),
            handshakes_in_flight: Arc::new(AtomicUsize::new(0)),
        });
        Self { endpoint, shared }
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
        let shared = self.shared;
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
            if !shared.ledger.admit() {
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
                    if let Some(connection) = accept_incoming(&shared, incoming, place).await {
                        connection.close(FULL_CODE.into(), FULL_REASON);
                    }
                }));
                continue;
            }
            let admission = Admission(Arc::clone(&shared.ledger));
            let id = ConnectionId(next);
            next += 1;
            let shared = Arc::clone(&shared);
            let runtime = Arc::clone(&shared.runtime);
            runtime.spawn(Box::pin(async move {
                let _admission = admission;
                let Some(connection) = accept_incoming(&shared, incoming, place).await else {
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

/// quinn has no handshake timeout and cannot abort a half-open connection, so the accept is bounded
/// here; `place` is held until the await ends and dropped before the connection is used.
async fn accept_incoming(
    shared: &Shared,
    incoming: Incoming,
    place: InFlight,
) -> Option<Connection> {
    let accepted = timeout(&*shared.runtime, EXCHANGE_TIMEOUT, async move {
        incoming.accept()?.await
    })
    .await;
    drop(place);
    accepted.and_then(Result::ok)
}

struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Releases an admitted connection's fixed charge when its task ends.
struct Admission(Arc<Ledger>);

impl Drop for Admission {
    fn drop(&mut self) {
        self.0.release_connection();
    }
}

/// Charges a mandatory active use and releases it on drop.
struct MandatoryCharge {
    ledger: Arc<Ledger>,
    bytes: u64,
}

impl MandatoryCharge {
    fn new(ledger: Arc<Ledger>, bytes: u64) -> Self {
        ledger.charge(bytes);
        Self { ledger, bytes }
    }
}

impl Drop for MandatoryCharge {
    fn drop(&mut self) {
        self.ledger.release(self.bytes);
    }
}

#[derive(Debug)]
struct ConnectionWindow {
    tunnels: usize,
    granted: bool,
}

impl ConnectionWindow {
    fn grant(&mut self, ledger: &Ledger) -> WindowGrant {
        if !self.granted && ledger.try_grant(ACTIVE_CONNECTION_WINDOW_CHARGE) {
            self.granted = true;
            WindowGrant {
                granted: true,
                window: Some(CONNECTION_WINDOW),
            }
        } else {
            WindowGrant {
                granted: self.granted,
                window: None,
            }
        }
    }
}

/// What one window-credit change decided: whether the connection holds the extra window and, when
/// the window changed, the window to apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowGrant {
    pub granted: bool,
    pub window: Option<u64>,
}

/// Per-connection window credit: a connection carrying a tunnel is granted the extra window once
/// while the share has room, and shrinks back to the minimum window when its last tunnel ends.
#[derive(Debug)]
pub struct WindowCredits {
    ledger: Arc<Ledger>,
    inner: Mutex<HashMap<ConnectionId, ConnectionWindow>>,
}

impl WindowCredits {
    #[must_use]
    pub fn new(ledger: Arc<Ledger>) -> Self {
        Self {
            ledger,
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// Starts a tunnel on a connection; an ungranted connection is already at the minimum window.
    pub fn begin(&self, id: ConnectionId) -> WindowGrant {
        let mut inner = lock(&self.inner);
        let entry = inner.entry(id).or_insert(ConnectionWindow {
            tunnels: 0,
            granted: false,
        });
        entry.tunnels += 1;
        entry.grant(&self.ledger)
    }

    /// Grants the extra window once the share has room again.
    pub fn upgrade(&self, id: ConnectionId) -> WindowGrant {
        let mut inner = lock(&self.inner);
        let Some(entry) = inner.get_mut(&id) else {
            return WindowGrant {
                granted: false,
                window: None,
            };
        };
        entry.grant(&self.ledger)
    }

    /// Ends a tunnel; the last tunnel on a granted connection shrinks it back to the minimum window.
    pub fn end(&self, id: ConnectionId) -> Option<u64> {
        let mut inner = lock(&self.inner);
        let entry = inner.get_mut(&id)?;
        entry.tunnels = entry.tunnels.saturating_sub(1);
        if entry.tunnels > 0 {
            return None;
        }
        let granted = entry.granted;
        inner.remove(&id);
        granted.then(|| {
            self.ledger.release(ACTIVE_CONNECTION_WINDOW_CHARGE);
            MIN_CONNECTION_WINDOW
        })
    }

    pub fn clear(&self, id: ConnectionId) {
        let mut inner = lock(&self.inner);
        if let Some(entry) = inner.remove(&id)
            && entry.granted
        {
            self.ledger.release(ACTIVE_CONNECTION_WINDOW_CHARGE);
        }
    }
}

fn set_windows(connection: &Connection, window: u64) {
    connection.set_send_window(window);
    connection.set_receive_window(
        quinn::VarInt::from_u64(window).expect("a connection window fits a VarInt"),
    );
}

fn apply_grant(connection: &Connection, grant: WindowGrant) {
    if let Some(window) = grant.window {
        set_windows(connection, window);
    }
}

/// One carried tunnel's mandatory buffers and both connections' window credit.
struct TunnelWindows {
    shared: Arc<Shared>,
    carried: Carried,
    first: Connection,
    second: Connection,
    first_granted: AtomicBool,
    second_granted: AtomicBool,
    _charge: MandatoryCharge,
}

impl TunnelWindows {
    fn new(shared: Arc<Shared>, carried: Carried, first: Connection, second: Connection) -> Self {
        let charge = MandatoryCharge::new(Arc::clone(&shared.ledger), TUNNEL_MANDATORY_CHARGE);
        let first_grant = shared.windows.begin(carried.first);
        apply_grant(&first, first_grant);
        let second_grant = shared.windows.begin(carried.second);
        apply_grant(&second, second_grant);
        Self {
            shared,
            carried,
            first,
            second,
            first_granted: AtomicBool::new(first_grant.granted),
            second_granted: AtomicBool::new(second_grant.granted),
            _charge: charge,
        }
    }

    fn upgrade(&self) {
        let has_room = self.shared.ledger.has_room(ACTIVE_CONNECTION_WINDOW_CHARGE);
        if !self.first_granted.load(Ordering::Relaxed) && has_room {
            let grant = self.shared.windows.upgrade(self.carried.first);
            if grant.granted {
                self.first_granted.store(true, Ordering::Relaxed);
            }
            apply_grant(&self.first, grant);
        }
        if !self.second_granted.load(Ordering::Relaxed) && has_room {
            let grant = self.shared.windows.upgrade(self.carried.second);
            if grant.granted {
                self.second_granted.store(true, Ordering::Relaxed);
            }
            apply_grant(&self.second, grant);
        }
    }
}

impl Drop for TunnelWindows {
    fn drop(&mut self) {
        if let Some(window) = self.shared.windows.end(self.carried.first) {
            set_windows(&self.first, window);
        }
        if let Some(window) = self.shared.windows.end(self.carried.second) {
            set_windows(&self.second, window);
        }
    }
}

async fn serve(shared: &Arc<Shared>, connection: Connection, id: ConnectionId) {
    let alive = Arc::new(AtomicBool::new(true));
    loop {
        let Ok((send, recv)) = connection.accept_bi().await else {
            break;
        };
        // One stream, one task: a stalled stream holds only that task, not this connection's accept
        // loop.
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
    // After the connection is out of the map, no new tunnel can begin on it; clearing the credit
    // here cannot be undone by a stale tunnel's drop.
    shared.windows.clear(id);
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
    let frame_charge = MandatoryCharge::new(Arc::clone(&shared.ledger), FRAME_BUFFER_BYTES);
    let frame = match timeout(&*shared.runtime, EXCHANGE_TIMEOUT, Frame::read(&mut recv)).await {
        Some(Ok(frame)) => frame,
        // A reset or a lost connection is a dead exchange: there is nobody left to answer.
        Some(Err(BeaconError::Unavailable)) => return,
        Some(Err(_)) => {
            answer(shared, &mut send, Response::Refused(Refusal::Malformed)).await;
            return;
        }
        None => {
            answer(
                shared,
                &mut send,
                Response::Refused(Refusal::Slow {
                    retry_after: EXCHANGE_TIMEOUT,
                }),
            )
            .await;
            return;
        }
    };
    match handle(shared, connection, alive, id, &frame) {
        Some(Action::Reply(response)) => {
            answer(shared, &mut send, response).await;
            drop(frame_charge);
        }
        Some(Action::Deliver {
            connection: target,
            peer,
            frame,
        }) => relay(shared, send, target, peer, frame, frame_charge),
        Some(Action::Pair {
            key,
            carried,
            token,
        }) => {
            drop(frame_charge);
            // The side that asked first may have gone in the instant before this request was
            // handled.
            let first_connection = lock(&shared.connections).get(&carried.first).cloned();
            let asking = first_connection
                .as_ref()
                .is_some_and(|connection| connection.close_reason().is_none());
            // The entry was removed under the registry lock, so only this task's streams are taken.
            let theirs = if asking {
                take(&shared.pending, key, carried.first, token)
            } else {
                None
            };
            if let (Some((their_send, their_recv)), Some(first_connection)) =
                (theirs, first_connection)
            {
                tunnel(
                    shared,
                    key,
                    carried,
                    (send, recv),
                    (their_send, their_recv),
                    first_connection,
                    connection.clone(),
                )
                .await;
            } else {
                // The side that asked has not published its streams yet, or has gone.
                lock(&shared.registry).tunnel_ended(key, carried);
                refuse_not_asked(shared, &mut send).await;
            }
        }
        Some(Action::Wait { key, token }) => {
            drop(frame_charge);
            wait(shared, id, key, token, send, recv).await;
        }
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
    let unpublished = {
        let mut pending = lock(&shared.pending);
        match pending.entry(key) {
            // A peer's request that published first owns the pair.
            Entry::Occupied(_) => Some((send, recv)),
            Entry::Vacant(slot) => {
                slot.insert((id, token, send, recv));
                None
            }
        }
    };
    if let Some((mut send, _recv)) = unpublished {
        // Another stream already holds the pair's place: this wait cannot be served, and its
        // waiting entry must not linger to block the connection's retry.
        lock(&shared.registry).give_up(key, id, token);
        refuse_not_asked(shared, &mut send).await;
        return;
    }
    if !lock(&shared.registry).still_waiting(key, id, token) {
        if let Some((mut send, _recv)) = take(&shared.pending, key, id, token) {
            refuse_not_asked(shared, &mut send).await;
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
    refuse_not_asked(shared, &mut send).await;
}

/// Each side's streams are the beacon's copy of the other's, answered before a byte is copied.
async fn tunnel(
    shared: &Arc<Shared>,
    key: (Handle, Handle),
    carried: Carried,
    mine: (SendStream, RecvStream),
    theirs: (SendStream, RecvStream),
    first: Connection,
    second: Connection,
) {
    let (mut mine_send, mine_recv) = mine;
    let (mut their_send, their_recv) = theirs;
    let ready = Response::Tunneled.encode();
    let mut answered = true;
    for send in [&mut mine_send, &mut their_send] {
        // Both writes are always attempted: do not turn this into `&&`.
        answered &= matches!(
            timeout(
                &*shared.runtime,
                EXCHANGE_TIMEOUT,
                wire::write_open(send, &ready),
            )
            .await,
            Some(Ok(()))
        );
    }
    if !answered {
        lock(&shared.registry).tunnel_ended(key, carried);
        return;
    }
    let windows = {
        let connections = lock(&shared.connections);
        if !connections.contains_key(&carried.first) || !connections.contains_key(&carried.second) {
            drop(connections);
            lock(&shared.registry).tunnel_ended(key, carried);
            return;
        }
        TunnelWindows::new(Arc::clone(shared), carried, first, second)
    };
    // Both directions run in this task, so the pair's slot is freed only when both have ended.
    let now = shared.runtime.now();
    let rate = shared.tunnel_rate.load(Ordering::Relaxed);
    let quota = shared.tunnel_quota.load(Ordering::Relaxed);
    // One hold for both directions: the place belongs to the pair, so a byte either way pays for
    // it.
    let hold = Hold::new(now);
    both(
        copy(
            Arc::clone(&shared.runtime),
            their_recv,
            mine_send,
            Budget::new(now, quota, rate),
            rate,
            &hold,
            &windows,
        ),
        copy(
            Arc::clone(&shared.runtime),
            mine_recv,
            their_send,
            Budget::new(now, quota, rate),
            rate,
            &hold,
            &windows,
        ),
    )
    .await;
    lock(&shared.registry).tunnel_ended(key, carried);
}

/// Runs both directions of a carried tunnel to completion.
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

/// The shared deadline is the injected runtime's instant, never a clock read here. Any carried bytes
/// move the deadline a whole [`TUNNEL_HOLD`] further on; any expiry ends both directions at once.
struct Hold {
    inner: Mutex<HoldInner>,
}

struct HoldInner {
    deadline: std::time::Instant,
    expired: bool,
    wakers: Vec<Waker>,
}

impl Hold {
    fn new(now: std::time::Instant) -> Self {
        Self {
            inner: Mutex::new(HoldInner {
                deadline: now + TUNNEL_HOLD,
                expired: false,
                wakers: Vec::new(),
            }),
        }
    }

    fn remaining(&self, now: std::time::Instant) -> Duration {
        lock(&self.inner).deadline.saturating_duration_since(now)
    }

    fn charge(&self, now: std::time::Instant) {
        lock(&self.inner).deadline = now + TUNNEL_HOLD;
    }

    fn expired(&self) -> bool {
        lock(&self.inner).expired
    }

    fn expire(&self) {
        let wakers = {
            let mut inner = lock(&self.inner);
            if inner.expired {
                return;
            }
            inner.expired = true;
            std::mem::take(&mut inner.wakers)
        };
        for waker in wakers {
            waker.wake();
        }
    }

    fn register(&self, waker: &Waker) {
        let mut inner = lock(&self.inner);
        if !inner.expired && !inner.wakers.iter().any(|held| held.will_wake(waker)) {
            inner.wakers.push(waker.clone());
        }
    }
}

/// How long a direction may have bytes to write without the tunnel stream accepting any.
struct WriteHold {
    deadline: std::time::Instant,
}

impl WriteHold {
    fn new(now: std::time::Instant) -> Self {
        Self {
            deadline: now + TUNNEL_HOLD,
        }
    }

    fn remaining(&self, now: std::time::Instant) -> Duration {
        self.deadline.saturating_duration_since(now)
    }

    fn charge(&mut self, now: std::time::Instant) {
        self.deadline = now + TUNNEL_HOLD;
    }
}

/// Polls `future` until it answers or the tunnel expires, dropping it on expiry so both directions
/// stop together.
async fn live<F: Future>(hold: &Hold, future: F) -> Option<F::Output> {
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(|context| {
        if hold.expired() {
            return Poll::Ready(None);
        }
        if let Poll::Ready(output) = future.as_mut().poll(context) {
            return if hold.expired() {
                Poll::Ready(None)
            } else {
                Poll::Ready(Some(output))
            };
        }
        hold.register(context.waker());
        if hold.expired() {
            Poll::Ready(None)
        } else {
            Poll::Pending
        }
    })
    .await
}

fn reset(to: &mut SendStream, from: &mut RecvStream, code: u32) {
    let code = quinn::VarInt::from_u32(code);
    let _ = to.reset(code);
    let _ = from.stop(code);
}

fn expire(hold: &Hold, to: &mut SendStream, from: &mut RecvStream) {
    hold.expire();
    reset(to, from, TUNNEL_EXPIRED_CODE);
}

/// A token bucket refilled at the server's tunnel rate: one second's burst is the most sent at once,
/// and each read waits at most what the shared hold has left. A direction's pacing wait and write
/// are bounded by its own [`TUNNEL_HOLD`] with no bytes accepted by the tunnel stream; either expiry
/// resets both directions with [`TUNNEL_EXPIRED_CODE`]. A direction at the byte limit resets with
/// [`TUNNEL_LIMIT_CODE`], and a machine that goes away with [`TUNNEL_PEER_GONE_CODE`].
async fn copy(
    runtime: Arc<dyn Runtime>,
    mut from: RecvStream,
    mut to: SendStream,
    mut budget: Budget,
    rate: u64,
    hold: &Hold,
    windows: &TunnelWindows,
) {
    let rate = rate.max(1);
    let mut buffer =
        vec![0u8; usize::try_from(TUNNEL_COPY_BYTES).expect("a copy buffer fits a usize")];
    loop {
        windows.upgrade();
        let left = hold.remaining(runtime.now());
        // A hold with nothing left makes no read: no hold, no bytes.
        let read = if left.is_zero() {
            None
        } else {
            live(hold, timeout(&*runtime, left, from.read(&mut buffer))).await
        };
        let read = match read {
            Some(Some(Ok(Some(read)))) => read,
            Some(Some(Ok(None))) => {
                if hold.expired() {
                    expire(hold, &mut to, &mut from);
                } else {
                    let _ = to.finish();
                }
                return;
            }
            // The other direction's stream says so with its own code, so the surviving side does
            // not read this as the beacon going away.
            Some(Some(Err(_))) => {
                if hold.expired() {
                    expire(hold, &mut to, &mut from);
                } else {
                    let _ = to.reset(quinn::VarInt::from_u32(TUNNEL_PEER_GONE_CODE));
                }
                return;
            }
            None => {
                expire(hold, &mut to, &mut from);
                return;
            }
            Some(None) => {
                if !hold.remaining(runtime.now()).is_zero() {
                    continue;
                }
                expire(hold, &mut to, &mut from);
                return;
            }
        };
        let bytes = u64::try_from(read).unwrap_or(u64::MAX);
        hold.charge(runtime.now());
        if bytes > budget.remaining {
            // The quota is spent: reset both ends so neither side waits for bytes that will not
            // come.
            reset(&mut to, &mut from, TUNNEL_LIMIT_CODE);
            return;
        }
        budget.remaining -= bytes;
        budget.refill(runtime.now(), rate);
        let mut progress = WriteHold::new(runtime.now());
        if budget.credit < bytes {
            let short = bytes - budget.credit;
            let wait = Duration::from_nanos(
                u64::try_from(u128::from(short) * 1_000_000_000 / u128::from(rate))
                    .unwrap_or(u64::MAX),
            );
            if !pace(&*runtime, hold, &progress, wait).await {
                expire(hold, &mut to, &mut from);
                return;
            }
            budget.credit = 0;
            budget.last = runtime.now();
        } else {
            budget.credit -= bytes;
        }
        match write_all(&*runtime, hold, &mut progress, &mut to, &buffer[..read]).await {
            WriteEnd::Done => {}
            WriteEnd::Expired => {
                expire(hold, &mut to, &mut from);
                return;
            }
            WriteEnd::PeerGone => {
                let _ = from.stop(quinn::VarInt::from_u32(TUNNEL_PEER_GONE_CODE));
                return;
            }
        }
    }
}

/// Waits out the pacing interval, unless the direction's write bound or the tunnel expires first.
async fn pace(runtime: &dyn Runtime, hold: &Hold, progress: &WriteHold, wait: Duration) -> bool {
    let left = progress.remaining(runtime.now());
    matches!(
        live(hold, timeout(runtime, left, sleep(runtime, wait))).await,
        Some(Some(()))
    )
}

enum WriteEnd {
    Done,
    Expired,
    PeerGone,
}

/// Writes `bytes` in accepted chunks, renewing the direction's bound on each one.
async fn write_all(
    runtime: &dyn Runtime,
    hold: &Hold,
    progress: &mut WriteHold,
    to: &mut SendStream,
    bytes: &[u8],
) -> WriteEnd {
    let mut written = 0;
    while written < bytes.len() {
        let left = progress.remaining(runtime.now());
        if left.is_zero() {
            return WriteEnd::Expired;
        }
        match live(hold, timeout(runtime, left, to.write(&bytes[written..]))).await {
            Some(Some(Ok(accepted))) if accepted > 0 => {
                written += accepted;
                let now = runtime.now();
                progress.charge(now);
                hold.charge(now);
            }
            Some(Some(Ok(_)) | None) | None => return WriteEnd::Expired,
            Some(Some(Err(_))) if hold.expired() => return WriteEnd::Expired,
            Some(Some(Err(_))) => return WriteEnd::PeerGone,
        }
    }
    WriteEnd::Done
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
    charge: MandatoryCharge,
) {
    let shared = Arc::clone(shared);
    let runtime = Arc::clone(&shared.runtime);
    runtime.spawn(Box::pin(async move {
        let _charge = charge;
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

async fn refuse_not_asked(shared: &Shared, send: &mut SendStream) {
    answer(shared, send, Response::Refused(Refusal::TunnelNotAsked)).await;
}

async fn push(connection: &Connection, frame: &[u8]) -> Result<(), ()> {
    let mut send = connection.open_uni().await.map_err(|_| ())?;
    send.write_all(frame).await.map_err(|_| ())?;
    send.finish().map_err(|_| ())
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("beacon state is not poisoned")
}
