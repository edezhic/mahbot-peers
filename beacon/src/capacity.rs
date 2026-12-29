//! What the beacon may hold: a quarter of the machine's memory, in what its connections really
//! cost. The host supplies the memory figure — the library reads no machine of its own. An idle
//! connection is charged its fixed state and the minimum window it always has; activity is charged
//! separately: extra window credit granted to a connection carrying a tunnel, the tunnel's copy
//! buffers, exchange frame buffers, registry entries and pending requests. The share bounds
//! admission and the extra window credit the beacon grants — not the service an admitted connection
//! gets: an admitted connection always gets its tunnel, running on the minimum window when the share
//! has no room for more and getting more credit as the share frees. Ceilings are derived from the
//! same share instead of fixed numbers. The rest of the machine's memory is the operating system's
//! and whatever else runs on the host.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use mahbot_peers::internals::beacon::{
    CONNECTION_WINDOW, MAX_FRAME_BYTES, MAX_KEY_BLOB_BYTES, MIN_CONNECTION_WINDOW,
};

/// The rest of the machine's memory is the operating system's and whatever else runs on the host.
pub const SHARE: u64 = 4;

/// Fixed state of one admitted connection: QUIC and TLS connection state, stream tables, its
/// accept task, its introduction bucket, timers and allocator overhead.
pub const CONNECTION_STATE_BYTES: u64 = 16 * 1024;

/// The minimum connection window each direction always has: enough for control traffic to make
/// progress while an idle connection holds no more than its fixed state.
pub const MIN_WINDOW_CHARGE: u64 = 2 * MIN_CONNECTION_WINDOW;

/// What an idle connection costs: its fixed state plus its minimum window each way.
pub const IDLE_CONNECTION_CHARGE: u64 = CONNECTION_STATE_BYTES + MIN_WINDOW_CHARGE;

/// One direction's copy buffer for a carried tunnel.
pub const TUNNEL_COPY_BYTES: u64 = 16 * 1024;

/// One frame being read or written on an exchange.
pub const FRAME_BUFFER_BYTES: u64 = MAX_FRAME_BYTES as u64;

/// A registry entry: the handle and map entry beside the sealed key material it stores.
pub const REGISTRY_ENTRY_OVERHEAD: u64 = 256;

/// The worst-case cost of one registry entry against the share: its map overhead plus the largest
/// sealed key blob a registration may carry. The ledger charges each entry's actual size; the
/// global handle cap uses this ceiling so it never under-counts an entry's charge.
pub const REGISTRY_ENTRY_CHARGE: u64 = REGISTRY_ENTRY_OVERHEAD + MAX_KEY_BLOB_BYTES as u64;

/// A carried tunnel's two copy buffers, always held while it is carried.
pub const TUNNEL_MANDATORY_CHARGE: u64 = 2 * TUNNEL_COPY_BYTES;

/// A pending tunnel request's two streams and waiting entry.
pub const PENDING_TUNNEL_CHARGE: u64 = 2 * FRAME_BUFFER_BYTES;

/// Quinn's reassembly can retain more than the advertised window; one maximal frame per direction
/// is the conservative margin.
pub const WINDOW_REASSEMBLY_MARGIN: u64 = MAX_FRAME_BYTES as u64;

/// Extra window credit a connection carrying a tunnel is granted: the window above the minimum it
/// already has, plus the reassembly margin, each way.
pub const ACTIVE_CONNECTION_WINDOW_CHARGE: u64 =
    2 * (CONNECTION_WINDOW - MIN_CONNECTION_WINDOW + WINDOW_REASSEMBLY_MARGIN);

/// One part in this of what the beacon serves, charged to each connection a carried tunnel joins.
pub const CARRIED_SHARE: usize = 64;

/// One part in this of what the beacon serves, so one connection can never take the whole waiting
/// room.
pub const PENDING_SHARE: usize = 16;

/// A connection holds at most this many registration handles: two per pair (the peer handle and
/// the tunnel handle) plus an active invitation's handles. A handle registered at the step just
/// past stays at the beacon until its registration TTL expires beside the current one, so crossing
/// a step boundary briefly doubles a pair's places. A cap is shared, with the oldest entry replaced
/// first rather than memory growing.
pub const MAX_HANDLES_PER_CONNECTION: usize = 256;

#[must_use]
pub const fn share_of(memory: u64) -> u64 {
    memory / SHARE
}

#[derive(Clone, Copy, Debug)]
pub struct Capacity {
    share: u64,
    connections: usize,
}

impl Capacity {
    /// `None` when the share cannot hold one idle connection: a beacon that could serve nobody does
    /// not start.
    #[must_use]
    pub fn of(memory: u64) -> Option<Self> {
        let share = share_of(memory);
        if share < IDLE_CONNECTION_CHARGE {
            return None;
        }
        let connections = usize::try_from(share / IDLE_CONNECTION_CHARGE).unwrap_or(usize::MAX);
        Some(Self { share, connections })
    }

    #[must_use]
    pub fn connections(self) -> usize {
        self.connections
    }

    #[must_use]
    pub fn share(self) -> u64 {
        self.share
    }

    /// Carried tunnels the connections allow: no more than one per two connections served. A
    /// carried tunnel's mandatory buffers are charged against the ledger unconditionally, not
    /// gated here.
    #[must_use]
    pub fn max_tunnels(self) -> usize {
        self.connections / 2
    }

    /// Pending tunnel requests the connections allow: no more than one per connection served.
    #[must_use]
    pub fn max_pending_tunnels(self) -> usize {
        self.connections
    }

    /// The whole registry: the per-connection ceilings, capped so the entries' worst-case charge
    /// alone stays inside the memory share; the admitted connections are charged separately.
    /// Registration also evicts the oldest entry whenever the share has no room left beside the
    /// admitted connections and their active charges.
    #[must_use]
    pub fn max_handles(self) -> usize {
        let by_memory = usize::try_from(self.share / REGISTRY_ENTRY_CHARGE).unwrap_or(usize::MAX);
        self.connections
            .saturating_mul(MAX_HANDLES_PER_CONNECTION)
            .min(by_memory)
    }

    #[must_use]
    pub fn carried_per_connection(self) -> usize {
        (self.connections / CARRIED_SHARE).max(1)
    }

    #[must_use]
    pub fn pending_per_connection(self) -> usize {
        (self.connections / PENDING_SHARE).max(1)
    }
}

/// What the beacon's live connections and active uses hold against the share. Admission reserves
/// an idle connection's charge; extra window credit is granted only while the share has room for
/// it, while mandatory active charges (tunnel copy buffers, exchange frame buffers, registry
/// entries and pending requests) are always granted because the service an admitted connection gets
/// is not gated on memory. The share is a target for granting extra window credit, not a gate on
/// admitted connections.
#[derive(Debug)]
pub struct Ledger {
    inner: Mutex<Inner>,
    room: AtomicU64,
}

#[derive(Debug)]
struct Inner {
    capacity: Capacity,
    connections: usize,
    active: u64,
}

impl Inner {
    fn idle_base(&self) -> Option<u64> {
        u64::try_from(self.connections)
            .ok()
            .and_then(|connections| IDLE_CONNECTION_CHARGE.checked_mul(connections))
    }

    fn available(&self) -> u64 {
        let base = self.idle_base().unwrap_or(u64::MAX);
        self.capacity
            .share()
            .saturating_sub(base.saturating_add(self.active))
    }
}

impl Ledger {
    #[must_use]
    pub fn new(capacity: Capacity) -> Self {
        Self {
            inner: Mutex::new(Inner {
                capacity,
                connections: 0,
                active: 0,
            }),
            room: AtomicU64::new(capacity.share()),
        }
    }

    /// Reserves an idle connection's charge when the connection ceiling allows it.
    pub fn admit(&self) -> bool {
        let mut inner = lock(&self.inner);
        if inner.connections >= inner.capacity.connections() {
            return false;
        }
        inner.connections += 1;
        refresh(&self.room, &inner);
        true
    }

    pub fn release_connection(&self) {
        let mut inner = lock(&self.inner);
        inner.connections = inner.connections.saturating_sub(1);
        refresh(&self.room, &inner);
    }

    /// Grants extra window credit only while the share has room for it.
    pub fn try_grant(&self, bytes: u64) -> bool {
        let mut inner = lock(&self.inner);
        let Some(base) = inner.idle_base() else {
            return false;
        };
        let Some(used) = base.checked_add(inner.active) else {
            return false;
        };
        let Some(next) = used.checked_add(bytes) else {
            return false;
        };
        if next > inner.capacity.share() {
            return false;
        }
        inner.active += bytes;
        refresh(&self.room, &inner);
        true
    }

    pub fn release(&self, bytes: u64) {
        let mut inner = lock(&self.inner);
        inner.active = inner.active.saturating_sub(bytes);
        refresh(&self.room, &inner);
    }

    /// Charges `bytes` only when the share has room for them beside the admitted connections and
    /// active uses; answers whether the charge was made.
    pub fn try_charge(&self, bytes: u64) -> bool {
        let mut inner = lock(&self.inner);
        if inner.available() < bytes {
            return false;
        }
        inner.active = inner.active.saturating_add(bytes);
        refresh(&self.room, &inner);
        true
    }

    /// Charges a mandatory active use; an admitted connection always gets it, so this never
    /// refuses.
    pub fn charge(&self, bytes: u64) {
        let mut inner = lock(&self.inner);
        inner.active = inner.active.saturating_add(bytes);
        refresh(&self.room, &inner);
    }

    #[must_use]
    pub fn active(&self) -> u64 {
        lock(&self.inner).active
    }

    /// A cheap hint before taking the ledger lock: whether the last recorded state had room for
    /// this much extra credit.
    #[must_use]
    pub(crate) fn has_room(&self, bytes: u64) -> bool {
        self.room.load(Ordering::Acquire) >= bytes
    }
}

fn refresh(room: &AtomicU64, inner: &Inner) {
    room.store(inner.available(), Ordering::Release);
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("beacon capacity is not poisoned")
}
