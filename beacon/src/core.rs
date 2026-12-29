//! What the beacon remembers is its content maps and the rate and capacity bookkeeping that bounds
//! them. Nothing else — no payload, no pending introduction, no bytes: the beacon never holds what
//! it relays, and a tunnel is a pair of streams carrying the pair's own encrypted connection. It
//! knows nobody behind a handle; its shares are per connection and its capacity is global.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use mahbot_peers::internals::beacon::{Found, Handle, Push, Refusal, Request, Response};
use mahbot_peers::internals::rate::Bounded;

use crate::capacity::{
    Capacity, Ledger, MAX_HANDLES_PER_CONNECTION, PENDING_TUNNEL_CHARGE, REGISTRY_ENTRY_OVERHEAD,
};

/// Housekeeping, not an attempt limit: it never gates an acquaintance and says nothing about trust.
pub const REGISTRATION_TTL: Duration = Duration::from_secs(120);

/// The "at the same moment" in the tunnel's rule: each machine asks, waits this long, and asks
/// again.
pub const TUNNEL_CONSENT: Duration = Duration::from_secs(5);

/// A connection's introduction budget: a ceremony sends a handful of flights in quick succession, so
/// a burst is allowed; a connection past it is refused `Slow` with a wait, so nothing is stored or
/// relayed.
pub const INTRODUCE_BURST: u32 = 16;

pub const INTRODUCE_PER_SECOND: u32 = 4;

/// How many connections keep a bucket; the oldest entry goes when a new one arrives at the cap.
const MAX_INTRODUCE_CONNECTIONS: usize = 64;

/// The core never sees a socket, so it names connections by number and the server resolves them.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct ConnectionId(pub u64);

/// The pair in one order, so both sides of a request name the same entry.
#[must_use]
pub fn tunnel_key(a: Handle, b: Handle) -> (Handle, Handle) {
    if a < b { (a, b) } else { (b, a) }
}

#[derive(Debug)]
struct Entry {
    address: SocketAddr,
    connection: ConnectionId,
    expires: Duration,
    key: Vec<u8>,
    charge: u64,
}

/// A tunnel request waiting for the other machine to ask for the same pair.
#[derive(Debug)]
struct Waiting {
    /// The handle the requester named as its own, shown in the registry's rendering.
    from: Handle,
    connection: ConnectionId,
    /// Identifies this wait, so an older task waking after a newer request on the same connection
    /// and pair cannot take the newer request's place.
    token: u64,
}

/// Handed around whole, so a swapped pair cannot free another tunnel's place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Carried {
    pub first: ConnectionId,
    pub second: ConnectionId,
}

#[derive(Debug)]
pub enum Action {
    Reply(Response),
    Deliver {
        connection: ConnectionId,
        peer: Handle,
        frame: Vec<u8>,
    },
    /// The first side's streams are the ones the caller takes.
    Pair {
        key: (Handle, Handle),
        carried: Carried,
        token: u64,
    },
    /// The caller keeps its own streams and answers `TunnelNotAsked` when [`TUNNEL_CONSENT`]
    /// passes.
    Wait {
        key: (Handle, Handle),
        token: u64,
    },
}

/// What the beacon remembers: the content maps below, plus the rate and capacity bookkeeping that
/// bounds them — the per-connection introduction bucket (rate-limit only, never pending
/// introduction content), the capacity its ceilings and shares derive from, and a wrapping token
/// distinguishing successive waits. [`Registry::is_empty`] reports only the content maps.
#[derive(Debug)]
pub struct Registry {
    entries: HashMap<Handle, Entry>,
    /// How many entries each connection holds, so a registration below the per-connection cap
    /// never scans the map.
    held: HashMap<ConnectionId, usize>,
    waiting: HashMap<(Handle, Handle), Waiting>,
    carried: HashMap<(Handle, Handle), Carried>,
    /// One bounded bucket per connection, oldest evicted at the cap, so per-sender introduction
    /// bookkeeping cannot grow with the connections a caller opens.
    introductions: Bounded<ConnectionId, Duration>,
    capacity: Capacity,
    ledger: Arc<Ledger>,
    next_wait: u64,
}

impl Registry {
    #[must_use]
    pub fn new(capacity: Capacity) -> Self {
        Self {
            entries: HashMap::new(),
            held: HashMap::new(),
            waiting: HashMap::new(),
            carried: HashMap::new(),
            introductions: Bounded::new(
                MAX_INTRODUCE_CONNECTIONS,
                INTRODUCE_BURST,
                INTRODUCE_PER_SECOND,
            ),
            capacity,
            ledger: Arc::new(Ledger::new(capacity)),
            next_wait: 0,
        }
    }

    /// The ledger the server shares: admission and window credit draw on the same share as the
    /// registry's entries and pending requests.
    #[must_use]
    pub fn ledger(&self) -> Arc<Ledger> {
        Arc::clone(&self.ledger)
    }

    /// The ceiling, and no more than one carried tunnel per two connections served.
    fn carried_limit(&self) -> usize {
        self.capacity.max_tunnels()
    }

    fn pending_limit(&self) -> usize {
        self.capacity.max_pending_tunnels()
    }

    fn carried_share(&self) -> usize {
        self.capacity.carried_per_connection()
    }

    fn pending_share(&self) -> usize {
        self.capacity.pending_per_connection()
    }

    /// The address is never taken from the request: there is no field for it.
    pub fn handle(
        &mut self,
        connection: ConnectionId,
        observed: SocketAddr,
        now: Duration,
        request: Request,
    ) -> Action {
        self.expire(now);
        match request {
            Request::Register { handle, key } => {
                self.register(connection, observed, now, handle, key);
                Action::Reply(Response::Registered {
                    lifetime: REGISTRATION_TTL,
                })
            }
            Request::Lookup(handle) => {
                Action::Reply(Response::Address(self.entries.get(&handle).map(|entry| {
                    Found {
                        address: entry.address,
                        key: entry.key.clone(),
                    }
                })))
            }
            Request::ObservedAddress => Action::Reply(Response::Observed(observed)),
            Request::Introduce { to, blob } => {
                // An unknown handle spends no admission, so walking the neighbouring epochs for one
                // recipient is charged once.
                let Some(target) = self.entries.get(&to).map(|entry| entry.connection) else {
                    return Action::Reply(Response::UnknownPeer(to));
                };
                if let Err(retry_after) = self.introductions.take_or_wait(connection, now) {
                    return Action::Reply(Response::Refused(Refusal::Slow { retry_after }));
                }
                Action::Deliver {
                    connection: target,
                    peer: to,
                    frame: Push::Introduction { blob }.encode(),
                }
            }
            Request::Tunnel { from, to } => {
                // A machine cannot ask for itself: refusing keeps one from taking slots for a loop.
                if from == to {
                    return Action::Reply(Response::Refused(Refusal::TunnelNotAsked));
                }
                let key = tunnel_key(from, to);
                match self.waiting.get(&key) {
                    Some(waiting) if waiting.connection != connection => {
                        // One carried tunnel per pair of connections: the three epoch asks race,
                        // and only the first pair to meet is carried.
                        if self.carried.values().any(|carried| {
                            (carried.first == waiting.connection && carried.second == connection)
                                || (carried.first == connection
                                    && carried.second == waiting.connection)
                        }) {
                            return Action::Reply(Response::Refused(Refusal::TunnelCarried));
                        }
                        // Both sides are charged, so asking first is not a way around the share.
                        if self.carried.len() >= self.carried_limit()
                            || self.carrying(connection) >= self.carried_share()
                            || self.carrying(waiting.connection) >= self.carried_share()
                        {
                            return Action::Reply(Response::Refused(Refusal::TunnelFull));
                        }
                        let carried = Carried {
                            first: waiting.connection,
                            second: connection,
                        };
                        let token = waiting.token;
                        self.remove_waiting(key);
                        self.carried.insert(key, carried);
                        Action::Pair {
                            key,
                            carried,
                            token,
                        }
                    }
                    // The first request keeps its place, so a connection cannot pair with itself.
                    Some(_) => Action::Reply(Response::Refused(Refusal::TunnelNotAsked)),
                    // A second request has nothing to pair with, and that is not the same fact as
                    // full.
                    None if self.carried.contains_key(&key) => {
                        Action::Reply(Response::Refused(Refusal::TunnelCarried))
                    }
                    None if self.waiting.len() >= self.pending_limit()
                        || self.asking(connection) >= self.pending_share() =>
                    {
                        Action::Reply(Response::Refused(Refusal::TunnelFull))
                    }
                    None => {
                        let token = self.next_wait;
                        self.next_wait = self.next_wait.wrapping_add(1);
                        self.ledger.charge(PENDING_TUNNEL_CHARGE);
                        self.waiting.insert(
                            key,
                            Waiting {
                                from,
                                connection,
                                token,
                            },
                        );
                        Action::Wait { key, token }
                    }
                }
            }
        }
    }

    fn remove_entry(&mut self, handle: &Handle) -> Option<Entry> {
        let removed = self.entries.remove(handle)?;
        let empty = match self.held.get_mut(&removed.connection) {
            Some(count) => {
                *count = count.saturating_sub(1);
                *count == 0
            }
            None => false,
        };
        if empty {
            self.held.remove(&removed.connection);
        }
        Some(removed)
    }

    /// One connection owns at most [`MAX_HANDLES_PER_CONNECTION`] places, whether it mints a new
    /// handle or takes over one another connection registered; the whole map is capped too.
    fn register(
        &mut self,
        connection: ConnectionId,
        observed: SocketAddr,
        now: Duration,
        handle: Handle,
        key: Vec<u8>,
    ) {
        let same_connection = self
            .entries
            .get(&handle)
            .is_some_and(|entry| entry.connection == connection);
        let mut effective = self.held.get(&connection).copied().unwrap_or(0);
        if same_connection {
            effective = effective.saturating_sub(1);
        }
        if effective >= MAX_HANDLES_PER_CONNECTION {
            self.evict_oldest(|existing, entry| {
                entry.connection == connection && *existing != handle
            });
        }
        self.release_entry(handle);
        let charge =
            REGISTRY_ENTRY_OVERHEAD.saturating_add(u64::try_from(key.len()).unwrap_or(u64::MAX));
        if self.entries.len() >= self.capacity.max_handles() {
            self.evict_oldest(|_, _| true);
        }
        // Evict the oldest entries while the share left beside the admitted connections and
        // active uses has no room for the new one; with the registry empty nothing is left to
        // evict, so the admitted connection's mandatory entry is charged past the share.
        let mut charged = self.ledger.try_charge(charge);
        if !charged {
            let mut victims: Vec<(Duration, Handle)> = self
                .entries
                .iter()
                .map(|(handle, entry)| (entry.expires, *handle))
                .collect();
            victims.sort_unstable_by_key(|(expires, _)| *expires);
            for (_, victim) in victims {
                self.release_entry(victim);
                if self.ledger.try_charge(charge) {
                    charged = true;
                    break;
                }
            }
        }
        if !charged {
            // With the registry empty there is nothing to evict; an admitted connection always
            // gets its registration, so the charge is mandatory.
            self.ledger.charge(charge);
        }
        *self.held.entry(connection).or_insert(0) += 1;
        self.entries.insert(
            handle,
            Entry {
                address: observed,
                connection,
                expires: now.saturating_add(REGISTRATION_TTL),
                key,
                charge,
            },
        );
    }

    /// Removes `handle` and releases what it charged against the ledger.
    fn release_entry(&mut self, handle: Handle) -> bool {
        match self.remove_entry(&handle) {
            Some(removed) => {
                self.ledger.release(removed.charge);
                true
            }
            None => false,
        }
    }

    /// Removes the matching entry closest to expiry, releasing its charge.
    fn evict_oldest(&mut self, wanted: impl Fn(&Handle, &Entry) -> bool) -> bool {
        let oldest = self
            .entries
            .iter()
            .filter(|(handle, entry)| wanted(handle, entry))
            .min_by_key(|(_, entry)| entry.expires)
            .map(|(handle, _)| *handle);
        oldest.is_some_and(|victim| self.release_entry(victim))
    }

    fn asking(&self, connection: ConnectionId) -> usize {
        self.waiting
            .values()
            .filter(|waiting| waiting.connection == connection)
            .count()
    }

    fn carrying(&self, connection: ConnectionId) -> usize {
        self.carried
            .values()
            .filter(|carried| carried.first == connection || carried.second == connection)
            .count()
    }

    fn remove_waiting(&mut self, key: (Handle, Handle)) -> Option<Waiting> {
        let waiting = self.waiting.remove(&key)?;
        self.ledger.release(PENDING_TUNNEL_CHARGE);
        Some(waiting)
    }

    pub fn disconnect(&mut self, connection: ConnectionId) {
        let mut freed = 0u64;
        let stale: Vec<Handle> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.connection == connection)
            .map(|(handle, _)| *handle)
            .collect();
        for handle in stale {
            if let Some(removed) = self.remove_entry(&handle) {
                freed = freed.saturating_add(removed.charge);
            }
        }
        let waiting = self
            .waiting
            .values()
            .filter(|waiting| waiting.connection == connection)
            .count();
        self.waiting
            .retain(|_, waiting| waiting.connection != connection);
        freed = freed.saturating_add(
            PENDING_TUNNEL_CHARGE.saturating_mul(u64::try_from(waiting).unwrap_or(u64::MAX)),
        );
        if freed > 0 {
            self.ledger.release(freed);
        }
        self.carried
            .retain(|_, carried| carried.first != connection && carried.second != connection);
    }

    /// An entry that is gone means the peer asked in the instant before.
    #[must_use]
    pub fn still_waiting(
        &self,
        key: (Handle, Handle),
        connection: ConnectionId,
        token: u64,
    ) -> bool {
        self.waiting
            .get(&key)
            .is_some_and(|waiting| waiting.connection == connection && waiting.token == token)
    }

    /// `false` means the peer asked and the tunnel is already carried, the connection went away,
    /// or a newer request on the same pair has taken this wait's place.
    pub fn give_up(&mut self, key: (Handle, Handle), connection: ConnectionId, token: u64) -> bool {
        self.still_waiting(key, connection, token) && self.remove_waiting(key).is_some()
    }

    /// Exact, so a task whose tunnel ended after [`Self::disconnect`] cannot free a newer one.
    pub fn tunnel_ended(&mut self, key: (Handle, Handle), carried: Carried) {
        if self.carried.get(&key) == Some(&carried) {
            self.carried.remove(&key);
        }
    }

    /// Lazy: it runs at the start of every request, so no timer is needed. The registry does not
    /// expire waiting tunnel entries: `disconnect` removes them, and the server's own wait ends
    /// them after `TUNNEL_CONSENT`.
    fn expire(&mut self, now: Duration) {
        let mut freed = 0u64;
        let stale: Vec<Handle> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.expires <= now)
            .map(|(handle, _)| *handle)
            .collect();
        for handle in stale {
            if let Some(removed) = self.remove_entry(&handle) {
                freed = freed.saturating_add(removed.charge);
            }
        }
        if freed > 0 {
            self.ledger.release(freed);
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<(Handle, SocketAddr)> {
        let mut entries: Vec<(Handle, SocketAddr)> = self
            .entries
            .iter()
            .map(|(handle, entry)| (*handle, entry.address))
            .collect();
        entries.sort_by_key(|(handle, _)| *handle);
        entries
    }

    /// Every field is named in the destructuring below, so a field cannot be added silently.
    #[must_use]
    pub fn render(&self, now: Duration) -> String {
        let Self {
            entries,
            held: _,
            waiting,
            carried,
            introductions: _,
            // Named here so a field added to the registry still stops this compiling.
            capacity: _,
            ledger: _,
            next_wait: _,
        } = self;
        let mut registrations: Vec<(&Handle, &Entry)> = entries.iter().collect();
        registrations.sort_by_key(|(handle, _)| **handle);
        let mut rendered = String::new();
        for (handle, entry) in registrations {
            let Entry {
                address,
                connection,
                expires,
                key: _,
                charge: _,
            } = entry;
            let liveness = if *expires > now { "live" } else { "expired" };
            let _ = writeln!(
                rendered,
                "{handle} at {address} on {connection:?} {liveness}"
            );
        }
        let mut requests: Vec<(&(Handle, Handle), &Waiting)> = waiting.iter().collect();
        requests.sort_by_key(|(key, _)| **key);
        for (key, waiting) in requests {
            let Waiting {
                from, connection, ..
            } = waiting;
            let _ = writeln!(
                rendered,
                "tunnel {key:?} waiting on {connection:?} asked by {from}"
            );
        }
        let mut tunnels: Vec<(&(Handle, Handle), &Carried)> = carried.iter().collect();
        tunnels.sort_by_key(|(key, _)| **key);
        for (key, carried) in tunnels {
            let Carried { first, second } = carried;
            let _ = writeln!(
                rendered,
                "tunnel {key:?} carried between {first:?} and {second:?}"
            );
        }
        rendered
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.waiting.is_empty() && self.carried.is_empty()
    }
}
