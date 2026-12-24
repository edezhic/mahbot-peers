//! What the beacon remembers is its content maps — registrations (handle → address, live
//! connection, expiry, sealed key material), tunnel requests waiting for the other machine, and the
//! tunnels being carried — plus the rate and capacity bookkeeping that bounds them: a bounded
//! per-connection introduction bucket (rate-limit bookkeeping only, never pending introduction
//! content), the served-connection capacity its shares derive from, and a wrapping token
//! distinguishing successive waits. Nothing else — no payload, no pending introduction, no bytes:
//! the beacon never holds what it relays, and a tunnel is a pair of streams carrying the pair's own
//! encrypted connection. It knows nobody behind a handle; its shares are per connection and its
//! capacity is global. `is_empty()` reports only the content maps.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::time::Duration;

use mahbot_peers::internals::beacon::{Found, Handle, Push, Refusal, Request, Response};
use mahbot_peers::internals::rate::Bounded;

use crate::capacity::MAX_CONNECTIONS;

/// Housekeeping, not an attempt limit: it never gates an acquaintance and says nothing about trust.
pub const REGISTRATION_TTL: Duration = Duration::from_secs(120);

/// The "at the same moment" in the tunnel's rule: each machine asks, waits this long, and asks
/// again.
pub const TUNNEL_CONSENT: Duration = Duration::from_secs(5);

/// A carried tunnel holds two connections, so a beacon serving fewer than 256 carries fewer than
/// this.
pub const MAX_TUNNELS: usize = 128;

/// One part in this of what the beacon serves, charged to each connection the place joins.
pub const CARRIED_SHARE: usize = 64;

pub const MAX_CARRIED_PER_CONNECTION: usize = MAX_CONNECTIONS / CARRIED_SHARE;

pub const MAX_PENDING_TUNNELS: usize = 512;

/// One part in this of what the beacon serves, so one connection can never take the whole waiting
/// room.
pub const PENDING_SHARE: usize = 16;

pub const MAX_PENDING_PER_CONNECTION: usize = MAX_CONNECTIONS / PENDING_SHARE;

/// A connection holds at most this many registration handles: a few epochs' handles while older
/// ones expire. A machine that mints more replaces its oldest place rather than growing memory.
pub const MAX_HANDLES_PER_CONNECTION: usize = 4;

/// The whole registry, so a bookkeeping fault cannot grow the entries map past what the
/// connections' shares account for.
pub const MAX_HANDLES: usize = MAX_CONNECTIONS * MAX_HANDLES_PER_CONNECTION;

/// A connection's introduction budget: a ceremony sends a handful of flights in quick succession, so
/// a burst is allowed; a connection past it is answered as if the addressee had no registration, so
/// nothing is stored or relayed.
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
/// introduction content), the served-connection capacity the shares derive from, and a wrapping
/// token distinguishing successive waits. [`Registry::is_empty`] reports only the content maps.
#[derive(Debug)]
pub struct Registry {
    entries: HashMap<Handle, Entry>,
    waiting: HashMap<(Handle, Handle), Waiting>,
    carried: HashMap<(Handle, Handle), Carried>,
    introductions: Bounded<ConnectionId, Duration>,
    served: usize,
    next_wait: u64,
}
impl Default for Registry {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            waiting: HashMap::new(),
            carried: HashMap::new(),
            introductions: Bounded::new(
                MAX_INTRODUCE_CONNECTIONS,
                INTRODUCE_BURST,
                INTRODUCE_PER_SECOND,
            ),
            served: MAX_CONNECTIONS,
            next_wait: 0,
        }
    }
}

impl Registry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// So the shares it hands one connection are proportions of what the host's memory really
    /// allows.
    pub fn serve(&mut self, connections: usize) {
        self.served = connections;
    }

    /// The ceiling, and no more than one carried tunnel per two connections served.
    fn carried_limit(&self) -> usize {
        MAX_TUNNELS.min(self.served / 2)
    }

    fn pending_limit(&self) -> usize {
        MAX_PENDING_TUNNELS.min(self.served)
    }

    fn carried_share(&self) -> usize {
        (self.served / CARRIED_SHARE).max(1)
    }

    fn pending_share(&self) -> usize {
        (self.served / PENDING_SHARE).max(1)
    }

    /// One bounded bucket per connection, oldest evicted at the cap, so per-sender introduction
    /// bookkeeping cannot grow with the connections a caller opens.
    fn admit_introduction(&mut self, connection: ConnectionId, now: Duration) -> bool {
        self.introductions.take(connection, now)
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
                if !self.admit_introduction(connection, now) {
                    return Action::Reply(Response::UnknownPeer(to));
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
                        self.waiting.remove(&key);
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
        let mut held = 0;
        let mut oldest: Option<(Handle, Duration)> = None;
        for (existing, entry) in &self.entries {
            if entry.connection != connection || *existing == handle {
                continue;
            }
            held += 1;
            if oldest.is_none_or(|(_, expires)| entry.expires < expires) {
                oldest = Some((*existing, entry.expires));
            }
        }
        if held >= MAX_HANDLES_PER_CONNECTION
            && let Some((victim, _)) = oldest
        {
            self.entries.remove(&victim);
        }
        if !self.entries.contains_key(&handle) && self.entries.len() >= MAX_HANDLES {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.expires)
                .map(|(handle, _)| *handle);
            if let Some(victim) = oldest {
                self.entries.remove(&victim);
            }
        }
        self.entries.insert(
            handle,
            Entry {
                address: observed,
                connection,
                expires: now.saturating_add(REGISTRATION_TTL),
                key,
            },
        );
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

    pub fn disconnect(&mut self, connection: ConnectionId) {
        self.entries
            .retain(|_, entry| entry.connection != connection);
        self.waiting
            .retain(|_, waiting| waiting.connection != connection);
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
        if self.still_waiting(key, connection, token) {
            self.waiting.remove(&key);
            return true;
        }
        false
    }

    /// Exact, so a task whose tunnel ended after [`Self::disconnect`] cannot free a newer one.
    pub fn tunnel_ended(&mut self, key: (Handle, Handle), carried: Carried) {
        if self.carried.get(&key) == Some(&carried) {
            self.carried.remove(&key);
        }
    }

    /// Lazy: it runs at the start of every request, so no timer is needed. Tunnel requests are not
    /// timed: `disconnect` removes waiting entries, and the server drops their pending streams.
    fn expire(&mut self, now: Duration) {
        self.entries.retain(|_, entry| entry.expires > now);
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
            waiting,
            carried,
            introductions: _,
            // Named here so a field added to the registry still stops this compiling.
            served: _,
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
