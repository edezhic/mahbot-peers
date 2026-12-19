//! What the beacon remembers: one map of registrations (id → address, live connection, expiry), one
//! of tunnel requests waiting for the other machine, and one of the tunnels being carried. Nothing
//! else — no payload, no pending introduction, no bytes: the beacon never holds what it relays, and
//! a tunnel is a pair of streams carrying the pair's own encrypted connection. The shares are per
//! identity, so one machine cannot take every place with the one key it has.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::time::Duration;

use mahbot_peers::identity::{PeerId, PublicKey};
use mahbot_peers::internals::beacon::{Push, Refusal, Request, Response, tunnel_consent};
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

/// One part in this of what the beacon serves, charged to both identities the place joins.
pub const CARRIED_SHARE: usize = 64;

pub const MAX_CARRIED_PER_CALLER: usize = MAX_CONNECTIONS / CARRIED_SHARE;

pub const MAX_PENDING_TUNNELS: usize = 512;

/// One part in this of what the beacon serves, so one identity can never take the whole waiting
/// room.
pub const PENDING_SHARE: usize = 16;

pub const MAX_PENDING_PER_CALLER: usize = MAX_CONNECTIONS / PENDING_SHARE;

/// A caller's introduction budget: a ceremony sends a handful of flights in quick succession, so a
/// burst is allowed; a caller past it is answered as if the addressee had no registration, so
/// nothing is stored or relayed.
pub const INTRODUCE_BURST: u32 = 16;

pub const INTRODUCE_PER_SECOND: u32 = 4;

/// How many callers keep a bucket; the oldest entry goes when a new key arrives at the cap.
const MAX_INTRODUCE_CALLERS: usize = 64;

/// The core never sees a socket, so it names connections by number and the server resolves them.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ConnectionId(pub u64);

/// The pair in one order, so both sides of a request name the same entry.
#[must_use]
pub fn tunnel_key(a: PeerId, b: PeerId) -> (PeerId, PeerId) {
    if a < b { (a, b) } else { (b, a) }
}

#[derive(Debug)]
struct Entry {
    address: SocketAddr,
    connection: ConnectionId,
    expires: Duration,
}

/// A tunnel request waiting for the other machine to ask for the same pair.
#[derive(Debug)]
struct Waiting {
    /// So a second request from the same machine is refused rather than paired with its own first
    /// one.
    peer: PeerId,
    connection: ConnectionId,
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
        peer: PeerId,
        frame: Vec<u8>,
    },
    /// The first side's streams are the ones the caller takes.
    Pair {
        key: (PeerId, PeerId),
        carried: Carried,
    },
    /// The caller keeps its own streams and answers `TunnelNotAsked` when [`TUNNEL_CONSENT`]
    /// passes.
    Wait {
        key: (PeerId, PeerId),
    },
}

/// The streams of a waiting request are the server's and live beside it.
#[derive(Debug)]
pub struct Registry {
    entries: HashMap<PeerId, Entry>,
    waiting: HashMap<(PeerId, PeerId), Waiting>,
    carried: HashMap<(PeerId, PeerId), Carried>,
    introductions: Bounded<PeerId, Duration>,
    served: usize,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            waiting: HashMap::new(),
            carried: HashMap::new(),
            introductions: Bounded::new(
                MAX_INTRODUCE_CALLERS,
                INTRODUCE_BURST,
                INTRODUCE_PER_SECOND,
            ),
            served: MAX_CONNECTIONS,
        }
    }
}

impl Registry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// So the shares it hands one identity are proportions of what the host's memory really allows.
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

    /// One bounded bucket per caller, oldest evicted at the cap, so per-sender introduction
    /// bookkeeping cannot grow with the keys a caller invents.
    fn admit_introduction(&mut self, caller: PeerId, now: Duration) -> bool {
        self.introductions.take(caller, now)
    }

    /// The caller's key and address are never taken from the request: there is no field for either.
    pub fn handle(
        &mut self,
        caller: &PublicKey,
        connection: ConnectionId,
        observed: SocketAddr,
        now: Duration,
        request: Request,
    ) -> Action {
        self.expire(now);
        let caller_id = caller.fingerprint();
        match request {
            Request::Register => {
                self.entries.insert(
                    caller_id,
                    Entry {
                        address: observed,
                        connection,
                        expires: now.saturating_add(REGISTRATION_TTL),
                    },
                );
                Action::Reply(Response::Registered {
                    lifetime: REGISTRATION_TTL,
                })
            }
            Request::Lookup(id) => Action::Reply(Response::Address(
                self.entries.get(&id).map(|entry| entry.address),
            )),
            Request::ObservedAddress => Action::Reply(Response::Observed(observed)),
            Request::Introduce {
                to,
                signature,
                payload,
            } => {
                if !self.admit_introduction(caller_id, now) {
                    return Action::Reply(Response::UnknownPeer(to));
                }
                let Some(entry) = self.entries.get(&to) else {
                    return Action::Reply(Response::UnknownPeer(to));
                };
                Action::Deliver {
                    connection: entry.connection,
                    peer: to,
                    frame: Push::Introduction {
                        public: caller.clone(),
                        to,
                        signature,
                        payload,
                    }
                    .encode(),
                }
            }
            Request::Tunnel { to, signature } => {
                if !tunnel_consent(caller, to, &signature) {
                    return Action::Reply(Response::Refused(Refusal::TunnelSignature));
                }
                // A machine cannot ask for itself: refusing keeps one from taking slots for a loop.
                if caller_id == to {
                    return Action::Reply(Response::Refused(Refusal::TunnelNotAsked));
                }
                let key = tunnel_key(caller_id, to);
                match self.waiting.get(&key) {
                    Some(waiting) if waiting.peer != caller_id => {
                        // Both sides are charged, so asking first is not a way around the share.
                        if self.carried.len() >= self.carried_limit()
                            || self.carrying(caller_id) >= self.carried_share()
                            || self.carrying(waiting.peer) >= self.carried_share()
                        {
                            return Action::Reply(Response::Refused(Refusal::TunnelFull));
                        }
                        let carried = Carried {
                            first: waiting.connection,
                            second: connection,
                        };
                        self.waiting.remove(&key);
                        self.carried.insert(key, carried);
                        Action::Pair { key, carried }
                    }
                    // The first request keeps its place, so a machine cannot pair with itself.
                    Some(_) => Action::Reply(Response::Refused(Refusal::TunnelNotAsked)),
                    // A second request has nothing to pair with, and that is not the same fact as
                    // full.
                    None if self.carried.contains_key(&key) => {
                        Action::Reply(Response::Refused(Refusal::TunnelCarried))
                    }
                    None if self.waiting.len() >= self.pending_limit()
                        || self.asking(caller_id) >= self.pending_share() =>
                    {
                        Action::Reply(Response::Refused(Refusal::TunnelFull))
                    }
                    None => {
                        self.waiting.insert(
                            key,
                            Waiting {
                                peer: caller_id,
                                connection,
                            },
                        );
                        Action::Wait { key }
                    }
                }
            }
        }
    }

    fn asking(&self, caller: PeerId) -> usize {
        self.waiting
            .values()
            .filter(|waiting| waiting.peer == caller)
            .count()
    }

    fn carrying(&self, caller: PeerId) -> usize {
        self.carried
            .keys()
            .filter(|(first, second)| *first == caller || *second == caller)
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
    pub fn waiting(&self, key: (PeerId, PeerId), connection: ConnectionId) -> bool {
        self.waiting
            .get(&key)
            .is_some_and(|waiting| waiting.connection == connection)
    }

    /// `false` means the peer asked and the tunnel is already carried, or the connection went away.
    pub fn give_up(&mut self, key: (PeerId, PeerId), connection: ConnectionId) -> bool {
        if self.waiting(key, connection) {
            self.waiting.remove(&key);
            return true;
        }
        false
    }

    /// Exact, so a task whose tunnel ended after [`Self::disconnect`] cannot free a newer one.
    pub fn tunnel_ended(&mut self, key: (PeerId, PeerId), carried: Carried) {
        if self.carried.get(&key) == Some(&carried) {
            self.carried.remove(&key);
        }
    }

    /// Lazy: it runs at the start of every request, so no timer is needed. Tunnel requests are not
    /// swept; they live as long as the task holding their streams.
    fn expire(&mut self, now: Duration) {
        self.entries.retain(|_, entry| entry.expires > now);
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<(PeerId, SocketAddr)> {
        let mut entries: Vec<(PeerId, SocketAddr)> = self
            .entries
            .iter()
            .map(|(id, entry)| (*id, entry.address))
            .collect();
        entries.sort_by_key(|(id, _)| *id);
        entries
    }

    /// Every field is named in the destructuring below, so a payload field cannot be added
    /// silently.
    #[must_use]
    pub fn render(&self, now: Duration) -> String {
        let Self {
            entries,
            waiting,
            carried,
            introductions: _,
            // Named here so a field added to the registry still stops this compiling.
            served: _,
        } = self;
        let mut registrations: Vec<(&PeerId, &Entry)> = entries.iter().collect();
        registrations.sort_by_key(|(id, _)| **id);
        let mut rendered = String::new();
        for (id, entry) in registrations {
            let Entry {
                address,
                connection,
                expires,
            } = entry;
            let liveness = if *expires > now { "live" } else { "expired" };
            let _ = writeln!(rendered, "{id:?} at {address} on {connection:?} {liveness}");
        }
        let mut requests: Vec<(&(PeerId, PeerId), &Waiting)> = waiting.iter().collect();
        requests.sort_by_key(|(key, _)| **key);
        for (key, waiting) in requests {
            let Waiting { peer, connection } = waiting;
            let _ = writeln!(
                rendered,
                "tunnel {key:?} waiting on {connection:?} asked by {peer:?}"
            );
        }
        let mut tunnels: Vec<(&(PeerId, PeerId), &Carried)> = carried.iter().collect();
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
