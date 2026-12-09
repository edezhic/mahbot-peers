//! What the beacon remembers, and what it answers.
//!
//! One map of registrations: id → (address, live connection, expiry); one map of
//! tunnel requests waiting for the other machine to ask; and one map of the tunnels the
//! beacon is carrying. Nothing else — no payload, no pending introduction, no attempt
//! counter, no bytes. A request is answered from those maps and the caller's own
//! connection, and an introduction is turned into a frame for the addressee's connection
//! in the same step, so the beacon never holds the bytes it relays. A tunnel is a pair of
//! streams the server copies between; the bytes are the pair's own, encrypted end to end,
//! and the beacon reads none of them. At most [`MAX_TUNNELS`] are carried at once, at most
//! [`MAX_PENDING_TUNNELS`] requests may wait, one identity may hold one in [`PENDING_SHARE`] of the
//! served connections as waiting requests and be one side of one in [`CARRIED_SHARE`] of them as
//! carried ones — [`MAX_PENDING_PER_CALLER`] and [`MAX_CARRIED_PER_CALLER`] at the fixed ceiling;
//! past any of those a request is refused. Those fixed figures are ceilings on a machine with
//! enough memory: the beacon serves at most [`crate::capacity::MAX_CONNECTIONS`] connections, and a
//! carried tunnel holds two of them and a waiting request one, so a host with less memory serves
//! fewer tunnels and less waiting room — see [`Registry::serve`], which is how the count the beacon
//! decided on reaches the shares below.
//!
//! The shares are per identity, not per machine: the beacon counts the keys that ask, and a
//! party that mints enough identities can still take every carried place. What the shares stop is
//! one machine taking them with the one key it has, which is the cheap version — a single keeper
//! asking for the same peers over and over. No stateless beacon can do better, because two keys
//! on one machine are two keys to it. Each share is a proportion of what the beacon serves, so a
//! small host does not let one machine take half of it.
//!
//! The streams of a waiting request are the one thing the beacon holds that is not in this
//! registry: `server.rs`'s `Shared::pending` owns them, because a stream is the server's and not a
//! fact about a pair. They are named here so that "the registry is everything the beacon knows" is
//! not read as "everything the beacon holds".
//!
//! Time is a parameter. The registrations are swept on every request, so an expired one is
//! never answered even if the connection that made it is still open, and the sweep needs no
//! timer of its own. A tunnel request is not swept: it lives exactly as long as the task that
//! holds its streams, which answers it one consent window after asking.
//!
//! The latest registration for an id wins. A machine that presents a copied key
//! therefore displaces the original here — which is why the product drops a
//! connection that presents this machine's own id before it ever reaches a peer;
//! the beacon has no way to tell a copy from the real machine and is not asked to.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::time::Duration;

use mahbot_peers::identity::{PeerId, PublicKey};
use mahbot_peers::internals::beacon::{Push, Refusal, Request, Response, tunnel_consent};

use crate::capacity::MAX_CONNECTIONS;

/// How long a registration lasts without a refresh. It is housekeeping, not an
/// attempt limit: it never gates an acquaintance and says nothing about trust.
pub const REGISTRATION_TTL: Duration = Duration::from_secs(120);

/// How long a tunnel request is held waiting for the other machine to ask for the same
/// pair. It is the "at the same moment" in the tunnel's rule: two machines' dials are
/// independently scheduled, so each asks, waits this long, and asks again.
pub const TUNNEL_CONSENT: Duration = Duration::from_secs(5);

/// How many tunnels the beacon carries at once. Past it a request is refused.
///
/// It is the ceiling on a machine with enough memory: a carried tunnel holds two connections, so a
/// beacon serving fewer than 256 connections carries fewer than this, and one serving fewer than
/// two carries none.
pub const MAX_TUNNELS: usize = 128;

/// One identity's share of the carried places: one part in this of what the beacon serves.
///
/// [`MAX_TUNNELS`] alone lets one identity hold every carried place, because a place costs
/// nothing to keep: a machine whose keepers keep asking for the same peers fills the beacon with
/// pairs of its own and denies the fallback to everyone else. A sixty-fourth of what the beacon
/// serves is well above what one honest machine's keepers need at once and well below the whole.
/// It is charged where the place is taken, to both identities the place joins — the one that
/// asked first as much as the one that asked second — so a machine cannot escape its share by
/// always asking first. A request that would put either side past its share is answered as the
/// beacon having no room, which is the answer [`MAX_TUNNELS`] gives and the one a pair reads as
/// the fallback being full.
///
/// The honest residual is that this is a share of identities, not of machines. A party that mints
/// enough identities can still take every carried place: two minted keys that ask for each other
/// are a carried pair, and the beacon cannot tell them from two machines. The share is what stops
/// one machine from doing it alone, with the one key it has — which is the cheap version, and the
/// one a single keeper left running would do by itself.
pub const CARRIED_SHARE: usize = 64;

/// One identity's share of the carried places at the fixed ceiling.
pub const MAX_CARRIED_PER_CALLER: usize = MAX_CONNECTIONS / CARRIED_SHARE;

/// How many tunnel requests may wait for their peer at once.
pub const MAX_PENDING_TUNNELS: usize = 512;

/// One identity's share of the waiting room: one part in this of what the beacon serves.
///
/// The global bound alone lets one identity hold every waiting place with requests for peers it
/// invented, which would deny the fallback to every other pair for as long as it keeps asking. A
/// machine's keepers dial their pairs independently, so a busy one has several outstanding at once
/// and this is well above that; it is a sixteenth of what the beacon serves, so one identity can
/// never take more than its share of the waiting room. Waiting is not carrying: a request that
/// pairs takes a carried place, and those have their own share in [`CARRIED_SHARE`].
pub const PENDING_SHARE: usize = 16;

/// One identity's share of the waiting room at the fixed ceiling.
pub const MAX_PENDING_PER_CALLER: usize = MAX_CONNECTIONS / PENDING_SHARE;

/// One live connection to the beacon, as the server numbers it. The core never
/// sees a socket, so it names connections by number and the server resolves them.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ConnectionId(pub u64);

/// The key a tunnel request and a carried tunnel are filed under: the pair, in one
/// order, so both sides of a request name the same entry.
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
    /// The machine that asked, so a second request from the same machine is refused rather
    /// than paired with its own first one.
    peer: PeerId,
    /// The connection that asked: a machine that goes away takes its request with it.
    connection: ConnectionId,
}

/// One tunnel the beacon carries, and the two connections it joins.
///
/// It is handed around whole rather than as two ids in an order a caller has to remember: the
/// registry compares what it stored with what it is given, so a swapped pair cannot free another
/// tunnel's place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Carried {
    /// The connection that asked first.
    pub first: ConnectionId,
    /// The connection that asked second.
    pub second: ConnectionId,
}

/// What the server must do with one request.
#[derive(Debug)]
pub enum Action {
    /// Answer the caller with this.
    Reply(Response),
    /// Hand `frame` to the addressee's live connection, then answer `Delivered`
    /// if the write succeeded and `UnknownPeer(peer)` if it did not.
    Deliver {
        connection: ConnectionId,
        peer: PeerId,
        frame: Vec<u8>,
    },
    /// The peer asked for this machine too: `key` names the entry it is waiting on, `carried`
    /// the two connections that are now one tunnel — the first side's streams being the ones the
    /// caller takes.
    Pair {
        key: (PeerId, PeerId),
        carried: Carried,
    },
    /// The request is held for the peer. `key` names it; the caller keeps its own
    /// streams and answers `TunnelNotAsked` when [`TUNNEL_CONSENT`] passes with the
    /// entry still its own.
    Wait { key: (PeerId, PeerId) },
}

/// What the beacon remembers about the peers it serves; the streams of a waiting request are the
/// server's and live beside it — see the module note.
#[derive(Debug)]
pub struct Registry {
    entries: HashMap<PeerId, Entry>,
    waiting: HashMap<(PeerId, PeerId), Waiting>,
    carried: HashMap<(PeerId, PeerId), Carried>,
    /// How many connections the beacon decided it can serve: every share below is a proportion of
    /// it. A registry no server has been handed to yet serves the fixed ceiling, which is what a
    /// case that reads one without a server sees.
    served: usize,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            waiting: HashMap::new(),
            carried: HashMap::new(),
            served: MAX_CONNECTIONS,
        }
    }
}

impl Registry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Tell the registry how many connections the beacon serves, so the shares it hands one
    /// identity are proportions of what the host's memory really allows rather than of the
    /// ceiling.
    pub fn serve(&mut self, connections: usize) {
        self.served = connections;
    }

    /// The most tunnels the beacon carries at once: the ceiling, and no more than one per two
    /// connections it serves.
    fn carried_limit(&self) -> usize {
        MAX_TUNNELS.min(self.served / 2)
    }

    /// The most requests that may wait at once: the ceiling, and no more than one per connection.
    fn pending_limit(&self) -> usize {
        MAX_PENDING_TUNNELS.min(self.served)
    }

    /// One identity's share of the carried places, never less than one.
    fn carried_share(&self) -> usize {
        (self.served / CARRIED_SHARE).max(1)
    }

    /// One identity's share of the waiting room, never less than one.
    fn pending_share(&self) -> usize {
        (self.served / PENDING_SHARE).max(1)
    }

    /// Answer one request from `caller`, whose connection is `connection` and
    /// whose path the beacon observes as `observed`.
    ///
    /// The caller's key and address are never taken from the request: there is no field for
    /// either. They come from the handshake and the path, and every name the registry files
    /// something under is the digest of that key.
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
                // A machine cannot ask for itself: a tunnel joins two machines, and a request
                // whose two ends are one machine has nobody to ask. Refusing it is what keeps a
                // single machine from taking carried slots for a loop it cannot use.
                if caller_id == to {
                    return Action::Reply(Response::Refused(Refusal::TunnelNotAsked));
                }
                let key = tunnel_key(caller_id, to);
                match self.waiting.get(&key) {
                    // The peer asked first: the two become one tunnel, and the entry it
                    // was waiting under is gone.
                    Some(waiting) if waiting.peer != caller_id => {
                        // The pairing takes a carried place, and one identity may be a side of
                        // only its share of them: a machine whose keepers keep asking would
                        // otherwise fill the beacon with pairs of its own. Both sides are
                        // charged — the one that asked first as much as the one that asked
                        // second — so asking first is not a way around the share.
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
                    // This machine already has a request waiting for the same peer, and the
                    // peer has not asked: the first keeps its place and this one is answered as
                    // one nobody has asked for, so a machine cannot pair with itself.
                    Some(_) => Action::Reply(Response::Refused(Refusal::TunnelNotAsked)),
                    // The pair already has a tunnel: a second request has nothing to pair
                    // with, and saying so is not the same fact as being full.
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

    /// How many requests `caller` has waiting now.
    fn asking(&self, caller: PeerId) -> usize {
        self.waiting
            .values()
            .filter(|waiting| waiting.peer == caller)
            .count()
    }

    /// How many carried tunnels name `caller` as one side now. The key is the pair, so the two
    /// names in it are the two identities the tunnel joins.
    fn carrying(&self, caller: PeerId) -> usize {
        self.carried
            .keys()
            .filter(|(first, second)| *first == caller || *second == caller)
            .count()
    }

    /// Forget every registration made over a connection that has gone, and every
    /// tunnel request or carried tunnel it held.
    pub fn disconnect(&mut self, connection: ConnectionId) {
        self.entries
            .retain(|_, entry| entry.connection != connection);
        self.waiting
            .retain(|_, waiting| waiting.connection != connection);
        self.carried
            .retain(|_, carried| carried.first != connection && carried.second != connection);
    }

    /// Whether `connection` is the request waiting under `key`.
    ///
    /// The side that asked asks this before it publishes its streams: an entry that is gone means
    /// the peer asked in the instant before, and the answer is the one that side already has.
    #[must_use]
    pub fn waiting(&self, key: (PeerId, PeerId), connection: ConnectionId) -> bool {
        self.waiting
            .get(&key)
            .is_some_and(|waiting| waiting.connection == connection)
    }

    /// Take back the request `connection` made under `key`, answering whether it was still its
    /// own. `false` means the request is no longer that connection's: the peer asked and the
    /// tunnel is already being carried, or the connection that made it went away — the streams
    /// belong to the side that paired them, or to nobody.
    ///
    /// A request lives as long as the task that holds its streams, which answers it
    /// [`TUNNEL_CONSENT`] after asking; [`Self::disconnect`] is the one other thing that removes
    /// it, when the asking connection closes.
    pub fn give_up(&mut self, key: (PeerId, PeerId), connection: ConnectionId) -> bool {
        if self.waiting(key, connection) {
            self.waiting.remove(&key);
            return true;
        }
        false
    }

    /// A tunnel the beacon carried has ended; its place is free again.
    ///
    /// The two connections that were paired are named so the removal is exact: a task whose
    /// tunnel ended after [`Self::disconnect`] had already freed the slot must not take a newer
    /// tunnel's place with it.
    pub fn tunnel_ended(&mut self, key: (PeerId, PeerId), carried: Carried) {
        if self.carried.get(&key) == Some(&carried) {
            self.carried.remove(&key);
        }
    }

    /// Drop every registration whose lifetime has run out. The sweep is lazy: it runs at the
    /// start of every request, so no timer is needed.
    ///
    /// Tunnel requests are not swept: one lives as long as the task that holds its streams, which
    /// answers it [`TUNNEL_CONSENT`] after asking, so only that task and [`Self::disconnect`]
    /// remove one.
    fn expire(&mut self, now: Duration) {
        self.entries.retain(|_, entry| entry.expires > now);
    }

    /// Every registration the beacon holds as of the last request — the sweep is
    /// lazy — and nothing else: no payload, no queue, no counter.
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

    /// A canonical rendering of everything the registry holds, one line per
    /// registration and one per tunnel request or carried tunnel, for the case that
    /// asserts the beacon stores no payload.
    ///
    /// Every field of the registry and of each entry is named in the destructuring
    /// below, so a field added to either stops this from compiling until it is named
    /// here too; a payload field therefore cannot be added silently. Expiry is
    /// rendered as whether the entry is still live at `now`, because the instant
    /// itself is the clock's and not a value a case can compare. A tunnel is rendered
    /// by its pair and its state: the bytes it carries are never a field.
    #[must_use]
    pub fn render(&self, now: Duration) -> String {
        let Self {
            entries,
            waiting,
            carried,
            // The one field that is a setting rather than something held about a pair: it is
            // named here so a field added to the registry still stops this from compiling.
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

    /// Whether the beacon knows nothing at all: no registration, no waiting request and no
    /// carried tunnel.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.waiting.is_empty() && self.carried.is_empty()
    }
}
