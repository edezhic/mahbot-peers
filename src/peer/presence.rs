//! One machine's presence at the beacon: one registration, kept alive by itself, and the one
//! reader of what the beacon pushes to it.
//!
//! The beacon keeps one registration per peer and the latest wins, so two sessions from one
//! machine displace each other. A registration made for a ceremony and closed with it would
//! leave the machine unfindable until something else registered; a refresh on another session
//! would move the registration to a session nobody reads, so a flight pushed to it would never
//! arrive. One session, held here, is the answer to both: every refresh is a request on the
//! same connection, and one reader takes everything the beacon pushes.
//!
//! # The registration keeps itself alive
//!
//! `Presence::build` makes one and `Presence::start` starts the two tasks below on the runtime the
//! caller handed the endpoint, and they run until the run is stopped or until the machine runner's
//! future ends. A later start is a new run, and the tasks of the run before it return at their next
//! check rather than registering beside it. A dial already in flight when a run stops is not
//! cancelled — it finishes first, within [`BEACON_REQUEST_TIMEOUT`], and the endpoint handle that
//! task carries goes with it — and the session it produces is closed unregistered instead of being
//! installed. Dropping the machine closes the endpoint, so the connection and the dial end with it
//! and both tasks finish; the socket is the caller's, and it may keep its own handle to it. The
//! beacon forgets the registration when the connection goes. Nothing else starts, stops or
//! refreshes it, so a machine whose runner is not running is not registered, and a person
//! comparing six symbols cannot lose the registration they are comparing under.
//!
//! The beacon forgets a registration when its lifetime passes, so the machine re-registers at a
//! third of the lifetime it was answered with — comfortably before the registration expires and
//! before the session's own idle timeout. A session that closes ends that wait at once, so the
//! next round dials instead of refreshing a connection that answers nothing. A beacon that is
//! down does not end the loop: it waits out the same growing gap a pair's recovery uses —
//! [`crate::peer::recovery`] — and opens a new session, so the machine registers itself again
//! once the beacon answers. A beacon that answers with another version of its protocol is not a
//! network outage, and it is not registered either: [`Registration`] tells the two apart, so a
//! product can say "the beacon is not reachable" or "the beacon is another build" instead of
//! looking as though nothing is wrong.
//!
//! Each registration is followed by one question — the address the beacon observed for this
//! machine — and the answer is kept here: it is what the machine offers in its own candidate list,
//! so a peer dials an address this machine vouched for. A renewal is the same round on a new
//! session rather than a refresh on the old one: the beacon observes a machine's address on the
//! connection it is asked over, so a refresh would report the old address. [`Presence::renew`]
//! moves the registration attempt, closes the session it held and drops the cached appearance in
//! one step, so nothing belonging to the attempt before it — a dial still in flight, a session it
//! opened, the address observed on it — is installed, registered on or kept: the session such a
//! dial produces is closed unregistered, and the next round dials for the attempt that replaced it.
//!
//! No request dials. [`Presence::lookup`], [`Presence::observed_address`] and
//! [`Presence::introduce`] ride the machine's registration, and a request that finds no session
//! waits for one until its own bound — [`BEACON_REQUEST_TIMEOUT`] — runs out, and then answers
//! [`BeaconError::Unavailable`] rather than opening a session of its own: the retry cadence is the
//! registration loop's, so a caller that asks again and again does not become it.
//!
//! # One reader, and where a payload goes
//!
//! The second task reads every introduction the beacon pushes, and what it does with one is
//! decided by the payload's own bytes before anything acts on it. There are three kinds and no
//! fourth.
//!
//! A *ceremony flight* — one of the closed set of pair messages — goes to the ceremony for the
//! peer it came from: [`Presence::flights`], never to another ceremony and never first-come. A
//! peer's flights wait for its ceremony in the order they arrive, which for this crate's ceremony
//! is the order they were sent — every flight is awaited before the next — `MAX_PENDING` of them
//! at most, because the next flight of an exchange is not a peer that gave up: taking the newer
//! one first would lose the step before it and end the ceremony as out of order. An opening from
//! a peer nobody waits on yet is held instead, one per peer, for `MAX_HELD` peers at most,
//! because the other machine may start the ceremony before this machine's person does;
//! [`Presence::openings`] takes those newest first, because an opening that has been sitting is
//! one whose initiator is likelier to have given up already. Only an opening is held: no other
//! flight can start a ceremony, so no other flight is worth keeping for one. A cancelled ceremony
//! takes its waiting slot with it, and the flights waiting in it go with the slot.
//!
//! A *coordination payload* is a candidate list, and it is never a ceremony flight: it is stored
//! here under the peer that sent it — 32 peers at most, the oldest evicted — and wakes whoever
//! waits for it, through `candidates` and `wait_for_candidates`. It is not delivered to a
//! ceremony even when one waits on that peer, it does not open one, and it is not written
//! anywhere durable: a candidate list is worth what the moment it arrived is worth, so one older
//! than `COORDINATION_FRESH` is not read at all. The list this machine *sends* is composed by
//! [`crate::peer::connect`], which offers the address the beacon observed for this machine first —
//! the appearance kept here from the registration — and then what the product declared and the
//! socket's own address, all of it inside [`crate::peer::MAX_CANDIDATES`].
//!
//! Anything else is *unrecognised* and is dropped: it wakes nobody, is stored nowhere and cannot
//! end a ceremony. That is a rule rather than a courtesy. A ceremony is the peer's whole
//! attention, so a candidate list is never sent to a peer while a ceremony with it is running —
//! `busy_with` is that question, and [`crate::peer::connect`] is the one sender — and a payload
//! this build does not understand has to be as harmless as one that never arrived.
//! A ceremony whose opening is still in flight is the one window this cannot see; it closes as
//! soon as the opening arrives, and the rule is what the crate can enforce rather than a promise
//! about a machine it has not heard from yet.
//!
//! A frame the reader refuses costs it nothing: the beacon relays what any machine hands it,
//! without looking at the signature, so the reader takes such a frame, drops it, and is ready for
//! the next one rather than sleeping out an idle period on a stranger's bad bytes.
//!
//! One rule decides whether a flight is a live one, on every path — handed to a person, or counted
//! as a ceremony the punch must not disturb — and it is the wait its sender is under: a machine
//! flight is dropped once it is older than `PAIR_FLIGHT_TIMEOUT`, while a confirmation is not,
//! because its sender waits for as long as the peer's person compares the same string — the
//! attempt's own lifetime, which the ceremony that claimed the peer bounds.
//!
//! A second presence over the same machine is not prevented from registering, and it would
//! displace the machine's registration: the crate cannot hold one registration per machine without
//! process-global state, which it does not have. The shape it offers is this type — one per
//! machine, built and started by the machine runner, and reached only through it.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use quinn::Runtime;

use crate::beacon::{BEACON_REQUEST_TIMEOUT, Beacon, BeaconError, Introduction, Session, timeout};
use crate::identity::PeerId;
use crate::peer::pair::{PAIR_FLIGHT_TIMEOUT, waits_for_the_attempt};
use crate::peer::recovery::{RECOVERY_DIALS, after, recheck};
use crate::peer::traverse::{self, Candidates};

/// How long a stored candidate list is used.
///
/// A list is worth what the moment it arrived is worth: the peer's mapping can move, so a list
/// older than this is treated as absent and a caller that needs one waits for a fresh one. A
/// minute is longer than any punch window and shorter than a registration's lifetime, which is what
/// keeps a stale list from being dialled in place of the peer's current addresses.
const COORDINATION_FRESH: Duration = Duration::from_secs(60);

/// The shortest refresh interval: a third of a tiny lifetime must not become a
/// busy loop, so the wait never falls below this.
const MIN_REFRESH: Duration = Duration::from_secs(1);

/// How long the reader waits on a live session with nothing pushed before it looks at the
/// session again, so a session that was replaced is noticed.
const READER_IDLE: Duration = Duration::from_secs(10);

/// How many peers a candidate list is kept for: a chosen bound, enough for the peers a machine
/// is actually dialling and small enough that a stranger cannot fill this machine's memory by
/// sending payloads it never answers. The oldest entry is the one evicted, and a peer that sends
/// again replaces its own.
const MAX_COORDINATED: usize = 32;

/// How many peers an opening is held for: a chosen bound, enough for the ceremonies a person can
/// be starting at once and small enough that a stranger cannot fill this machine's memory. The
/// newest openings are the ones kept, and [`Presence::openings`] hands them out newest first.
pub const MAX_HELD: usize = 4;

/// How many of one peer's flights wait for its ceremony: a chosen bound, not a protocol limit.
/// One side of an attempt sends at most three flights, so four leaves room for one attempt plus
/// the first flight of a peer that started again, and a peer that keeps sending cannot grow this
/// machine's memory.
pub const MAX_PENDING: usize = 4;

/// How this machine's registration at the beacon stands, readable at any time.
///
/// Not durable: a restart registers again, which is the same answer a stored state would give and
/// one fewer thing that can be wrong on disk. [`Display`](fmt::Display) says what the state is
/// rather than when; [`Self::Unreachable`], [`Self::VersionMismatch`] and [`Self::Full`] name how
/// long until the next try as a duration from the read, never a runtime instant. The state is the
/// attempt in progress's own answer, so it is true at the instant it is read, a renewal in flight
/// included: nothing of an attempt that has been superseded can be written over it.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Registration {
    /// Nothing is registered: the presence is not running, or it has not finished its first
    /// connect-and-register. A runner that ended leaves it here, so a machine nothing is
    /// accepting for is not shown as registered. It leaves this state for [`Self::Registered`],
    /// [`Self::Unreachable`], [`Self::VersionMismatch`] or [`Self::Full`] when a dial answers.
    Idle,
    /// The attempt in progress registered on a session that was open then, and the registration
    /// loop refreshes it before the beacon forgets it — it starts the next round at a third of the
    /// answered lifetime. A beacon that restarted, or lost the registration, is not
    /// visible here until that round answers.
    Registered,
    /// A registration is on its way, after the product reported that this machine's network moved.
    /// The session the attempt before it held is closed if there was one — the beacon observes a
    /// machine's address on the connection it is asked over, and the old address is the one the
    /// change may have invalidated — and so is every session a dial of that attempt produces. A
    /// fresh attempt that cannot reach the beacon replaces it with [`Self::Unreachable`], and one
    /// that meets another beacon version with [`Self::VersionMismatch`]; both name the next try.
    Renewing,
    /// The beacon could not be reached or would not take the registration. `dials` is how many
    /// of this episode have failed and `last` is what the beacon or the transport said. Once the
    /// episode is used up the loop keeps trying at the slow re-check, and the display says the
    /// episode is used up rather than counting past the cap. A beacon that answered under another
    /// protocol version is not this: it answered, so it is [`Self::VersionMismatch`].
    Unreachable {
        /// How long until the next try is due. Zero while a try is in flight.
        after: Duration,
        /// How many dials this episode has made, at most `RECOVERY_DIALS`.
        dials: u32,
        /// What the last one met, in the beacon's or the transport's own words — the far side's,
        /// shown to a person and never a decision this crate makes from.
        last: String,
    },
    /// The beacon speaks another version of the beacon protocol, so nothing was registered.
    ///
    /// Not [`Self::Unreachable`]: the beacon answered, and what it said is that the two sides are
    /// different builds — a person updates the beacon rather than the network. The registration
    /// keeps trying at the same pacing, because the beacon can be updated under it.
    VersionMismatch {
        /// How long until the next try is due. Zero while a try is in flight.
        after: Duration,
        /// The version the beacon speaks.
        beacon: u8,
        /// The version this machine speaks.
        spoken: u8,
    },
    /// The beacon answered that it has no room for another connection: it serves as many machines
    /// as its share of the host's memory allows, so nothing was registered.
    ///
    /// Not [`Self::Unreachable`]: the beacon answered, and calling it unreachable would be a lie
    /// about what happened. The registration keeps trying at the same pacing, because a place can
    /// come free, and a person's act is a beacon on a machine with more memory.
    Full {
        /// How long until the next try is due. Zero while a try is in flight.
        after: Duration,
        /// How many dials this episode has made, at most `RECOVERY_DIALS`.
        dials: u32,
    },
}

impl fmt::Display for Registration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Idle => f.write_str("not registered with the beacon"),
            Self::Registered => f.write_str("registered with the beacon"),
            Self::Renewing => f.write_str("registering again after this machine's network changed"),
            Self::Unreachable { dials, last, .. } => {
                write!(f, "the beacon is not reachable ({last})")?;
                episode(f, *dials)
            }
            Self::VersionMismatch { beacon, spoken, .. } => {
                f.write_str("the beacon speaks ")?;
                crate::beacon::version_disagreement(f, *spoken, *beacon)
            }
            Self::Full { dials, .. } => {
                f.write_str("the beacon is full: it has no room for another machine")?;
                episode(f, *dials)
            }
        }
    }
}

/// How far the episode of dials behind an answered failure has got: the tail the states that
/// name one share, so the two cannot word it differently.
fn episode(f: &mut fmt::Formatter<'_>, dials: u32) -> fmt::Result {
    if dials >= RECOVERY_DIALS {
        write!(f, "; this episode's {RECOVERY_DIALS} dials are used up")
    } else {
        write!(
            f,
            "; {dials} of this episode's {RECOVERY_DIALS} dials have failed"
        )
    }
}

/// The registration as the presence keeps it, with the deadline the runtime measures.
///
/// Crate-internal: the public [`Registration`] projects this against the runtime's clock, so a
/// deadline is a duration from the read and never an instant from the runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Status {
    Idle,
    Registered,
    Renewing,
    Unreachable {
        retry_at: Instant,
        dials: u32,
        last: String,
    },
    VersionMismatch {
        retry_at: Instant,
        beacon: u8,
        spoken: u8,
    },
    Full {
        retry_at: Instant,
        dials: u32,
    },
}

impl Status {
    /// The state a product reads, with the wait measured from `now`.
    fn project(&self, now: Instant) -> Registration {
        match self {
            Self::Idle => Registration::Idle,
            Self::Registered => Registration::Registered,
            Self::Renewing => Registration::Renewing,
            Self::Unreachable {
                retry_at,
                dials,
                last,
            } => Registration::Unreachable {
                after: retry_at.saturating_duration_since(now),
                dials: *dials,
                last: last.clone(),
            },
            Self::VersionMismatch {
                retry_at,
                beacon,
                spoken,
            } => Registration::VersionMismatch {
                after: retry_at.saturating_duration_since(now),
                beacon: *beacon,
                spoken: *spoken,
            },
            Self::Full { retry_at, dials } => Registration::Full {
                after: retry_at.saturating_duration_since(now),
                dials: *dials,
            },
        }
    }
}

/// One machine's registration at the beacon, and the one reader of what it pushes.
///
/// One per machine, built by the machine's own constructor: `Presence::build` makes it and
/// `Presence::start` starts its two tasks, which register at once and register again before the
/// beacon forgets them, until the run is stopped. The machine runner starts it from its run
/// future, so a machine that is not running is not findable. The endpoint the [`Beacon`] was built
/// over is the machine's, so the address the beacon observes is the one peers can dial.
pub struct Presence {
    inner: Arc<Inner>,
}

impl fmt::Debug for Presence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Presence")
            .field("beacon", &self.inner.beacon)
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}

impl Presence {
    /// Build a presence that is not registering yet.
    ///
    /// The machine runner builds its own this way and starts it from its run future, so a machine
    /// that is not running is not findable at the beacon. The rig's direct use starts it at once,
    /// through its own `open` in `internals`.
    #[must_use]
    pub(crate) fn build(beacon: Beacon) -> Self {
        Self {
            inner: Arc::new(Inner {
                beacon,
                attempt: Mutex::new(None),
                next_serial: AtomicU64::new(1),
                mail: Mutex::new(Mail::default()),
                changed: Gate::default(),
                coord: Mutex::new(HashMap::new()),
                coord_changed: Gate::default(),
                next_coord: AtomicU64::new(1),
                next_id: AtomicU64::new(0),
            }),
        }
    }

    /// Start registering and reading, and answer the run's id.
    ///
    /// The machine runner calls this when it starts and stops the run with that id when its
    /// future ends, so a machine that is not running is not findable at the beacon. Starting again
    /// is a new run: the tasks of the previous run compare the id they were started with and
    /// return at their next check, so two runs never register beside each other.
    pub(crate) fn start(&self) -> u64 {
        let run = self.inner.start();
        let runtime = self.inner.runtime();
        runtime.spawn(Box::pin(keep(Arc::clone(&self.inner), run)));
        runtime.spawn(Box::pin(read(Arc::clone(&self.inner), run)));
        run
    }

    /// How this machine's registration stands now.
    ///
    /// The machine runner reports it as [`crate::peer::MachineState::registration`], which is where
    /// a product reads a beacon outage: a ceremony that waits to be called keeps waiting for as
    /// long as its person might still start, so the state — not the ceremony's failure — is what
    /// says this machine cannot be reached by the other side at all.
    #[must_use]
    pub fn state(&self) -> Registration {
        self.inner.state().project(self.runtime().now())
    }

    /// Stop the run `run` names, unless a later run has replaced it.
    ///
    /// The machine runner calls this when its future ends, so a machine that is no longer
    /// accepting connections is not left looking findable at the beacon. A run that started in
    /// between is not this one's to stop.
    pub(crate) fn stop(&self, run: u64) {
        self.inner.stop(run);
    }

    /// Stop whatever run is in progress: the machine handle is gone, and nothing registers for it.
    pub(crate) fn halt(&self) {
        self.inner.halt();
    }

    /// The runtime that measures every bound of this presence, so a caller can wait on it — the
    /// ceremony's flight bounds do.
    #[must_use]
    pub fn runtime(&self) -> &Arc<dyn Runtime> {
        self.inner.beacon.runtime()
    }

    /// Where `id` currently is, if it is registered at all.
    ///
    /// `Ok(None)` is the beacon's answer that it has no registration for the peer: it says
    /// nothing about the peer itself, and nothing about a payload that was not delivered.
    ///
    /// # Errors
    ///
    /// [`BeaconError::Unavailable`] when no session with the beacon could be had within
    /// [`BEACON_REQUEST_TIMEOUT`], [`BeaconError::Full`] when the beacon answered that it has no
    /// room for this machine, or the beacon's refusal.
    pub async fn lookup(&self, id: &PeerId) -> Result<Option<SocketAddr>, BeaconError> {
        self.session().await?.lookup(id).await
    }

    /// This machine's own address, as the beacon observes it on the machine's session.
    ///
    /// # Errors
    ///
    /// [`BeaconError::Unavailable`] when no session with the beacon could be had within
    /// [`BEACON_REQUEST_TIMEOUT`], [`BeaconError::Full`] when the beacon answered that it has no
    /// room for this machine, or the beacon's refusal.
    pub async fn observed_address(&self) -> Result<SocketAddr, BeaconError> {
        self.session().await?.observed_address().await
    }

    /// The address the beacon last observed for this machine, and `None` when this machine has no
    /// registration or the beacon never answered.
    ///
    /// It is what the registration last reported, kept so the machine can offer its own external
    /// address in the candidate list it signs: a peer dials an address this machine vouched for
    /// rather than one the beacon merely named. It is `None` from the moment the session it was
    /// observed on is gone, a [`Self::renew`] included: an address observed on a connection this
    /// machine has since closed may be exactly the one that stopped working.
    #[must_use]
    pub(crate) fn last_observed(&self) -> Option<SocketAddr> {
        self.inner.last_observed()
    }

    /// Register again now, on a fresh session.
    ///
    /// The beacon observes a machine's address on the connection it is asked over, so a refresh on
    /// the old session would report the old address: this closes the session, if one is open, and
    /// lets the registration loop dial a new one. The cached appearance is dropped with it, and it is
    /// dropped rather than kept as a hint: the address the beacon observed on the closed session is
    /// the one a network change may have invalidated, so offering it to a peer would vouch for an
    /// address this machine no longer stands behind. The next registration's answer is what the
    /// candidate list then opens with.
    ///
    /// The state, the session and the cached address move together in one step: the state becomes
    /// [`Registration::Renewing`] as the session goes, so a person shown this state at this instant
    /// is not told the machine is registered when nothing is, and the fresh registration may be
    /// some time coming. Everything the attempt before this call is still doing is superseded with
    /// it — a dial in flight produces a session this call's successor refuses to install and
    /// closes, a registration round in flight writes nothing, and an address observed on the
    /// closed session is not put back — so nothing of the old attempt survives the change. An
    /// outage the fresh attempt then meets is reported as [`Registration::Unreachable`], a beacon
    /// with no room as [`Registration::Full`], and a beacon of another build as
    /// [`Registration::VersionMismatch`]; each names the moment of the next try.
    pub fn renew(&self) {
        self.inner.renew();
    }

    /// Hand `payload` to `to` on the machine's registration, signed by this machine's key.
    ///
    /// The beacon's answer that it did not hand the payload over is [`BeaconError::UnknownPeer`]:
    /// that is the beacon's answer about the delivery, and not a statement that the peer is not
    /// registered or not running. Nothing is kept for a later attempt.
    ///
    /// # Errors
    ///
    /// [`BeaconError::UnknownPeer`], [`BeaconError::PayloadTooLarge`],
    /// [`BeaconError::Unavailable`] when no session with the beacon could be had within
    /// [`BEACON_REQUEST_TIMEOUT`], [`BeaconError::Full`] when the beacon answered that it has no
    /// room for this machine, or the beacon's refusal.
    pub async fn introduce(&self, to: PeerId, payload: &[u8]) -> Result<(), BeaconError> {
        self.session().await?.introduce(to, payload).await
    }

    /// The introductions the beacon pushes from `peer`, for a ceremony that knows who it is
    /// pairing with.
    ///
    /// The handle borrows this presence — it cannot outlive the registration it reads — and is
    /// the ceremony's claim on that peer: dropping the last handle for a peer takes the claim, and
    /// any flight waiting for it, with it. Its flights are handed over in the order the peer sent
    /// them.
    #[must_use]
    pub fn flights(&self, peer: PeerId) -> Flights<'_> {
        self.inner.mail().acquire(peer);
        Flights {
            inner: &self.inner,
            wait: Wait::Peer(peer),
        }
    }

    /// The openings the beacon pushes from peers no ceremony waits on, for a ceremony that does
    /// not know who will start with it.
    ///
    /// Taking one is how a responder learns who is calling, and it takes the newest: an opening
    /// that has been sitting is one whose initiator is likelier to have given up already, so the
    /// freshest gives the person the best chance of a comparison that still completes. The
    /// ceremony then takes [`Self::flights`] for that peer, so every later flight of the same
    /// ceremony arrives there and no flight of another peer's does.
    #[must_use]
    pub fn openings(&self) -> Flights<'_> {
        Flights {
            inner: &self.inner,
            wait: Wait::Any(self.inner.next_id()),
        }
    }

    /// The machine's live session, or a wait for one until [`BEACON_REQUEST_TIMEOUT`]: a request
    /// rides the machine's registration and never dials a second.
    ///
    /// When the wait runs out, the answer is the last fact the presence recorded and not a fresh
    /// probe: `Full` if the last dial was answered with no room, `Unavailable` otherwise. A beacon
    /// that went away since is reported by the next dial, not by this read.
    async fn session(&self) -> Result<Session, BeaconError> {
        timeout(&**self.runtime(), BEACON_REQUEST_TIMEOUT, async {
            loop {
                // Read before the check: a session installed between the two moves the gate past
                // what was read, so the wait below returns at once instead of sleeping on it.
                let seen = self.inner.changed.generation();
                if let Some(session) = self.inner.session() {
                    return session;
                }
                self.inner.changed.wait_past(seen).await;
            }
        })
        .await
        .ok_or_else(|| match self.inner.state() {
            // The last dial was answered with no room: that is the fact, and calling it a silence
            // would report the beacon gone when it is not.
            Status::Full { .. } => BeaconError::Full,
            _ => BeaconError::Unavailable,
        })
    }

    /// The candidates last heard from `peer`, and the generation they arrived at.
    ///
    /// The generation is what a caller reads before it sends its own list and hands to
    /// [`Self::wait_for_candidates`] afterwards: a payload that arrives between the two carries a
    /// later one, so the wait does not miss it. Nothing here reads the record — the presence has
    /// no store, and whether the peer is trusted is the manager's decision, made where the record
    /// is.
    pub(crate) fn candidates(&self, peer: &PeerId) -> Option<(Candidates, u64)> {
        let now = self.inner.runtime().now();
        self.inner
            .coord()
            .get(peer)
            .filter(|coordinated| {
                now.saturating_duration_since(coordinated.at) < COORDINATION_FRESH
            })
            .map(|coordinated| (coordinated.candidates.clone(), coordinated.generation))
    }

    /// Wait until a coordination payload from `peer` arrives at a generation past `after`, or
    /// until `within` runs out.
    ///
    /// Cancellable: dropping the future leaves nothing behind and wakes nobody. The gate is
    /// opened by every stored payload, another peer's included, so a wake that finds nothing new
    /// for this peer goes back to waiting rather than answering an empty list.
    pub(crate) async fn wait_for_candidates(
        &self,
        peer: &PeerId,
        after: u64,
        within: Duration,
    ) -> Option<Candidates> {
        timeout(&**self.runtime(), within, async {
            loop {
                // Read before the check, so a payload stored between the two moves the gate past
                // what was read and the wait below returns at once.
                let seen = self.inner.coord_changed.generation();
                if let Some((candidates, generation)) = self.candidates(peer)
                    && generation > after
                {
                    return candidates;
                }
                self.inner.coord_changed.wait_past(seen).await;
            }
        })
        .await
    }

    /// Whether a ceremony with `peer` is running here, or a fresh opening from it is held.
    ///
    /// Coordination is never sent to a peer while this is true. A ceremony is the peer's whole
    /// attention, so "must not be driven into aborting its ceremony" is met by not sending, not
    /// by hoping: a candidate list is worth one dial later, and a person's comparison is not. An
    /// opening whose sender has given up is not a ceremony — it is retired rather than left to
    /// hold the punch off for that peer — so the rule costs one attempt's worth of waiting and no
    /// more.
    pub(crate) fn busy_with(&self, peer: &PeerId) -> bool {
        let now = self.inner.runtime().now();
        self.inner.mail().busy_with(peer, now)
    }

    /// The beacon this presence speaks to: one session, one registration, one identity.
    ///
    /// The manager reads it to know that a machine keeping a presence has a beacon to ask, so a
    /// manager built without a beacon handle of its own still has one — and the address the beacon
    /// observes on this presence's registration is the one peers dial.
    pub(crate) fn beacon(&self) -> &Beacon {
        &self.inner.beacon
    }
}

impl Drop for Presence {
    fn drop(&mut self) {
        self.inner.halt();
    }
}

/// The introductions one ceremony waits on: those of one peer, or those of whoever starts.
///
/// It borrows the presence it reads, so a handle cannot outlive the machine's registration. It is
/// also that registration's claim on the peer: dropping it releases the claim, so a cancelled
/// ceremony cannot swallow the next flight of its peer. A handle that never took a peer stops
/// waiting for any opening as it goes, so no wake is delivered to a handle that is gone and a
/// machine that receives no further pushes holds no waker for one.
pub struct Flights<'a> {
    inner: &'a Inner,
    wait: Wait,
}

/// What a [`Flights`] handle waits for: one peer's flights, or whichever opening comes first.
enum Wait {
    /// The flights of one peer. The handle is that peer's claim, and its waker is filed in the
    /// peer's slot.
    Peer(PeerId),
    /// Whichever opening comes first, filed under this handle's id so a dropped handle takes its
    /// waker with it.
    Any(u64),
}

impl fmt::Debug for Flights<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("Flights");
        match self.wait {
            Wait::Peer(peer) => debug.field("peer", &peer),
            Wait::Any(id) => debug.field("any", &id),
        };
        debug.finish_non_exhaustive()
    }
}

impl Flights<'_> {
    /// The next introduction for this handle.
    ///
    /// The wait is the caller's: a ceremony that knows its peer bounds it with its own deadline,
    /// and one that waits to be called waits as long as its person does. One wait at a time: the
    /// handle files one waker for the flight it will take next.
    pub async fn next(&self) -> Introduction {
        std::future::poll_fn(|context| self.inner.poll_next(self, context)).await
    }
}

impl Drop for Flights<'_> {
    fn drop(&mut self) {
        let mut mail = self.inner.mail();
        match self.wait {
            Wait::Peer(peer) => mail.release(peer),
            Wait::Any(id) => mail.forget(id),
        }
    }
}

/// What the two tasks, the handles and the requests share.
struct Inner {
    beacon: Beacon,
    /// The registration attempt in progress, with everything it owns: the state a person is shown,
    /// the session it registered on and the address the beacon observed on it. `None` when nothing
    /// is running.
    attempt: Mutex<Option<Attempt>>,
    /// The next serial number, never reused, so a write names one attempt and no other.
    next_serial: AtomicU64,
    mail: Mutex<Mail>,
    /// Opened whenever the registration or the session changed, so a waiter looks again.
    changed: Gate,
    /// The candidate list each peer last sent, bounded at [`MAX_COORDINATED`].
    coord: Mutex<HashMap<PeerId, Coordinated>>,
    /// Opened whenever a coordination payload is stored, so a waiter looks again. The same gate
    /// as `changed` would do, but a payload is not a registration change and a request waiting
    /// for a session must not be woken by one.
    coord_changed: Gate,
    /// The generation the next stored payload takes; never reused, so "past what I have seen" is
    /// one question a single count can answer for every peer.
    next_coord: AtomicU64,
    /// The next id for a handle waiting for any opening, so a cancelled one can be found among
    /// the waiters.
    next_id: AtomicU64,
}

/// One registration attempt and what it owns.
///
/// A start, a renewal, a stop and a halt each move the attempt — or remove it — in one step, so
/// the token a task holds names the attempt it was made for and nothing later. Only a start
/// installs one: a renewal moves the token and leaves the run, while a stop and a halt end the run
/// and a later start begins a new one with an attempt of its own, so a task can tell "my attempt
/// was superseded" from "my run is over" — and a task of an earlier run returns instead of
/// adopting a later run's work.
struct Attempt {
    /// The run that made this attempt.
    run: u64,
    /// This attempt's token.
    token: u64,
    /// What a person is shown.
    state: Status,
    /// The live session, once a dial has answered and until it is found closed.
    live: Option<Session>,
    /// The address the beacon last observed for this machine, asked for after each registration.
    /// `None` while there is no registration, and dropped with the session it was observed on.
    observed: Option<SocketAddr>,
}

impl Attempt {
    fn new(run: u64, token: u64, state: Status) -> Self {
        Self {
            run,
            token,
            state,
            live: None,
            observed: None,
        }
    }

    /// Close the session this attempt holds and drop the address observed on it.
    ///
    /// The close is a non-blocking enqueue on the connection, so it runs under the attempt's own
    /// lock: the attempt is closed as it is taken, and no write can find it half gone.
    fn close(&mut self, why: &'static [u8]) {
        if let Some(session) = self.live.take() {
            session.close(why);
        }
        self.observed = None;
    }
}

/// The candidate list one peer last sent, when it arrived, and the generation it took.
struct Coordinated {
    candidates: Candidates,
    /// The generation this payload was stored at, from [`Inner::next_coord`].
    generation: u64,
    /// When it arrived: the oldest entry is what an eviction takes, and one older than
    /// [`COORDINATION_FRESH`] is not read at all.
    at: Instant,
}

/// The introductions that have arrived and not been taken, by the peer they wait on.
#[derive(Default)]
struct Mail {
    /// The flights of each peer a ceremony waits on, oldest first.
    waiting: HashMap<PeerId, Slot>,
    /// One opening per peer no ceremony waits on, in arrival order, so the newest is at the back.
    held_openings: VecDeque<Held>,
    /// The handles waiting for whichever opening comes first, by handle, so a cancelled one
    /// takes its waker with it.
    any_openings: HashMap<u64, Waker>,
}

#[derive(Default)]
struct Slot {
    /// The peer's flights its ceremony has not taken yet, oldest first. A flight is queued when
    /// it arrives, and the peer awaits each of its flights before it sends the next, so arrival
    /// order is the order they were sent: a second flight is the next step of one exchange as
    /// often as it is a peer that started again, and handing over the newer one first loses the
    /// step before it. `MAX_PENDING` bounds them, and [`Held::fresh`] drops the ones whose
    /// sender has given up.
    flights: VecDeque<Held>,
    wakers: Vec<Waker>,
    /// How many handles wait on this peer. The slot is the handles' claim, so it goes when the
    /// last of them does — a second ceremony that failed to start on the same peer must not take
    /// the first one's flights with it.
    waiters: usize,
}

/// A flight waiting for the ceremony it belongs to, with the moment it arrived: [`Held::fresh`]
/// is the one rule that decides whether it is handed over, wherever it waited.
struct Held {
    introduction: Introduction,
    at: Instant,
}

impl Held {
    /// Whether the attempt that sent this flight can still be waiting for the answer: a machine
    /// flight is waited for at most one [`PAIR_FLIGHT_TIMEOUT`], while a confirmation is not aged
    /// here at all — its sender waits for as long as the peer's person compares the same string,
    /// and the ceremony that takes it is what bounds the wait, by the attempt's lifetime.
    fn fresh(&self, now: Instant) -> bool {
        waits_for_the_attempt(self.introduction.payload())
            || now.saturating_duration_since(self.at) < PAIR_FLIGHT_TIMEOUT
    }
}

impl Mail {
    /// The slot of a peer a handle waits on: [`Self::acquire`] creates it and [`Self::release`]
    /// removes it with the last handle, so it exists for as long as a handle polls it.
    fn slot(&mut self, peer: PeerId) -> &mut Slot {
        self.waiting
            .get_mut(&peer)
            .expect("a waiting handle holds its peer's slot")
    }

    /// Hold an opening for a peer no ceremony waits on: the newest one is the one its person can
    /// still act on, and `MAX_HELD` is what keeps a stranger from filling this machine's memory.
    /// A peer that starts again replaces its own opening rather than taking a second place.
    fn hold(&mut self, held: Held) {
        let from = held.introduction.from();
        if self.take_held(from).is_none() && self.held_openings.len() >= MAX_HELD {
            self.held_openings.pop_front();
        }
        self.held_openings.push_back(held);
    }

    /// Take the opening held for `peer`, if one is.
    fn take_held(&mut self, peer: PeerId) -> Option<Held> {
        let index = self
            .held_openings
            .iter()
            .position(|held| held.introduction.from() == peer)?;
        self.held_openings.remove(index)
    }

    /// One more handle waits on `peer`, taking any opening held for it before the claim existed.
    fn acquire(&mut self, peer: PeerId) {
        let held = self.take_held(peer);
        let slot = self.waiting.entry(peer).or_default();
        if let Some(held) = held {
            // A held opening exists only while no slot does, so this slot is fresh: the opening
            // arrived before the claim and goes in front of whatever the slot later takes.
            slot.flights.push_front(held);
        }
        slot.waiters += 1;
    }

    /// A handle that never took a peer stops waiting for any opening.
    fn forget(&mut self, id: u64) {
        self.any_openings.remove(&id);
    }

    /// One handle stops waiting on `peer`; the slot goes with the last of them.
    fn release(&mut self, peer: PeerId) {
        let last = match self.waiting.get_mut(&peer) {
            Some(slot) => {
                slot.waiters = slot.waiters.saturating_sub(1);
                slot.waiters == 0
            }
            None => false,
        };
        if last {
            self.waiting.remove(&peer);
        }
    }

    /// Whether a ceremony with `peer` is running here, or a fresh opening from it is held.
    ///
    /// [`Held::fresh`] is the rule here as it is in [`Self::poll_next`]: an opening whose sender
    /// has given up is not a ceremony. A stale one is retired on the way, because a held opening
    /// otherwise leaves only through a [`Flights`] handle, a newer opening from the same peer or
    /// `MAX_HELD`'s eviction — so a person who started a pairing, walked away and never
    /// confirmed would hold the punch off for that peer for good.
    fn busy_with(&mut self, peer: &PeerId, now: Instant) -> bool {
        if self.waiting.contains_key(peer) {
            return true;
        }
        let mut busy = false;
        self.held_openings.retain(|held| {
            if held.introduction.from() != *peer {
                return true;
            }
            let fresh = held.fresh(now);
            busy |= fresh;
            fresh
        });
        busy
    }
}

impl Inner {
    fn runtime(&self) -> Arc<dyn Runtime> {
        Arc::clone(self.beacon.runtime())
    }

    fn mail(&self) -> MutexGuard<'_, Mail> {
        self.mail.lock().expect("the beacon's mail is not poisoned")
    }

    fn coord(&self) -> MutexGuard<'_, HashMap<PeerId, Coordinated>> {
        self.coord
            .lock()
            .expect("the coordination store is not poisoned")
    }

    /// The attempt in progress and its token, or `None` when nothing is running.
    fn attempt(&self) -> MutexGuard<'_, Option<Attempt>> {
        self.attempt
            .lock()
            .expect("the registration attempt is not poisoned")
    }

    /// The next serial number from the one counter.
    fn mint(&self) -> u64 {
        self.next_serial.fetch_add(1, Ordering::SeqCst)
    }

    /// Whether `run` is the run in progress.
    fn running(&self, run: u64) -> bool {
        self.attempt()
            .as_ref()
            .is_some_and(|attempt| attempt.run == run)
    }

    /// The token of the attempt `run` is making now, or `None` when that run is over.
    fn token(&self, run: u64) -> Option<u64> {
        self.attempt()
            .as_ref()
            .filter(|attempt| attempt.run == run)
            .map(|attempt| attempt.token)
    }

    /// Whether the attempt `token` names has been superseded.
    fn moved(&self, token: u64) -> bool {
        self.attempt()
            .as_ref()
            .is_none_or(|attempt| attempt.token != token)
    }

    /// Begin a run: install its first attempt, record [`Registration::Idle`], close the session any
    /// previous attempt held and answer the run's id.
    ///
    /// The token moves before anything else and the previous attempt's session closes with it, so
    /// every write a previous run or a previous attempt still makes is stale from this instant: a
    /// task that outlived its presence cannot report a registration or an outage, cannot install or
    /// close this run's session and cannot put back an address observed on the session this call
    /// closes.
    fn start(&self) -> u64 {
        let mut held = self.attempt();
        let run = self.mint();
        let token = self.mint();
        let previous = held.replace(Attempt::new(run, token, Status::Idle));
        if let Some(mut previous) = previous {
            previous.close(b"this machine's presence was restarted");
        }
        drop(held);
        self.changed.open();
        run
    }

    /// Stop the run `run` names, unless a later run has replaced it.
    ///
    /// The comparison and the removal are one step under the attempt's own lock: a run that
    /// started in between owns the presence now, and stopping it here would leave a machine
    /// accepting connections with nothing registering it.
    fn stop(&self, run: u64) {
        let mut held = self.attempt();
        if held.as_ref().is_none_or(|attempt| attempt.run != run) {
            return;
        }
        if let Some(mut stopped) = held.take() {
            stopped.close(b"this machine's presence was stopped");
        }
        drop(held);
        self.changed.open();
    }

    /// Stop whatever run is in progress: the machine handle is gone.
    fn halt(&self) {
        let mut held = self.attempt();
        if let Some(mut stopped) = held.take() {
            stopped.close(b"this machine's presence was stopped");
        }
        drop(held);
        self.changed.open();
    }

    /// Move the attempt of the run in progress to [`Registration::Renewing`], close the session it
    /// held and drop the address observed on it — one step, and nothing at all when no run is in
    /// progress.
    ///
    /// The move is what makes the change total: a dial or a registration that was in flight for
    /// the attempt before this call names a token that is no longer the one, so the session it
    /// produces is closed unregistered instead of installed, its registration and its outage are
    /// written nowhere, and the address it observed is not put back. The whole guarantee holds
    /// inside one poll of one task, so a case pins the dial-in-flight arm of it — a dial parked on
    /// a silent beacon while the change lands — and no case pins the narrower window between an
    /// answer arriving and its write, which only a second thread can open.
    ///
    /// A stopped machine's news claims nothing, which `a_stopped_machine_does_not_renew` proves.
    fn renew(&self) {
        let mut held = self.attempt();
        let Some(attempt) = held.as_mut() else {
            return;
        };
        attempt.token = self.mint();
        attempt.state = Status::Renewing;
        attempt.close(b"this machine's network changed");
        drop(held);
        self.changed.open();
    }

    /// The next id for a handle waiting for any opening, so a cancelled one can be found among
    /// the waiters.
    fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// What a person is shown: the attempt in progress's own state, or [`Registration::Idle`] when
    /// nothing is running.
    fn state(&self) -> Status {
        self.attempt()
            .as_ref()
            .map_or(Status::Idle, |attempt| attempt.state.clone())
    }

    /// The address the beacon last observed for this machine, on the session it is held for.
    fn last_observed(&self) -> Option<SocketAddr> {
        self.attempt().as_ref().and_then(|attempt| attempt.observed)
    }

    /// The live session, unless it has been closed: a closed connection answers nothing, so
    /// reporting it as live would turn a dead beacon into a silent one.
    fn session(&self) -> Option<Session> {
        self.attempt()
            .as_ref()?
            .live
            .as_ref()
            .map(Session::handle)
            .filter(|session| !session.is_closed())
    }

    /// Install `session` for the attempt `token` names, or close it unregistered when that attempt
    /// has been superseded, answering whether it was installed.
    ///
    /// The write names the attempt current when it runs: registering on a session any other
    /// attempt dialled would keep the machine findable on a connection the current attempt never
    /// chose.
    fn install(&self, token: u64, session: Session) -> bool {
        let mut held = self.attempt();
        let installed = match held.as_mut() {
            Some(attempt) if attempt.token == token => {
                attempt.live = Some(session);
                true
            }
            _ => {
                session.close(b"this machine's presence moved on");
                false
            }
        };
        drop(held);
        if installed {
            self.changed.open();
        }
        installed
    }

    /// Close the session the attempt `token` names holds, and drop the address observed on it.
    ///
    /// This is the session that failed to register: an open connection the presence no longer
    /// holds is one the beacon still counts as this machine's registration, so a peer would be
    /// told the machine is reachable on a connection nobody reads. `why` travels to the beacon as
    /// the close's reason, so it says what actually happened: a registration that failed and a
    /// session dropped because this machine's own network changed are not the same event.
    ///
    /// A superseded attempt is not this one, and closing its session here would take the
    /// registration the current attempt is making, so the check and the close are one step under
    /// the attempt's own lock. No case pins the close itself: a failed registration
    /// either leaves the beacon's memory unchanged or has its entry replaced by the next round's,
    /// and a close sent to a beacon that is gone is lost with it. It is worth having because the
    /// failure path then leaves nothing behind that pretends to be a registration.
    fn close(&self, token: u64, why: &'static [u8]) {
        let mut held = self.attempt();
        if let Some(attempt) = held.as_mut()
            && attempt.token == token
        {
            attempt.close(why);
        }
    }

    /// Keep the address the beacon observed, if `token` is still the attempt in flight.
    ///
    /// The address is kept only for the attempt that is current: an attempt that has been
    /// superseded wrote its answer for a session this presence no longer holds, and the address
    /// observed on that connection may be exactly the one the network change invalidated.
    fn set_observed(&self, token: u64, address: SocketAddr) {
        let mut held = self.attempt();
        if let Some(attempt) = held.as_mut()
            && attempt.token == token
        {
            attempt.observed = Some(address);
        }
    }

    /// Record `state` if `token` is still the registration attempt in flight.
    ///
    /// The check and the write are one step under the attempt's own lock: a task whose attempt has
    /// been superseded reports nothing, so a machine that has moved on is never shown a
    /// registration or an outage for the attempt that lost. A registration cannot complete after
    /// its attempt was superseded — the session its request rides is closed — so this guards the
    /// window between an answer arriving and this write, which only a second thread can open; the
    /// outage arm of the same guard, a stop landing while a dial is out, is
    /// `a_stop_during_a_dial_stays_idle`.
    fn set(&self, token: u64, state: Status) -> bool {
        let mut held = self.attempt();
        match held.as_mut() {
            Some(attempt) if attempt.token == token => {
                attempt.state = state;
                drop(held);
                self.changed.open();
                true
            }
            _ => false,
        }
    }

    /// Wait until something changed past `seen`, or for [`READER_IDLE`], whichever comes first.
    async fn pause(&self, seen: u64) {
        timeout(&*self.runtime(), READER_IDLE, self.changed.wait_past(seen)).await;
    }

    /// Where an introduction the beacon pushed goes, by the kind of its payload.
    fn route(&self, introduction: Introduction) {
        let from = introduction.from();
        match traverse::classify(introduction.payload()) {
            traverse::Payload::Coordination(candidates) => {
                self.store_coordination(from, candidates);
            }
            traverse::Payload::Ceremony { opens } => {
                let held = Held {
                    introduction,
                    at: self.runtime().now(),
                };
                self.deliver(from, held, opens);
            }
            traverse::Payload::Unknown => {}
        }
    }

    /// Store the candidate list `from` just sent, and wake whoever waits on one.
    ///
    /// The generation is taken before the entry is written, so a waiter that read the old one
    /// sees the new entry rather than a wake with nothing behind it. A peer that sends again
    /// replaces its own entry; a new peer at the bound takes the place of the oldest arrival. Any
    /// machine can send a list, so strangers can take the places — the cost is one punch window
    /// without the peer's candidates, and the beacon's observed address is dialled either way.
    fn store_coordination(&self, from: PeerId, candidates: Candidates) {
        let at = self.runtime().now();
        let generation = self.next_coord.fetch_add(1, Ordering::Relaxed);
        let mut coord = self.coord();
        if !coord.contains_key(&from) && coord.len() >= MAX_COORDINATED {
            let oldest = coord
                .iter()
                .min_by_key(|(_, coordinated)| coordinated.at)
                .map(|(peer, _)| *peer);
            if let Some(oldest) = oldest {
                coord.remove(&oldest);
            }
        }
        coord.insert(
            from,
            Coordinated {
                candidates,
                generation,
                at,
            },
        );
        drop(coord);
        self.coord_changed.open();
    }

    /// Hand a ceremony flight to the ceremony that waits for it, or hold it for one that may
    /// start, and wake whoever it is for.
    fn deliver(&self, from: PeerId, held: Held, opens: bool) {
        let wakers = {
            let mut mail = self.mail();
            if let Some(slot) = mail.waiting.get_mut(&from) {
                // In the order the peer sent them, and at the bound the oldest goes rather than
                // the newest: a peer that keeps sending has moved on from its oldest flight.
                if slot.flights.len() >= MAX_PENDING {
                    slot.flights.pop_front();
                }
                slot.flights.push_back(held);
                std::mem::take(&mut slot.wakers)
            } else if opens {
                mail.hold(held);
                std::mem::take(&mut mail.any_openings)
                    .into_values()
                    .collect()
            } else {
                // No ceremony waits on this peer, and nothing but an opening can start one, so
                // nothing would ever take it.
                Vec::new()
            }
        };
        for waker in wakers {
            waker.wake();
        }
    }

    fn poll_next(&self, flights: &Flights<'_>, context: &mut Context<'_>) -> Poll<Introduction> {
        let now = self.runtime().now();
        let mut mail = self.mail();
        let peer = match flights.wait {
            Wait::Any(id) => {
                // The newest opening a person can still act on: one that has been sitting is one
                // whose initiator is likelier to have given up already.
                while let Some(held) = mail.held_openings.pop_back() {
                    if held.fresh(now) {
                        return Poll::Ready(held.introduction);
                    }
                }
                mail.any_openings.insert(id, context.waker().clone());
                return Poll::Pending;
            }
            Wait::Peer(peer) => peer,
        };
        let slot = mail.slot(peer);
        // The oldest flight first. A flight whose sender has given up is dropped and the wait goes
        // on, rather than showing its person a comparison they cannot act on.
        while let Some(held) = slot.flights.pop_front() {
            if held.fresh(now) {
                return Poll::Ready(held.introduction);
            }
        }
        listen(&mut slot.wakers, context.waker());
        Poll::Pending
    }
}

/// Record `waker` as one to wake, if it is not already waiting there.
fn listen(wakers: &mut Vec<Waker>, waker: &Waker) {
    if !wakers.iter().any(|known| known.will_wake(waker)) {
        wakers.push(waker.clone());
    }
}

/// Keep the registration alive for as long as this run of the presence lasts.
async fn keep(inner: Arc<Inner>, run: u64) {
    let mut dials = 0u32;
    loop {
        // The attempt this round belongs to. A renewal that lands while a dial or a registration is
        // in flight moves it, so the round starts again for the attempt that replaced it and
        // nothing it learned is written.
        let Some(token) = inner.token(run) else {
            return;
        };
        let session = if let Some(session) = inner.session() {
            session
        } else {
            let session = match inner.beacon.connect().await {
                Ok(session) => session,
                Err(error) => {
                    inner.failed_dial(&mut dials, &error, token).await;
                    continue;
                }
            };
            // An attempt superseded during the dial: the session it opened is nobody's —
            // installing it would register this machine on a connection the attempt that is
            // current never chose. The next round dials for the attempt that is current, and when
            // the run is over there is nothing left to register.
            if !inner.install(token, session.handle()) {
                if !inner.running(run) {
                    return;
                }
                continue;
            }
            session
        };
        match session.register().await {
            Ok(lifetime) => {
                dials = 0;
                // An attempt superseded during the round-trip wins: a machine that has moved on
                // is not shown the registration this round made.
                if !inner.set(token, Status::Registered) {
                    continue;
                }
                // What the beacon sees of this machine, asked once per refresh: the punch offers it
                // in the list this machine signs, so a peer dials an address this machine itself
                // vouched for. A request that fails leaves the last answer in place — the
                // registration itself succeeded, and the old appearance is the best this machine
                // knows until the next refresh.
                if let Ok(address) = session.observed_address().await {
                    inner.set_observed(token, address);
                }
                // A session that closes ends the wait, so the next round dials instead of
                // refreshing a connection that answers nothing.
                timeout(
                    &*inner.runtime(),
                    (lifetime / 3).max(MIN_REFRESH),
                    session.closed(),
                )
                .await;
            }
            Err(error) => {
                // The session is what failed, not the beacon's memory of it: a registration is
                // made over a connection, and the next round dials a new one. The attempt that is
                // current owns the live session, so this does not take it.
                inner.close(token, b"this machine's registration failed on this session");
                inner.failed_dial(&mut dials, &error, token).await;
            }
        }
    }
}

/// Take everything the beacon pushes, for as long as this run of the presence lasts.
async fn read(inner: Arc<Inner>, run: u64) {
    loop {
        // The change counter is read before the checks, not after: a stop that lands between the
        // check and the wait opens the gate, so the wait below returns at once instead of parking
        // for a whole idle period. No case pins this — the harness's runtime cannot interleave a
        // stop inside one poll — and it is what keeps the reader from holding the endpoint handle
        // for that period on a runtime that can.
        let seen = inner.changed.generation();
        if !inner.running(run) {
            return;
        }
        let Some(session) = inner.session() else {
            inner.pause(seen).await;
            continue;
        };
        match session.next_introduction_within(READER_IDLE).await {
            Ok(Some(introduction)) => inner.route(introduction),
            // The session could not answer: it closed, or a frame did not arrive in time. Waiting
            // out an idle period ends at once when the registration loop replaces the session, so
            // the reader neither spins nor stalls past one period.
            Err(BeaconError::Unavailable) => inner.pause(seen).await,
            // Nothing was pushed, or a frame this build refused took its stream with it: the next
            // accept makes progress either way, so the reader does not wait.
            Ok(None) | Err(_) => {}
        }
    }
}

impl Inner {
    /// Wait out the gap after one failed dial of the beacon and record why it failed.
    ///
    /// A beacon that answered under another protocol version is recorded as
    /// [`Registration::VersionMismatch`], one that answered that it has no room as
    /// [`Registration::Full`], and everything else as [`Registration::Unreachable`]: they are
    /// different facts for the product, but the same pacing, because a beacon can be updated under
    /// the loop as it runs and a place in a full one can come free.
    ///
    /// The failure is recorded only for the attempt that is current: a task whose attempt has been
    /// superseded returns at its next check instead of waiting out a gap for a presence that has
    /// moved on.
    async fn failed_dial(&self, dials: &mut u32, error: &BeaconError, token: u64) {
        *dials = dials.saturating_add(1).min(RECOVERY_DIALS);
        let wait = after(*dials, recheck(&self.beacon.me()));
        let retry_at = self.runtime().now() + wait;
        let state = match error {
            BeaconError::VersionMismatch { beacon, spoken } => Status::VersionMismatch {
                retry_at,
                beacon: *beacon,
                spoken: *spoken,
            },
            BeaconError::Full => Status::Full {
                retry_at,
                dials: *dials,
            },
            _ => Status::Unreachable {
                retry_at,
                dials: *dials,
                last: error.to_string(),
            },
        };
        let reported = self.set(token, state);
        if !reported {
            return;
        }
        // The wait ends early when the attempt moves, which is what keeps the task — and the
        // endpoint handle it holds — from outliving its attempt for a whole recovery gap.
        timeout(&*self.runtime(), wait, async {
            loop {
                let seen = self.changed.generation();
                if self.moved(token) {
                    return;
                }
                self.changed.wait_past(seen).await;
            }
        })
        .await;
    }
}

/// A change counter: `open` advances it and wakes everyone waiting, and a waiter completes once
/// the count has moved past the value it read before it checked its condition.
///
/// A count rather than a flag, so one change releases every waiter that saw it: a flag is cleared
/// by whichever waiter polls first, and the rest then wait for an unrelated later change.
#[derive(Default)]
struct Gate {
    state: Mutex<GateState>,
}

#[derive(Default)]
struct GateState {
    generation: u64,
    wakers: Vec<Waker>,
}

impl Gate {
    fn open(&self) {
        let wakers = {
            let mut state = self.state.lock().expect("the gate is not poisoned");
            state.generation = state.generation.wrapping_add(1);
            std::mem::take(&mut state.wakers)
        };
        for waker in wakers {
            waker.wake();
        }
    }

    /// How many changes have been recorded. Read it before checking a condition and hand it to
    /// [`Self::wait_past`], so a change between the check and the wait is not missed.
    fn generation(&self) -> u64 {
        self.state
            .lock()
            .expect("the gate is not poisoned")
            .generation
    }

    /// Complete once a change has been recorded past `seen`.
    async fn wait_past(&self, seen: u64) {
        std::future::poll_fn(|context| {
            let mut state = self.state.lock().expect("the gate is not poisoned");
            if state.generation != seen {
                return Poll::Ready(());
            }
            listen(&mut state.wakers, context.waker());
            Poll::Pending
        })
        .await;
    }
}
