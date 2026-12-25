//! One machine's presence at the beacon: one registration session, kept alive by itself, and the
//! one reader of what the beacon pushes. The machine registers the handle of its current epoch on
//! that session and refreshes at a third of the answered lifetime (bounded by
//! `MAX_REGISTRATION_LIFETIME`) before the beacon forgets it, so registrations in different epochs
//! share no handle; a lookup tries the epochs around its own clock. Every flight is sealed to its
//! recipient and signed by its sender, so the beacon carries only handles and blobs. No request
//! dials: a request rides the registration and, at `BEACON_REQUEST_TIMEOUT`, answers the last
//! recorded fact — `Full`, `VersionMismatch` or `Unavailable`. A payload this build does not know
//! is dropped.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use quinn::Runtime;

use crate::beacon::{
    BEACON_REQUEST_TIMEOUT, Beacon, BeaconError, Introduction, Session, handle_of, handles_for,
    sleep, timeout,
};
use crate::identity::{PeerId, PublicKey, seal};
use crate::peer::moment::Moment;
use crate::peer::pair::{PAIR_FLIGHT_TIMEOUT, waits_for_the_attempt};
use crate::peer::rate::{Bounded, Bucket, Rate};
use crate::peer::record::RecordStore;
use crate::peer::recovery::{RECOVERY_DIALS, after, recheck};
use crate::peer::traverse::{self, Candidates};
use crate::peer::wake::{Gate, record_waker};

/// A minute: longer than any punch window and shorter than a registration's lifetime.
const COORDINATION_FRESH: Duration = Duration::from_secs(60);

/// The shortest refresh interval: a third of a tiny lifetime must not become a busy loop.
const MIN_REFRESH: Duration = Duration::from_secs(1);

/// The longest answered registration lifetime this machine accepts. A third of it is the refresh
/// ceiling, inside the beacon's 120-second registration TTL, so a buggy or hostile beacon cannot
/// leave the machine looking registered after its registration is gone.
const MAX_REGISTRATION_LIFETIME: Duration = Duration::from_secs(300);

const READER_IDLE: Duration = Duration::from_secs(10);

/// The least time between two sustained presence reads once the burst is spent: a beacon answering
/// fast or pushing without pause cannot make the reader run faster than this.
pub const PUSH_FLOOR: Duration = Duration::from_millis(100);

/// The presence reader's own burst and sustained rate: a pairing ceremony's few flights fit the
/// burst, while a flood is paced by [`PUSH_FLOOR`] after it.
pub const READ_BURST: u32 = 32;

pub const READ_RATE: u32 = 10;

/// A ceremony sends a handful of flights in quick succession, so a sender gets a burst; a beacon
/// rotating keys is still held to the global stranger rate, and excess pushes are dropped. A
/// known sender's per-sender bucket is the only push limit it meets.
pub const STRANGER_PUSH_BURST: u32 = 64;

pub const STRANGER_PUSH_RATE: u32 = 8;

pub const SENDER_PUSH_BURST: u32 = 16;

pub const SENDER_PUSH_RATE: u32 = 2;

pub const MAX_PUSH_SENDERS: usize = 64;

/// Enough for the peers a machine dials, small enough that a stranger cannot fill memory.
const MAX_COORDINATED: usize = 32;

/// A stranger's coordination entries live in their own bounded pool.
const MAX_STRANGER_COORDINATED: usize = 8;

/// Enough for the known peers whose openings wait for a person, small enough that a stranger
/// cannot fill memory.
pub const MAX_HELD: usize = 4;

/// A stranger's held openings live in their own bounded pool and never evict a known peer's.
pub const MAX_STRANGER_HELD: usize = 4;

/// One side of an attempt sends at most three flights, so four leaves room for one attempt plus the
/// first flight of a peer that started again.
pub const MAX_PENDING: usize = 4;

/// Not durable: a restart registers again, and the state is the attempt in progress's own answer.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Registration {
    Idle,
    Registered,
    Renewing,
    /// A beacon of another protocol version is not this: it answered, so it is `VersionMismatch`.
    Unreachable {
        after: Duration,
        dials: u32,
        /// The reason as text, never a decision this crate makes from.
        last: String,
    },
    VersionMismatch {
        after: Duration,
        beacon: u8,
        spoken: u8,
    },
    /// Not `Unreachable`: the beacon answered, and a person's act is a beacon with more memory.
    Full {
        after: Duration,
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

/// The public `Registration` projects this against the runtime's clock, so a deadline is a duration
/// from the read.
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
    #[must_use]
    pub(crate) fn build(beacon: Beacon, store: RecordStore, moment: Arc<dyn Moment>) -> Self {
        let now = beacon.runtime().now();
        Self {
            inner: Arc::new(Inner {
                beacon,
                store,
                moment,
                attempt: Mutex::new(None),
                next_serial: AtomicU64::new(1),
                mail: Mutex::new(Mail::default()),
                changed: Gate::default(),
                coord: Mutex::new(HashMap::new()),
                coord_changed: Gate::default(),
                next_coord: AtomicU64::new(1),
                next_id: AtomicU64::new(0),
                push_rate: Mutex::new(PushRate {
                    known: Bounded::new(MAX_PUSH_SENDERS, SENDER_PUSH_BURST, SENDER_PUSH_RATE),
                    strangers: Rate::new(
                        STRANGER_PUSH_BURST,
                        STRANGER_PUSH_RATE,
                        MAX_PUSH_SENDERS,
                        SENDER_PUSH_BURST,
                        SENDER_PUSH_RATE,
                        now,
                    ),
                }),
                read_rate: Mutex::new(Bucket::new(READ_BURST, READ_RATE, now)),
            }),
        }
    }

    /// Starting again is a new run: the tasks of the previous run return at their next check.
    pub(crate) fn start(&self) -> u64 {
        let run = self.inner.start();
        let runtime = self.inner.runtime();
        runtime.spawn(Box::pin(keep(Arc::clone(&self.inner), run)));
        runtime.spawn(Box::pin(read(Arc::clone(&self.inner), run)));
        run
    }

    #[must_use]
    pub fn state(&self) -> Registration {
        self.inner.state().project(self.runtime().now())
    }

    pub(crate) fn stop(&self, run: u64) {
        self.inner.stop(run);
    }

    pub(crate) fn halt(&self) {
        self.inner.halt();
    }

    #[must_use]
    pub fn runtime(&self) -> &Arc<dyn Runtime> {
        self.inner.beacon.runtime()
    }

    /// `Ok(None)`: the beacon has no registration for the peer, which says nothing about the peer
    /// itself. A key the beacon hands back is opened with the fingerprint and checked against it, so
    /// a substituted key is refused rather than returned.
    pub(crate) async fn lookup(
        &self,
        id: &PeerId,
        now: u64,
    ) -> Result<Option<Looked>, BeaconError> {
        self.bounded(async {
            let session = self.session_wait().await;
            lookup_handles(&session, id, now).await
        })
        .await
    }

    /// The public key a flight to `to` is sealed to: the record's when a pair holds one, and
    /// otherwise the key material the beacon serves, verified against the fingerprint.
    async fn recipient_key(&self, to: &PeerId) -> Result<PublicKey, BeaconError> {
        if let Some(key) = record_key(&self.inner.store, to) {
            return Ok(key);
        }
        let now = self.inner.moment.now().unix_seconds();
        if let Some(found) = self.lookup(to, now).await? {
            Ok(found.public_key)
        } else {
            Err(BeaconError::NoRegistration(*to))
        }
    }

    pub async fn observed_address(&self) -> Result<SocketAddr, BeaconError> {
        self.session().await?.observed_address().await
    }

    /// Kept so the machine offers its own external address in the list it signs; `None` once the
    /// session it was observed on goes.
    #[must_use]
    pub(crate) fn last_observed(&self) -> Option<SocketAddr> {
        self.inner.last_observed()
    }

    /// The beacon observes a machine's address on the connection it is asked over, so a refresh on
    /// the old session would report the old address: this closes the session and lets the loop dial
    /// a new one. The cached appearance is dropped rather than kept as a hint.
    pub fn renew(&self) {
        self.inner.renew();
    }

    /// The payload travels sealed to `to` and signed by this machine; the beacon sees only the
    /// handle and the blob. `NoRegistration` names the peer fingerprint when the beacon has no
    /// registration to seal to, and `NotDelivered` when it did not hand the payload over.
    pub async fn introduce(&self, to: PeerId, payload: &[u8]) -> Result<(), BeaconError> {
        let recipient = self.recipient_key(&to).await?;
        let now = self.inner.moment.now().unix_seconds();
        self.introduce_to(to, &recipient, payload, now).await
    }

    /// [`Self::introduce`] with the recipient's key already resolved, so a caller that just looked
    /// the peer up does not ask the beacon again.
    pub(crate) async fn introduce_to(
        &self,
        to: PeerId,
        recipient: &PublicKey,
        payload: &[u8],
        now: u64,
    ) -> Result<(), BeaconError> {
        self.bounded(async {
            let session = self.session_wait().await;
            session.introduce_sealed(to, recipient, payload, now).await
        })
        .await
    }

    /// The handle is the ceremony's claim on that peer: dropping the last handle takes the claim
    /// and its waiting flight.
    #[must_use]
    pub fn flights(&self, peer: PeerId) -> Flights {
        self.inner.mail().acquire(peer);
        Flights {
            inner: Arc::clone(&self.inner),
            wait: Wait::Peer(peer),
        }
    }

    #[must_use]
    pub fn openings(&self) -> Flights {
        Flights {
            inner: Arc::clone(&self.inner),
            wait: Wait::Any(self.inner.next_id()),
        }
    }

    /// A request rides the machine's registration and never dials a second. When the wait runs out
    /// the answer is the last fact recorded: `Full` if the last dial was answered with no room,
    /// `VersionMismatch` if it was answered by another protocol version, `Unavailable` otherwise.
    async fn session(&self) -> Result<Session, BeaconError> {
        self.bounded(async { Ok(self.session_wait().await) }).await
    }

    /// One request's whole work, including any wait for the registration, stays inside one
    /// [`BEACON_REQUEST_TIMEOUT`] so the beacon stage fits the dial budget.
    async fn bounded<T>(
        &self,
        work: impl std::future::Future<Output = Result<T, BeaconError>>,
    ) -> Result<T, BeaconError> {
        timeout(&**self.runtime(), BEACON_REQUEST_TIMEOUT, work)
            .await
            .unwrap_or_else(|| Err(self.timed_out()))
    }

    async fn session_wait(&self) -> Session {
        self.inner.changed.wait_for(|| self.inner.session()).await
    }

    fn timed_out(&self) -> BeaconError {
        match self.inner.state() {
            Status::Full { .. } => BeaconError::Full,
            Status::VersionMismatch { beacon, spoken, .. } => {
                BeaconError::VersionMismatch { beacon, spoken }
            }
            _ => BeaconError::Unavailable,
        }
    }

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

    /// The rig's direct entry to the push path, so the receiver-side limits can be exercised
    /// without a beacon in front of them.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn route_push(&self, introduction: Introduction) {
        self.inner.route(introduction);
    }

    /// Cancellable, and the gate opens for every stored payload, so a wake that finds nothing new
    /// waits again.
    pub(crate) async fn wait_for_candidates(
        &self,
        peer: &PeerId,
        after: u64,
        within: Duration,
    ) -> Option<Candidates> {
        timeout(&**self.runtime(), within, async {
            self.inner
                .coord_changed
                .wait_for(|| {
                    self.candidates(peer)
                        .filter(|(_, generation)| *generation > after)
                        .map(|(candidates, _)| candidates)
                })
                .await
        })
        .await
    }

    /// Coordination is never sent to a peer while this is true: a candidate list is worth one dial
    /// later, and a person's comparison is not.
    pub(crate) fn busy_with(&self, peer: &PeerId) -> bool {
        let now = self.inner.runtime().now();
        self.inner.mail().busy_with(peer, now)
    }

    pub(crate) fn beacon(&self) -> &Beacon {
        &self.inner.beacon
    }
}

impl Drop for Presence {
    fn drop(&mut self) {
        self.inner.halt();
    }
}

/// The peer's public key from its record, when a pairing already wrote one; the record's decode
/// checked that the key's digest is the peer's name.
pub(crate) fn record_key(store: &RecordStore, to: &PeerId) -> Option<PublicKey> {
    store
        .get(to)
        .and_then(|record| record.public_key().cloned())
}

/// Look a peer up on `session` by the handles of its fingerprint, opening the key material the
/// beacon serves and checking it names the fingerprint that was asked for. The whole walk of
/// handles shares one [`BEACON_REQUEST_TIMEOUT`], so the beacon stage stays inside the dial budget.
pub(crate) async fn lookup_on(
    session: &Session,
    id: &PeerId,
    now: u64,
) -> Result<Option<Looked>, BeaconError> {
    let looked = timeout(
        &**session.runtime(),
        BEACON_REQUEST_TIMEOUT,
        lookup_handles(session, id, now),
    )
    .await;
    looked.unwrap_or(Err(BeaconError::Unavailable))
}

async fn lookup_handles(
    session: &Session,
    id: &PeerId,
    now: u64,
) -> Result<Option<Looked>, BeaconError> {
    for handle in handles_for(id, now) {
        let Some(found) = session.lookup(handle).await? else {
            continue;
        };
        let Some(public_key) = seal::open_public(id, &found.key) else {
            continue;
        };
        return Ok(Some(Looked {
            address: found.address,
            public_key,
        }));
    }
    Ok(None)
}

/// What a verified lookup answers: the beacon's observed address and the public key whose digest
/// is the fingerprint that was asked for.
#[derive(Clone, Debug)]
pub(crate) struct Looked {
    pub(crate) address: SocketAddr,
    pub(crate) public_key: PublicKey,
}

/// It is the claim on a peer's flights, or an opening reader's own id: dropping it releases the
/// claim and any flight waiting for it.
pub struct Flights {
    inner: Arc<Inner>,
    wait: Wait,
}

enum Wait {
    Peer(PeerId),
    Any(u64),
}

impl fmt::Debug for Flights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("Flights");
        match self.wait {
            Wait::Peer(peer) => debug.field("peer", &peer),
            Wait::Any(id) => debug.field("any", &id),
        };
        debug.finish_non_exhaustive()
    }
}

impl Flights {
    /// One wait at a time: the handle files one waker for the flight it will take next.
    pub async fn next(&self) -> Introduction {
        std::future::poll_fn(|context| self.inner.poll_next(self, context)).await
    }

    /// Like [`Self::next`], but keeps the opening's metadata so an unanswered one can go back to
    /// the mail when the ceremony is dropped.
    pub(crate) async fn next_opening(&self) -> TakenOpening {
        std::future::poll_fn(|context| {
            self.inner
                .poll_next_held(self, context)
                .map(|held| TakenOpening {
                    inner: Arc::clone(&self.inner),
                    held: Some(held),
                })
        })
        .await
    }
}

impl Drop for Flights {
    fn drop(&mut self) {
        let mut mail = self.inner.mail();
        match self.wait {
            Wait::Peer(peer) => mail.release(peer),
            Wait::Any(id) => mail.forget(id),
        }
    }
}

/// An opening taken from the mail for a responder. While it is armed, dropping it returns it to
/// the mail, so a ceremony that cannot start or is cancelled before its answer flight is sent
/// leaves the peer's opening answerable.
pub(crate) struct TakenOpening {
    inner: Arc<Inner>,
    held: Option<Held>,
}

impl TakenOpening {
    pub(crate) fn introduction(&self) -> &Introduction {
        &self
            .held
            .as_ref()
            .expect("an armed opening holds its introduction")
            .introduction
    }

    /// Stops the drop from returning the opening to the mail: the answer flight was sent, or the
    /// opening was refused as stale, malformed, misaddressed, of another build's version or for a
    /// closed peer.
    pub(crate) fn disarm(&mut self) {
        self.held = None;
    }
}

impl Drop for TakenOpening {
    fn drop(&mut self) {
        if let Some(held) = self.held.take() {
            self.inner.restore_opening(held);
        }
    }
}

struct Inner {
    beacon: Beacon,
    store: RecordStore,
    moment: Arc<dyn Moment>,
    attempt: Mutex<Option<Attempt>>,
    next_serial: AtomicU64,
    mail: Mutex<Mail>,
    changed: Gate,
    coord: Mutex<HashMap<PeerId, Coordinated>>,
    /// A payload is not a registration change, and a request waiting for a session must not be
    /// woken by one.
    coord_changed: Gate,
    next_coord: AtomicU64,
    next_id: AtomicU64,
    push_rate: Mutex<PushRate>,
    read_rate: Mutex<Bucket>,
}

/// A start, a renewal, a stop and a halt each move the attempt in one step, so a task's token names
/// the attempt it was made for and nothing later.
struct Attempt {
    run: u64,
    token: u64,
    state: Status,
    live: Option<Session>,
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

    /// The close is a non-blocking enqueue, so it runs under the attempt's own lock and no write
    /// finds it half gone.
    fn close(&mut self, why: &'static [u8]) {
        if let Some(session) = self.live.take() {
            session.close(why);
        }
        self.observed = None;
    }
}

struct Coordinated {
    candidates: Candidates,
    generation: u64,
    at: Instant,
    known: bool,
}

struct PushRate {
    known: Bounded<PeerId>,
    strangers: Rate<PeerId>,
}

/// Separate bounded pools for known peers and strangers, with the oldest entry of the incoming
/// entry's own class evicted when its pool is full.
#[derive(Clone, Copy)]
struct Pools {
    known: usize,
    strangers: usize,
}

impl Pools {
    const OPENINGS: Self = Self {
        known: MAX_HELD,
        strangers: MAX_STRANGER_HELD,
    };
    const COORDINATED: Self = Self {
        known: MAX_COORDINATED,
        strangers: MAX_STRANGER_COORDINATED,
    };

    /// The incoming key must already be absent from `entries`, so a replacement does not count
    /// itself.
    fn displaced<T: Copy>(
        self,
        entries: impl Iterator<Item = (T, bool, Instant)>,
        incoming_known: bool,
    ) -> Option<T> {
        let mut same = 0usize;
        let mut oldest: Option<(T, Instant)> = None;
        for (key, known, at) in entries {
            if known == incoming_known {
                same += 1;
                if oldest.is_none_or(|(_, when)| at < when) {
                    oldest = Some((key, at));
                }
            }
        }
        let cap = if incoming_known {
            self.known
        } else {
            self.strangers
        };
        if same >= cap {
            oldest.map(|(key, _)| key)
        } else {
            None
        }
    }
}

#[derive(Default)]
struct Mail {
    waiting: HashMap<PeerId, Slot>,
    /// One opening per peer no ceremony waits on, in arrival order, so the newest is at the back.
    held_openings: VecDeque<Held>,
    any_openings: HashMap<u64, Waker>,
}

#[derive(Default)]
struct Slot {
    /// The peer awaits each flight before sending the next, so arrival order is the order they were
    /// sent.
    flights: VecDeque<Held>,
    wakers: Vec<Waker>,
    /// How many live handles share the slot: the claim ends when the last handle drops.
    waiters: usize,
}

struct Held {
    introduction: Introduction,
    at: Instant,
    known: bool,
}

impl Held {
    /// A machine flight is waited for at most one `PAIR_FLIGHT_TIMEOUT`; a confirmation is not aged
    /// here.
    fn fresh(&self, now: Instant) -> bool {
        waits_for_the_attempt(self.introduction.payload())
            || now.saturating_duration_since(self.at) < PAIR_FLIGHT_TIMEOUT
    }
}

impl Mail {
    fn slot(&mut self, peer: PeerId) -> &mut Slot {
        self.waiting
            .get_mut(&peer)
            .expect("a waiting handle holds its peer's slot")
    }

    fn hold(&mut self, held: Held) {
        let from = held.introduction.from();
        let known = held.known;
        self.take_held(from);
        if let Some(oldest) = Pools::OPENINGS.displaced(
            self.held_openings
                .iter()
                .map(|held| (held.introduction.from(), held.known, held.at)),
            known,
        ) {
            self.take_held(oldest);
        }
        self.held_openings.push_back(held);
    }

    fn take_held(&mut self, peer: PeerId) -> Option<Held> {
        let index = self
            .held_openings
            .iter()
            .position(|held| held.introduction.from() == peer)?;
        self.held_openings.remove(index)
    }

    /// Puts an unanswered opening back without displacing a newer one for the same peer or
    /// evicting an opening already held; the older restored opening yields to both.
    fn restore(&mut self, held: Held) -> bool {
        let from = held.introduction.from();
        if self
            .held_openings
            .iter()
            .any(|existing| existing.introduction.from() == from)
        {
            return false;
        }
        if Pools::OPENINGS
            .displaced(
                self.held_openings
                    .iter()
                    .map(|held| (held.introduction.from(), held.known, held.at)),
                held.known,
            )
            .is_some()
        {
            return false;
        }
        let index = self
            .held_openings
            .iter()
            .position(|existing| existing.at > held.at)
            .unwrap_or(self.held_openings.len());
        self.held_openings.insert(index, held);
        true
    }

    fn acquire(&mut self, peer: PeerId) {
        let held = self.take_held(peer);
        let slot = self.waiting.entry(peer).or_default();
        if let Some(held) = held {
            slot.flights.push_front(held);
        }
        slot.waiters += 1;
    }

    fn forget(&mut self, id: u64) {
        self.any_openings.remove(&id);
    }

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

    /// A stale opening is retired on the way, or it would hold the punch off for that peer for
    /// good.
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

    /// A sender with a trusted record is a known peer; every other key is a stranger. The record is
    /// read outside the rate lock so no disk I/O happens under it.
    fn admit_push(&self, from: PeerId, now: Instant) -> Option<bool> {
        let known = self.store.trusted(&from);
        let mut rate = self
            .push_rate
            .lock()
            .expect("the push rate is not poisoned");
        let admitted = if known {
            rate.known.take(from, now)
        } else {
            rate.strangers.admit(from, now)
        };
        admitted.then_some(known)
    }

    fn admit_read(&self, now: Instant) -> bool {
        self.read_rate
            .lock()
            .expect("the read rate is not poisoned")
            .take(now)
    }

    fn attempt(&self) -> MutexGuard<'_, Option<Attempt>> {
        self.attempt
            .lock()
            .expect("the registration attempt is not poisoned")
    }

    fn mint(&self) -> u64 {
        self.next_serial.fetch_add(1, Ordering::SeqCst)
    }

    fn token(&self, run: u64) -> Option<u64> {
        self.attempt()
            .as_ref()
            .filter(|attempt| attempt.run == run)
            .map(|attempt| attempt.token)
    }

    fn moved(&self, token: u64) -> bool {
        self.attempt()
            .as_ref()
            .is_none_or(|attempt| attempt.token != token)
    }

    /// The token moves before anything else, so every write a previous run or attempt still makes
    /// is stale.
    fn start(&self) -> u64 {
        let mut held = self.attempt();
        let run = self.mint();
        let token = self.mint();
        if let Some(mut previous) = held.replace(Attempt::new(run, token, Status::Idle)) {
            previous.close(b"this machine's presence was restarted");
        }
        drop(held);
        self.changed.open();
        run
    }

    /// Check and removal are one step under the attempt's lock: a run started in between owns it
    /// now.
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

    fn halt(&self) {
        let mut held = self.attempt();
        if let Some(mut stopped) = held.take() {
            stopped.close(b"this machine's presence was stopped");
        }
        drop(held);
        self.changed.open();
    }

    /// The move is what makes the change total: a dial or a registration in flight for the attempt
    /// before this call names a token that is no longer the one, so its session is closed
    /// unregistered and its answer written nowhere.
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

    fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn state(&self) -> Status {
        self.attempt()
            .as_ref()
            .map_or(Status::Idle, |attempt| attempt.state.clone())
    }

    fn last_observed(&self) -> Option<SocketAddr> {
        let held = self.attempt();
        let attempt = held.as_ref()?;
        if attempt.live.as_ref().is_none_or(Session::is_closed) {
            return None;
        }
        attempt.observed
    }

    /// A closed connection answers nothing, so reporting it as live would turn a dead beacon into a
    /// silent one.
    fn session(&self) -> Option<Session> {
        self.attempt()
            .as_ref()?
            .live
            .as_ref()
            .map(Session::handle)
            .filter(|session| !session.is_closed())
    }

    /// Registering on a session any other attempt dialled would keep the machine findable on a
    /// connection it never chose.
    fn install(&self, token: u64, session: Session) -> bool {
        let mut held = self.attempt();
        let Some(attempt) = held.as_mut().filter(|attempt| attempt.token == token) else {
            session.close(b"this machine's presence moved on");
            return false;
        };
        attempt.live = Some(session);
        attempt.observed = None;
        drop(held);
        self.changed.open();
        true
    }

    /// An open connection the presence no longer holds is one the beacon still counts as this
    /// machine's registration, so a peer would be told it is reachable on a connection nobody
    /// reads. `why` travels to the beacon as the close's reason.
    fn close(&self, token: u64, why: &'static [u8]) {
        self.with_attempt(token, |attempt| attempt.close(why));
    }

    /// Kept only for the current attempt: an address observed on a superseded session may be the
    /// one the change invalidated.
    fn set_observed(&self, token: u64, address: SocketAddr) {
        self.with_attempt(token, |attempt| attempt.observed = Some(address));
    }

    /// The check and the write are one step under the attempt's own lock: a superseded attempt
    /// reports nothing, so a machine that has moved on is never shown a registration or an outage
    /// for the attempt that lost.
    fn set(&self, token: u64, state: Status) -> bool {
        let reported = self.with_attempt(token, |attempt| attempt.state = state);
        if reported {
            self.changed.open();
        }
        reported
    }

    /// Applies `change` only when the attempt still names `token`. The attempt guard is released
    /// when this returns, so a caller that opens the gate afterwards does so outside the lock.
    fn with_attempt(&self, token: u64, change: impl FnOnce(&mut Attempt)) -> bool {
        let mut held = self.attempt();
        let Some(attempt) = held.as_mut().filter(|attempt| attempt.token == token) else {
            return false;
        };
        change(attempt);
        true
    }

    async fn pause(&self, seen: u64) {
        timeout(&*self.runtime(), READER_IDLE, self.changed.wait_past(seen)).await;
    }

    fn route(&self, introduction: Introduction) {
        let now = self.runtime().now();
        let from = introduction.from();
        // An unknown payload is dropped before it can spend the sender's push budget.
        let Some(payload) = traverse::classify(introduction.payload()) else {
            return;
        };
        let Some(known) = self.admit_push(from, now) else {
            return;
        };
        match payload {
            traverse::Payload::Coordination(candidates) => {
                self.store_coordination(from, candidates, known, now);
            }
            traverse::Payload::Ceremony { opens } => {
                let held = Held {
                    introduction,
                    at: now,
                    known,
                };
                self.deliver(from, held, opens);
            }
        }
    }

    /// The generation is taken under the coordination lock before the entry is written, so writers
    /// cannot insert generations out of order and a waiter that read the old one sees the new
    /// entry. A stranger's entry lives in its own bounded pool and never evicts a known peer's.
    fn store_coordination(&self, from: PeerId, candidates: Candidates, known: bool, at: Instant) {
        let mut coord = self.coord();
        let generation = self.next_coord.fetch_add(1, Ordering::Relaxed);
        coord.remove(&from);
        if let Some(oldest) = Pools::COORDINATED.displaced(
            coord
                .iter()
                .map(|(peer, coordinated)| (*peer, coordinated.known, coordinated.at)),
            known,
        ) {
            coord.remove(&oldest);
        }
        coord.insert(
            from,
            Coordinated {
                candidates,
                generation,
                at,
                known,
            },
        );
        drop(coord);
        self.coord_changed.open();
    }

    fn deliver(&self, from: PeerId, held: Held, opens: bool) {
        let wakers = {
            let mut mail = self.mail();
            if let Some(slot) = mail.waiting.get_mut(&from) {
                // At the bound the oldest goes rather than the newest: a peer that keeps sending
                // has moved on.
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
                Vec::new()
            }
        };
        for waker in wakers {
            waker.wake();
        }
    }

    fn poll_next(&self, flights: &Flights, context: &mut Context<'_>) -> Poll<Introduction> {
        self.poll_next_held(flights, context)
            .map(|held| held.introduction)
    }

    fn poll_next_held(&self, flights: &Flights, context: &mut Context<'_>) -> Poll<Held> {
        let now = self.runtime().now();
        let mut mail = self.mail();
        let peer = match flights.wait {
            Wait::Any(id) => {
                // The newest opening a person can still act on, preferring a known peer's so a
                // stranger flood cannot take a person's attention from one.
                mail.held_openings.retain(|held| held.fresh(now));
                let chosen = mail
                    .held_openings
                    .iter()
                    .rposition(|held| held.known)
                    .or_else(|| mail.held_openings.len().checked_sub(1));
                if let Some(index) = chosen
                    && let Some(held) = mail.held_openings.remove(index)
                {
                    return Poll::Ready(held);
                }
                mail.any_openings.insert(id, context.waker().clone());
                return Poll::Pending;
            }
            Wait::Peer(peer) => peer,
        };
        let slot = mail.slot(peer);
        // A flight whose sender has given up is dropped and the wait goes on.
        while let Some(held) = slot.flights.pop_front() {
            if held.fresh(now) {
                return Poll::Ready(held);
            }
        }
        record_waker(&mut slot.wakers, context.waker());
        Poll::Pending
    }

    fn restore_opening(&self, held: Held) {
        let now = self.runtime().now();
        if !held.fresh(now) {
            return;
        }
        let wakers = {
            let mut mail = self.mail();
            if !mail.restore(held) {
                return;
            }
            std::mem::take(&mut mail.any_openings)
                .into_values()
                .collect::<Vec<_>>()
        };
        for waker in wakers {
            waker.wake();
        }
    }
}

async fn keep(inner: Arc<Inner>, run: u64) {
    let mut dials = 0u32;
    loop {
        // The attempt this round belongs to: a renewal landing while a dial is in flight moves it.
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
            // An attempt superseded during the dial: its session is nobody's, and the next round
            // dials.
            if !inner.install(token, session.handle()) {
                if inner.token(run).is_none() {
                    return;
                }
                continue;
            }
            session
        };
        let handle = handle_of(&inner.beacon.me(), inner.moment.now().unix_seconds());
        match session.register(handle).await {
            Ok(lifetime) => {
                let lifetime = lifetime.min(MAX_REGISTRATION_LIFETIME);
                // An attempt superseded during the round-trip wins.
                if !inner.set(token, Status::Registered) {
                    continue;
                }
                let refreshed_at = inner.runtime().now();
                if let Ok(address) = session.observed_address().await {
                    inner.set_observed(token, address);
                }
                // A session that closes before its next refresh is due is a failed presence
                // attempt: it advances the backoff, so a beacon that accepts a registration and
                // closes at once cannot drive a loop. A deliberate renew or stop moves the token,
                // and that close is not a failure.
                let refresh = (lifetime / 3).max(MIN_REFRESH);
                let closed = timeout(&*inner.runtime(), refresh, session.closed())
                    .await
                    .is_some();
                if closed {
                    if inner.moved(token) {
                        continue;
                    }
                    inner.close(token, b"the beacon closed the session before its refresh");
                    let error = BeaconError::Transport(
                        "the beacon closed the session before its next refresh was due".to_owned(),
                    );
                    inner.failed_dial(&mut dials, &error, token).await;
                    continue;
                }
                dials = 0;
                let spent = inner
                    .runtime()
                    .now()
                    .saturating_duration_since(refreshed_at);
                if spent < MIN_REFRESH {
                    sleep(&*inner.runtime(), MIN_REFRESH.saturating_sub(spent)).await;
                }
            }
            Err(error) => {
                // The session is what failed, not the beacon's memory of it; the current attempt
                // owns the live one.
                inner.close(token, b"this machine's registration failed on this session");
                inner.failed_dial(&mut dials, &error, token).await;
            }
        }
    }
}

async fn read(inner: Arc<Inner>, run: u64) {
    loop {
        // Read before the checks: a stop between the check and the wait opens the gate, so the wait
        // returns at once.
        let seen = inner.changed.generation();
        if inner.token(run).is_none() {
            return;
        }
        let Some(session) = inner.session() else {
            inner.pause(seen).await;
            continue;
        };
        if !inner.admit_read(inner.runtime().now()) {
            sleep(&*inner.runtime(), PUSH_FLOOR).await;
            continue;
        }
        match session.next_introduction_within(READER_IDLE).await {
            Ok(Some(introduction)) => inner.route(introduction),
            // A failed or unavailable read waits the reader's idle floor instead of spinning.
            Err(_) => inner.pause(seen).await,
            // The wait itself was READER_IDLE: nothing arrived in it.
            Ok(None) => {}
        }
    }
}

impl Inner {
    /// A beacon of another version is `VersionMismatch`, one with no room `Full`, everything else
    /// `Unreachable`.
    async fn failed_dial(&self, dials: &mut u32, error: &BeaconError, token: u64) {
        let next = dials.saturating_add(1).min(RECOVERY_DIALS);
        let wait = after(next, recheck(&self.beacon.me()));
        let retry_at = self.runtime().now() + wait;
        let state = match error {
            BeaconError::VersionMismatch { beacon, spoken } => Status::VersionMismatch {
                retry_at,
                beacon: *beacon,
                spoken: *spoken,
            },
            BeaconError::Full => Status::Full {
                retry_at,
                dials: next,
            },
            _ => Status::Unreachable {
                retry_at,
                dials: next,
                last: error.to_string(),
            },
        };
        // A deliberate renew or stop moved the token, so nothing is written and the attempt is not
        // counted as failed.
        if !self.set(token, state) {
            return;
        }
        *dials = next;
        timeout(
            &*self.runtime(),
            wait,
            self.changed.wait_for(|| self.moved(token).then_some(())),
        )
        .await;
    }
}
