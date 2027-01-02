//! One machine's presence at the beacon: one registration session, kept alive by itself, and the
//! one reader of what the beacon pushes. The machine registers the current step's peer and tunnel
//! handle for each pair and the handles of its in-memory invitations on that session, refreshing at
//! a third of the answered lifetime (bounded by `MAX_REGISTRATION_LIFETIME`) before the beacon
//! forgets them, so registrations in different steps share no handle; a lookup tries the steps
//! around its own clock. Every flight is sealed to its recipient and signed by its sender, so the
//! beacon carries only handles and blobs. No request dials: a request rides the registration and, at
//! `BEACON_REQUEST_TIMEOUT`, answers the last recorded fact — `Full` or `Unavailable`. A payload
//! this build does not know is dropped.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use quinn::Runtime;
use zeroize::{Zeroize, Zeroizing};

use crate::beacon::{
    BEACON_REQUEST_TIMEOUT, Beacon, BeaconError, Handle, Introduction, Refusal as BeaconRefusal,
    Session, sleep, timeout,
};
use crate::identity::{Fingerprint, PeerId, PublicKey, seal};
use crate::peer::forget::Epoch;
use crate::peer::moment::Moment;
use crate::peer::pair::{
    INVITATION_LIFETIME, Invitation, PAIR_FLIGHT_TIMEOUT, PairError, invitation_expired,
    waits_for_the_attempt,
};
use crate::peer::rate::{Bounded, Bucket, Rate};
use crate::peer::record::{RecordStore, Timestamp};
use crate::peer::recovery::{RECOVERY_DIALS, after, recheck};
use crate::peer::refusal::Refusal;
use crate::peer::rendezvous::{self, Secret};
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

/// How many used invitations one machine remembers to refuse a repeat at once.
const MAX_SPENT_INVITATIONS: usize = 64;

/// Not durable: a restart registers again, and the state is the attempt in progress's own answer.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Registration {
    Idle,
    Registered,
    Renewing,
    Unreachable {
        after: Duration,
        dials: u32,
        /// The reason as text, never a decision this crate makes from.
        last: String,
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
                invites: Mutex::new(Invites::default()),
                handles_changed: Gate::default(),
                registered_changed: Gate::default(),
                peer_trouble: Mutex::new(BTreeMap::new()),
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
    /// itself. The key material is opened with the pair's current rendezvous blob key and checked
    /// against the peer's fingerprint, so a substituted key is refused rather than returned.
    pub(crate) async fn lookup(
        &self,
        id: &PeerId,
        now: u64,
        epoch: &Epoch,
    ) -> Result<Option<Looked>, BeaconError> {
        self.bounded(async {
            let session = self.session_wait().await;
            lookup_handles(
                &session,
                &self.inner.store,
                &self.inner.beacon.me(),
                id,
                now,
                epoch,
            )
            .await
        })
        .await
    }

    /// Look up a waiting machine by its invitation's rendezvous handles; the served key material
    /// is opened with the invitation secret and checked against the invitation's host fingerprint.
    pub(crate) async fn lookup_invitation(
        &self,
        invitation: &Invitation,
        now: u64,
        epoch: &Epoch,
    ) -> Result<Option<Looked>, BeaconError> {
        self.bounded(async {
            let session = self.session_wait().await;
            lookup_invitation_on(&session, invitation, now, epoch).await
        })
        .await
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

    /// The payload travels sealed to `to` and signed by this machine, over the pair's rendezvous
    /// handles; the beacon sees only the handle and the blob.
    pub(crate) async fn introduce_to(
        &self,
        recipient: &PublicKey,
        payload: &[u8],
        now: u64,
        epoch: &Epoch,
    ) -> Result<(), BeaconError> {
        self.bounded(async {
            let session = self.session_wait().await;
            introduce_pair_on(PairIntroduction {
                session: &session,
                store: &self.inner.store,
                me: &self.inner.beacon.me(),
                recipient,
                payload,
                now,
                epoch,
            })
            .await
        })
        .await
    }

    /// Whether `peer` registered a reply handle for `invitation` around `now`: the waiting
    /// machine checks this before answering an opening, so a leftover from an earlier invitation
    /// whose registration the beacon has not expired yet is not mistaken for one for this wait.
    pub(crate) async fn invitation_reply_registered(
        &self,
        invitation: &Invitation,
        now: u64,
        epoch: &Epoch,
    ) -> Result<bool, BeaconError> {
        let peer = epoch.peer();
        let key = rendezvous::invitation_key(invitation.secret());
        let keys = Zeroizing::new([*key; rendezvous::HANDLE_WINDOW]);
        let handles = rendezvous::invitation_reply_handles(invitation.secret(), peer, now);
        self.bounded(async {
            let session = self.session_wait().await;
            lookup_through(&session, &handles, &keys, peer, epoch).await
        })
        .await
        .map(|found| found.is_some())
    }

    /// A pairing flight over an invitation: the joiner addresses the waiting machine's invitation
    /// handles, the waiting machine addresses the joiner's reply handles.
    pub(crate) async fn introduce_invitation(
        &self,
        flight: InvitationFlight<'_>,
    ) -> Result<(), BeaconError> {
        let InvitationFlight {
            invitation,
            recipient,
            payload,
            waiter,
            now,
            epoch,
        } = flight;
        let to = *epoch.peer();
        let handles = if waiter {
            rendezvous::invitation_reply_handles(invitation.secret(), &to, now)
        } else {
            rendezvous::invitation_handles(invitation.secret(), now)
        };
        self.bounded(async {
            let session = self.session_wait().await;
            session
                .introduce_sealed_to(to, recipient, payload, &handles, epoch)
                .await?;
            Ok(())
        })
        .await
    }

    /// Shows the machine's one-time invitation, creating it in memory only when none is waiting,
    /// and waits until its rendezvous handle is registered on the live session. Openings held
    /// before a new invitation are cleared, not when the wait starts, so an opening that arrives
    /// after the invitation is shown is kept. A failed wait leaves the waiting invitation in place
    /// for a later call, so a concurrent caller's returned invitation stays valid.
    pub(crate) async fn invitation(&self) -> Result<Invitation, PairError> {
        let now = self.inner.moment.now();
        let (secret, expires_at, created) = self.inner.update_invites(now, |invites| {
            if let Some(entry) = invites.waiting.as_ref() {
                Ok::<_, PairError>((entry.secret.clone(), entry.expires_at, false))
            } else {
                let secret = Secret::random().ok_or(PairError::Entropy)?;
                let expires_at = now.plus(INVITATION_LIFETIME);
                invites.waiting = Some(WaitingInvite {
                    secret: secret.clone(),
                    expires_at,
                });
                // Clear openings heard before the invitation under the same lock that makes it
                // visible, so a concurrent caller cannot show it before its old openings are gone.
                self.inner.mail().held_openings.clear();
                Ok((secret, expires_at, true))
            }
        })?;
        if created {
            self.inner.bump_handles();
        }
        self.wait_registered(|now| rendezvous::invitation_handles(secret.as_bytes(), now))
            .await?;
        Ok(Invitation::new(secret, self.inner.beacon.me(), expires_at))
    }

    /// Claims the waiting invitation for one ceremony; a second claim is refused as spent and one
    /// after expiry as expired. The invitation stays registered while the returned guard lives.
    pub(crate) fn begin_wait(&self, invitation: &Invitation) -> Result<WaitGuard, PairError> {
        if invitation.host() != &self.inner.beacon.me() {
            return Err(PairError::Malformed("the invitation names another machine"));
        }
        let now = self.inner.moment.now();
        let claimed = self
            .inner
            .update_invites(now, |invites| invites.claim(Some(invitation.secret())));
        match claimed {
            Claimed::Taken { secret, expires_at } => Ok(self.wait_guard(secret, expires_at)),
            Claimed::Absent => Err(if invitation.is_expired(now) {
                PairError::InvitationExpired
            } else {
                PairError::InvitationSpent
            }),
        }
    }

    /// Registers the joining machine's reply handle for one ceremony; the returned guard keeps it
    /// registered while the ceremony runs.
    pub(crate) fn join_invitation(&self, invitation: &Invitation) -> JoinGuard {
        self.inner.invites().join(invitation.secret());
        self.inner.bump_handles();
        JoinGuard {
            inner: Arc::clone(&self.inner),
            secret: Secret::new(*invitation.secret()),
        }
    }

    /// Whether this machine has already used `invitation` to join a ceremony.
    pub(crate) fn invitation_spent(&self, invitation: &Invitation) -> bool {
        let now = self.inner.moment.now();
        self.inner.update_invites(now, |invites| {
            invites
                .spent
                .contains_key(&Secret::new(*invitation.secret()))
        })
    }

    /// Records that a joining ceremony used `invitation`, so re-entering it fails at once.
    pub(crate) fn note_invitation_used(&self, invitation: &Invitation) {
        let now = self.inner.moment.now();
        self.inner.update_invites(now, |invites| {
            let until = invitation.expires_at().min(now.plus(INVITATION_LIFETIME));
            if until > now {
                invites
                    .spent
                    .insert(Secret::new(*invitation.secret()), until);
                while invites.spent.len() > MAX_SPENT_INVITATIONS {
                    let oldest = invites
                        .spent
                        .iter()
                        .min_by_key(|(_, until)| until.unix_seconds())
                        .map(|(secret, _)| secret.clone());
                    match oldest {
                        Some(secret) => {
                            invites.spent.remove(&secret);
                        }
                        None => break,
                    }
                }
            }
        });
    }

    /// Waits until any handle around the given rendezvous step is registered on the live session.
    pub(crate) async fn wait_registered(
        &self,
        handles: impl Fn(u64) -> [Handle; rendezvous::HANDLE_WINDOW] + Send,
    ) -> Result<(), BeaconError> {
        self.bounded(async {
            self.inner
                .registered_changed
                .wait_for(|| {
                    let now = self.inner.moment.now().unix_seconds();
                    self.inner.is_registered(&handles(now)).then_some(())
                })
                .await;
            Ok(())
        })
        .await
    }

    fn wait_guard(&self, secret: Secret, expires_at: Timestamp) -> WaitGuard {
        WaitGuard {
            inner: Arc::clone(&self.inner),
            secret,
            expires_at,
        }
    }

    /// Claims the machine's waiting invitation for a ceremony that received a simultaneous
    /// opening, so the losing initiator answers on the invitation the peer joined. There is one
    /// waiting invitation at a time, so the invitation the peer joined is the one claimed.
    pub(crate) fn claim_waiting(&self) -> Option<(Invitation, WaitGuard)> {
        let now = self.inner.moment.now();
        let claimed = self
            .inner
            .update_invites(now, |invites| invites.claim(None));
        match claimed {
            Claimed::Taken { secret, expires_at } => {
                let invitation =
                    Invitation::new(secret.clone(), self.inner.beacon.me(), expires_at);
                Some((invitation, self.wait_guard(secret, expires_at)))
            }
            Claimed::Absent => None,
        }
    }

    /// Drops this machine's waiting invitation once a pairing completes, whether over that
    /// invitation, another one, or a simultaneous start.
    pub(crate) fn discard_waiting(&self) {
        let dropped = self.inner.invites().waiting.take().is_some();
        if dropped {
            self.inner.bump_handles();
        }
    }

    /// The rendezvous trouble a per-pair registration or ratchet advance last reported.
    #[must_use]
    pub(crate) fn peer_trouble(&self, peer: &PeerId) -> Option<Refusal> {
        self.inner
            .peer_trouble
            .lock()
            .expect("the peer trouble is not poisoned")
            .get(peer)
            .cloned()
    }

    /// Drop this peer's presence bookkeeping: trouble, coordination, pending mail flights, held
    /// openings and push-rate buckets; answers whether anything was held.
    pub(crate) fn forget(&self, peer: &PeerId) -> bool {
        let inner = &self.inner;
        let mut found = false;
        {
            let mut trouble = inner
                .peer_trouble
                .lock()
                .expect("the peer trouble is not poisoned");
            if trouble.remove(peer).is_some() {
                found = true;
            }
        }
        {
            let mut coord = inner
                .coord
                .lock()
                .expect("the coordination map is not poisoned");
            if coord.remove(peer).is_some() {
                found = true;
                drop(coord);
                inner.coord_changed.open();
            }
        }
        let wakers = {
            let mut mail = inner.mail();
            let held = mail.held_openings.len();
            mail.held_openings
                .retain(|held| held.introduction.from() != *peer);
            if mail.held_openings.len() != held {
                found = true;
            }
            match mail.waiting.remove(peer) {
                Some(slot) => {
                    found = true;
                    slot.wakers
                }
                None => Vec::new(),
            }
        };
        for waker in wakers {
            waker.wake();
        }
        {
            let mut push = inner
                .push_rate
                .lock()
                .expect("the push rate is not poisoned");
            found |= push.known.remove(*peer);
            found |= push.strangers.remove(*peer);
        }
        // Recompute the registered handle set even when only the record held a pair's handles:
        // the next round sees the record gone and drops them.
        inner.bump_handles();
        found
    }

    /// The handle is the ceremony's claim on that peer: dropping the last handle takes the claim
    /// and its waiting flight.
    #[must_use]
    pub fn flights(&self, peer: PeerId) -> Flights {
        let slot = self.inner.mail().acquire(peer);
        Flights {
            inner: Arc::clone(&self.inner),
            wait: Wait::Peer { peer, slot },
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
    /// `Unavailable` otherwise.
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

/// Look a peer up on `session` by the pair's rendezvous handles around `now`, opening the key
/// material the beacon serves with the matching step's blob key and checking it names the peer's
/// fingerprint. The whole walk of handles shares one [`BEACON_REQUEST_TIMEOUT`], so the beacon
/// stage stays inside the dial budget.
pub(crate) async fn lookup_on(
    session: &Session,
    store: &RecordStore,
    me: &Fingerprint,
    id: &PeerId,
    now: u64,
    epoch: &Epoch,
) -> Result<Option<Looked>, BeaconError> {
    let looked = timeout(
        &**session.runtime(),
        BEACON_REQUEST_TIMEOUT,
        lookup_handles(session, store, me, id, now, epoch),
    )
    .await;
    looked.unwrap_or(Err(BeaconError::Unavailable))
}

async fn lookup_handles(
    session: &Session,
    store: &RecordStore,
    me: &Fingerprint,
    id: &PeerId,
    now: u64,
    epoch: &Epoch,
) -> Result<Option<Looked>, BeaconError> {
    let stamp = Timestamp::from_unix_seconds(now);
    let Some(rendezvous) = store
        .rendezvous(id, me, stamp)
        .map_err(BeaconError::Record)?
    else {
        return Ok(None);
    };
    lookup_through(session, &rendezvous.peer, &rendezvous.keys, id, epoch).await
}

/// Walk `handles` with the blob key each step's registration was sealed under, opening the served
/// key material and checking it names `expected`.
async fn lookup_through(
    session: &Session,
    handles: &[Handle; rendezvous::HANDLE_WINDOW],
    keys: &[[u8; rendezvous::SECRET_LEN]; rendezvous::HANDLE_WINDOW],
    expected: &Fingerprint,
    epoch: &Epoch,
) -> Result<Option<Looked>, BeaconError> {
    for (handle, key) in handles.iter().zip(keys) {
        let Some(found) = session.lookup(*handle, epoch).await? else {
            continue;
        };
        let Some(public_key) = seal::open_public(key, &found.key, expected) else {
            continue;
        };
        return Ok(Some(Looked {
            address: found.address,
            public_key,
        }));
    }
    Ok(None)
}

/// One pairing invitation's supplies for a flight over a session.
pub(crate) struct InvitationFlight<'a> {
    pub invitation: &'a Invitation,
    pub recipient: &'a PublicKey,
    pub payload: &'a [u8],
    pub waiter: bool,
    pub now: u64,
    pub epoch: &'a Epoch,
}

/// One paired introduction's supplies for a request on `session`.
pub(crate) struct PairIntroduction<'a> {
    pub session: &'a Session,
    pub store: &'a RecordStore,
    pub me: &'a Fingerprint,
    pub recipient: &'a PublicKey,
    pub payload: &'a [u8],
    pub now: u64,
    pub epoch: &'a Epoch,
}

/// Introduce a payload to a paired peer over `session`, addressing the peer's handles around
/// `now` and sealing it to `recipient`.
pub(crate) async fn introduce_pair_on(request: PairIntroduction<'_>) -> Result<(), BeaconError> {
    let PairIntroduction {
        session,
        store,
        me,
        recipient,
        payload,
        now,
        epoch,
    } = request;
    let to = *epoch.peer();
    let stamp = Timestamp::from_unix_seconds(now);
    let Some(rendezvous) = store
        .rendezvous(&to, me, stamp)
        .map_err(BeaconError::Record)?
    else {
        return Err(BeaconError::NoRegistration(to));
    };
    session
        .introduce_sealed_to(to, recipient, payload, &rendezvous.peer, epoch)
        .await?;
    Ok(())
}

/// Look a waiting machine up by its invitation's rendezvous handles; the served key material is
/// opened with the invitation secret and checked against the invitation's host fingerprint.
pub(crate) async fn lookup_invitation_on(
    session: &Session,
    invitation: &Invitation,
    now: u64,
    epoch: &Epoch,
) -> Result<Option<Looked>, BeaconError> {
    let key = rendezvous::invitation_key(invitation.secret());
    let keys = Zeroizing::new([*key; rendezvous::HANDLE_WINDOW]);
    lookup_through(
        session,
        &rendezvous::invitation_handles(invitation.secret(), now),
        &keys,
        invitation.host(),
        epoch,
    )
    .await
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
    Peer { peer: PeerId, slot: u64 },
    Any(u64),
}

impl fmt::Debug for Flights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("Flights");
        match self.wait {
            Wait::Peer { peer, .. } => debug.field("peer", &peer),
            Wait::Any(id) => debug.field("any", &id),
        };
        debug.finish_non_exhaustive()
    }
}

impl Flights {
    /// One wait at a time: the handle files one waker for the flight it will take next. `None`
    /// when a forget removed the peer's slot: this handle has nothing left to take.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub async fn next(&self) -> Option<Introduction> {
        std::future::poll_fn(|context| self.inner.poll_next_held(self, context))
            .await
            .map(|held| held.introduction)
    }

    /// Like [`Self::next`], but keeps the opening's metadata so an unanswered one can go back to
    /// the mail when the ceremony is dropped. `None` when a forget removed the peer's slot.
    pub(crate) async fn next_opening(&self) -> Option<TakenOpening> {
        std::future::poll_fn(|context| self.inner.poll_next_held(self, context))
            .await
            .map(|held| TakenOpening {
                inner: Arc::clone(&self.inner),
                held: Some(held),
            })
    }
}

impl Drop for Flights {
    fn drop(&mut self) {
        let mut mail = self.inner.mail();
        match self.wait {
            Wait::Peer { peer, slot } => mail.release(peer, slot),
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

    /// The epoch the opening was routed under; a forget after that makes it stale.
    pub(crate) fn epoch(&self) -> Epoch {
        self.held
            .as_ref()
            .expect("an armed opening holds its introduction")
            .epoch
            .clone()
    }

    /// Stops the drop from returning the opening to the mail: the answer flight was sent, or the
    /// opening was refused as stale, malformed, misaddressed, for a closed peer, for another
    /// invitation, or for a sender without a reply handle registered for this invitation.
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
    invites: Mutex<Invites>,
    /// Opened when the handle set changes so the keep loop registers it promptly.
    handles_changed: Gate,
    registered_changed: Gate,
    peer_trouble: Mutex<BTreeMap<PeerId, Refusal>>,
}

/// The invitations held in memory only: the machine's one waiting invitation, the invitations
/// waiting ceremonies have claimed, the reply handles joining ceremonies are using and the
/// invitations this machine has already used to join.
#[derive(Default)]
struct Invites {
    waiting: Option<WaitingInvite>,
    /// Invitations a waiting ceremony has claimed; their handles stay registered until it ends.
    claimed: BTreeSet<Secret>,
    /// Joining ceremonies per invitation secret; the count keeps one ceremony's guard from
    /// unregistering a handle another ceremony still uses.
    joining: BTreeMap<Secret, usize>,
    /// Invitations this machine has used to join, with the moment each stops mattering.
    spent: BTreeMap<Secret, Timestamp>,
}

/// What claiming a waiting invitation answered.
enum Claimed {
    Taken {
        secret: Secret,
        expires_at: Timestamp,
    },
    Absent,
}

impl Invites {
    /// Clears an expired waiting invitation and expired spent entries; answers whether a waiting
    /// invitation was dropped, so its registered handle can be retired.
    fn prune(&mut self, now: Timestamp) -> bool {
        let dropped = self
            .waiting
            .as_ref()
            .is_some_and(|entry| invitation_expired(entry.expires_at, now));
        if dropped {
            self.waiting = None;
        }
        self.spent.retain(|_, until| now < *until);
        dropped
    }

    /// Takes the waiting invitation matching `secret` (or the current waiting one when `None`)
    /// and marks it claimed; callers prune first, so an expired invitation is never taken.
    fn claim(&mut self, secret: Option<&[u8; rendezvous::SECRET_LEN]>) -> Claimed {
        let Some(entry) = self.waiting.take() else {
            return Claimed::Absent;
        };
        if secret.is_some_and(|secret| entry.secret.as_bytes() != secret) {
            self.waiting = Some(entry);
            return Claimed::Absent;
        }
        self.claimed.insert(entry.secret.clone());
        Claimed::Taken {
            secret: entry.secret,
            expires_at: entry.expires_at,
        }
    }

    fn join(&mut self, secret: &[u8; rendezvous::SECRET_LEN]) {
        *self.joining.entry(Secret::new(*secret)).or_insert(0) += 1;
    }

    fn forget_joining(&mut self, secret: &Secret) -> bool {
        match self.joining.get_mut(secret) {
            Some(count) if *count > 1 => {
                *count -= 1;
                false
            }
            Some(_) => {
                self.joining.remove(secret);
                true
            }
            None => false,
        }
    }
}

struct WaitingInvite {
    secret: Secret,
    expires_at: Timestamp,
}

/// One handle to register and the blob key its key material is sealed under.
struct RegistrationEntry {
    handle: Handle,
    key: [u8; rendezvous::SECRET_LEN],
    peer: Option<PeerId>,
    epoch: Option<Epoch>,
}

impl Drop for RegistrationEntry {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// What one registration round answered: the shortest lifetime the beacon granted, whether any
/// entry failed (retried on the next round), the longest wait a slow refusal asked for, and
/// whether the machine's entries are on the beacon.
struct RegistrationRound {
    lifetime: Option<Duration>,
    failed: bool,
    retry_after: Option<Duration>,
    stored: bool,
}

/// The longer wait a round's failures must respect when one is refused `Slow`.
fn slow_retry(error: &BeaconError, current: Option<Duration>) -> Option<Duration> {
    match error {
        BeaconError::Refused(BeaconRefusal::Slow { retry_after }) => {
            Some(current.map_or(*retry_after, |wait| wait.max(*retry_after)))
        }
        _ => current,
    }
}

/// One waiting ceremony's claim on its invitation: the invitation stays registered while the
/// ceremony runs and is discarded when the guard drops.
pub(crate) struct WaitGuard {
    inner: Arc<Inner>,
    secret: Secret,
    expires_at: Timestamp,
}

impl WaitGuard {
    /// The moment this machine set for the invitation, not the text the caller supplied.
    pub(crate) const fn expires_at(&self) -> Timestamp {
        self.expires_at
    }
}

impl Drop for WaitGuard {
    fn drop(&mut self) {
        self.inner.release_claim(&self.secret);
    }
}

/// One joining ceremony's claim on its reply handle: it stays registered while the ceremony runs.
pub(crate) struct JoinGuard {
    inner: Arc<Inner>,
    secret: Secret,
}

impl Drop for JoinGuard {
    fn drop(&mut self) {
        self.inner.release_join(&self.secret);
    }
}

/// A start, a renewal, a stop and a halt each move the attempt in one step, so a task's token names
/// the attempt it was made for and nothing later.
struct Attempt {
    run: u64,
    token: u64,
    state: Status,
    live: Option<Session>,
    /// The handles successfully registered on the live session.
    registered: HashSet<Handle>,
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
            registered: HashSet::new(),
            observed: None,
        }
    }

    /// The close is a non-blocking enqueue, so it runs under the attempt's own lock and no write
    /// finds it half gone.
    fn close(&mut self, why: &'static [u8]) {
        if let Some(session) = self.live.take() {
            session.close(why);
        }
        self.registered.clear();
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
    /// The next slot identity, so a handle from a slot a forget removed can never touch a later
    /// slot for the same peer.
    next_slot: u64,
}

#[derive(Default)]
struct Slot {
    /// The slot's lifetime identity: a handle releases only the slot it acquired.
    id: u64,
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
    epoch: Epoch,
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
    fn slot(&mut self, peer: PeerId, id: u64) -> Option<&mut Slot> {
        self.waiting.get_mut(&peer).filter(|slot| slot.id == id)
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

    fn acquire(&mut self, peer: PeerId) -> u64 {
        let held = self.take_held(peer);
        let id = if let Some(slot) = self.waiting.get(&peer) {
            slot.id
        } else {
            self.next_slot = self.next_slot.wrapping_add(1);
            let id = self.next_slot;
            self.waiting.insert(
                peer,
                Slot {
                    id,
                    ..Slot::default()
                },
            );
            id
        };
        let slot = self.slot(peer, id).expect("the just-acquired slot exists");
        if let Some(held) = held {
            slot.flights.push_front(held);
        }
        slot.waiters += 1;
        id
    }

    fn forget(&mut self, id: u64) {
        self.any_openings.remove(&id);
    }

    fn release(&mut self, peer: PeerId, id: u64) {
        let last = match self.slot(peer, id) {
            Some(slot) => {
                slot.waiters = slot.waiters.saturating_sub(1);
                slot.waiters == 0
            }
            None => return,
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

    fn invites(&self) -> MutexGuard<'_, Invites> {
        self.invites
            .lock()
            .expect("the invitations are not poisoned")
    }

    fn bump_handles(&self) {
        self.handles_changed.open();
    }

    /// Runs `work` over the invitation registry after pruning expired entries, retiring the
    /// waiting handle when pruning dropped one.
    fn update_invites<T>(&self, now: Timestamp, work: impl FnOnce(&mut Invites) -> T) -> T {
        let (value, dropped) = {
            let mut invites = self.invites();
            let dropped = invites.prune(now);
            (work(&mut invites), dropped)
        };
        if dropped {
            self.bump_handles();
        }
        value
    }

    fn release_claim(&self, secret: &Secret) {
        if self.invites().claimed.remove(secret) {
            self.bump_handles();
        }
    }

    fn release_join(&self, secret: &Secret) {
        if self.invites().forget_joining(secret) {
            self.bump_handles();
        }
    }

    /// The handles to register now: for each pair its current peer and tunnel handle, and the
    /// handles of the invitations held in memory. Every round asks the store for each paired
    /// peer's rendezvous state; a rendezvous call rereads that peer's record under the record-map
    /// write lock so a removed or re-paired record is seen at once, which costs one record read
    /// per paired peer per round (catch-up can read again). A pair whose rendezvous state cannot
    /// be read is reported in the trouble map instead of failing the others.
    fn registration_entries(
        &self,
        now: Timestamp,
    ) -> (Vec<RegistrationEntry>, BTreeMap<PeerId, (Refusal, Epoch)>) {
        let me = self.beacon.me();
        let mut entries = Vec::new();
        let mut trouble = BTreeMap::new();
        for peer in self.store.paired_ids() {
            let epoch = self.store.epoch(&peer);
            match self.store.rendezvous(&peer, &me, now) {
                Ok(Some(rendezvous)) => {
                    entries.push(RegistrationEntry {
                        handle: rendezvous.own[0],
                        key: rendezvous.keys[0],
                        peer: Some(peer),
                        epoch: Some(epoch.clone()),
                    });
                    entries.push(RegistrationEntry {
                        handle: rendezvous.own_tunnel[0],
                        key: rendezvous.keys[0],
                        peer: Some(peer),
                        epoch: Some(epoch),
                    });
                }
                Ok(None) => {}
                Err(error) => {
                    if !epoch.stale() {
                        trouble.insert(peer, (Refusal::from(error), epoch));
                    }
                }
            }
        }
        let unix = now.unix_seconds();
        entries.extend(self.update_invites(now, |invites| {
            let waiting = invites
                .waiting
                .as_ref()
                .map(|entry| entry.secret.as_bytes());
            let claimed: Vec<_> = invites.claimed.iter().map(Secret::as_bytes).collect();
            let joining: Vec<_> = invites.joining.keys().map(Secret::as_bytes).collect();
            let mut entries = Vec::new();
            for secret in waiting.into_iter().chain(claimed) {
                entries.push(RegistrationEntry {
                    handle: rendezvous::invitation_handles(secret, unix)[0],
                    key: *rendezvous::invitation_key(secret),
                    peer: None,
                    epoch: None,
                });
            }
            for secret in joining {
                entries.push(RegistrationEntry {
                    handle: rendezvous::invitation_reply_handles(secret, &me, unix)[0],
                    key: *rendezvous::invitation_key(secret),
                    peer: None,
                    epoch: None,
                });
            }
            entries
        }));
        (entries, trouble)
    }

    /// Registers the handle set on `session`: every current handle for a refresh, or only the ones
    /// this session has not stored yet after a change. Registrations run concurrently, but a beacon
    /// connection admits 16 bidirectional streams at a time, so a full refresh of many pairs goes
    /// in successive waves (about eight pairs' two handles per wave) and the rest wait for stream
    /// credit rather than failing; one pair's failure is kept for that pair and does not stop the
    /// others. A closed session is the caller's failed dial.
    async fn register_handles(
        &self,
        session: &Session,
        token: u64,
        now: Timestamp,
        refresh: bool,
    ) -> Result<RegistrationRound, BeaconError> {
        let (entries, rendezvous_trouble) = self.registration_entries(now);
        let entries: Vec<RegistrationEntry> = entries
            .into_iter()
            .filter(|entry| entry.epoch.as_ref().is_none_or(|epoch| !epoch.stale()))
            .collect();
        let current: HashSet<Handle> = entries.iter().map(|entry| entry.handle).collect();
        let already: HashSet<Handle> = if refresh {
            HashSet::new()
        } else {
            let held = self.attempt();
            let Some(attempt) = held.as_ref().filter(|attempt| attempt.token == token) else {
                return Ok(RegistrationRound {
                    lifetime: None,
                    failed: false,
                    retry_after: None,
                    stored: false,
                });
            };
            attempt.registered.clone()
        };
        let selected: Vec<&RegistrationEntry> = entries
            .iter()
            .filter(|entry| !already.contains(&entry.handle))
            .collect();
        let attempts: Vec<_> = selected
            .iter()
            .map(|entry| {
                Box::pin(async move {
                    match entry.epoch.as_ref() {
                        Some(epoch) => session.register(entry.handle, &entry.key, epoch).await,
                        None => session.register_open(entry.handle, &entry.key).await,
                    }
                })
            })
            .collect();
        let outcomes = traverse::join_all(attempts).await;
        let mut lifetime: Option<Duration> = None;
        let mut retry_after: Option<Duration> = None;
        let mut successes: Vec<(Handle, Option<PeerId>)> = Vec::new();
        let mut failures: Vec<(Handle, Option<PeerId>, Option<Epoch>, BeaconError)> = Vec::new();
        for (entry, outcome) in selected.iter().zip(outcomes) {
            if entry.epoch.as_ref().is_some_and(Epoch::stale) {
                continue;
            }
            match outcome {
                Ok(answered) => {
                    lifetime = Some(lifetime.map_or(answered, |current| current.min(answered)));
                    successes.push((entry.handle, entry.peer));
                }
                Err(error) => {
                    if session.is_closed() {
                        return Err(error);
                    }
                    retry_after = slow_retry(&error, retry_after);
                    failures.push((entry.handle, entry.peer, entry.epoch.clone(), error));
                }
            }
        }
        let (updated, stored_nothing) = {
            let mut held = self.attempt();
            match held.as_mut().filter(|attempt| attempt.token == token) {
                Some(attempt) => {
                    attempt.registered.retain(|handle| current.contains(handle));
                    for (handle, _) in &successes {
                        attempt.registered.insert(*handle);
                    }
                    for (handle, _, _, _) in &failures {
                        attempt.registered.remove(handle);
                    }
                    (true, attempt.registered.is_empty())
                }
                None => (false, true),
            }
        };
        let stored = updated && (entries.is_empty() || !stored_nothing);
        let failed = !failures.is_empty();
        self.apply_registration_trouble(&entries, rendezvous_trouble, failures);
        if updated {
            self.registered_changed.open();
        }
        // A failed invitation or reply handle fails the round, not the session: the round is
        // retried at MIN_REFRESH (or the wait a slow refusal asked for, whichever is longer) while
        // the session and its pair registrations stay.
        Ok(RegistrationRound {
            lifetime,
            failed,
            retry_after,
            stored,
        })
    }

    /// Fold one registration round's per-peer trouble, skipping any peer a forget overtook.
    fn apply_registration_trouble(
        &self,
        entries: &[RegistrationEntry],
        rendezvous_trouble: BTreeMap<PeerId, (Refusal, Epoch)>,
        failures: Vec<(Handle, Option<PeerId>, Option<Epoch>, BeaconError)>,
    ) {
        let mut trouble = self
            .peer_trouble
            .lock()
            .expect("the peer trouble is not poisoned");
        trouble.retain(|peer, _| {
            entries
                .iter()
                .any(|entry| entry.peer.as_ref() == Some(peer))
                || rendezvous_trouble.contains_key(peer)
        });
        for entry in entries {
            if let Some(peer) = entry.peer {
                trouble.remove(&peer);
            }
        }
        for (peer, (refusal, epoch)) in rendezvous_trouble {
            if !epoch.stale() {
                trouble.insert(peer, refusal);
            }
        }
        for (_, peer, epoch, error) in failures {
            if let Some(peer) = peer
                && epoch.as_ref().is_some_and(|epoch| !epoch.stale())
            {
                trouble.insert(peer, Refusal::from(error));
            }
        }
    }

    fn coord(&self) -> MutexGuard<'_, HashMap<PeerId, Coordinated>> {
        self.coord
            .lock()
            .expect("the coordination store is not poisoned")
    }

    /// A sender with a trusted record is a known peer; every other key is a stranger. The record is
    /// read outside the rate lock so no storage I/O happens under it.
    fn admit_push(&self, now: Instant, epoch: &Epoch) -> Option<bool> {
        let from = *epoch.peer();
        let known = self.store.trusted(&from);
        let mut rate = self
            .push_rate
            .lock()
            .expect("the push rate is not poisoned");
        epoch
            .apply(|| {
                if known {
                    rate.known.take(from, now)
                } else {
                    rate.strangers.admit(from, now)
                }
            })
            .ok()?
            .then_some(known)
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
        self.registered_changed.open();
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
        self.registered_changed.open();
    }

    fn halt(&self) {
        let mut held = self.attempt();
        if let Some(mut stopped) = held.take() {
            stopped.close(b"this machine's presence was stopped");
        }
        drop(held);
        self.changed.open();
        self.registered_changed.open();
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
        self.registered_changed.open();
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

    /// Whether any handle of `window` was successfully registered on the live session. A closed
    /// session or a superseded attempt registers nothing.
    fn is_registered(&self, window: &[Handle; rendezvous::HANDLE_WINDOW]) -> bool {
        let held = self.attempt();
        let Some(attempt) = held.as_ref() else {
            return false;
        };
        if attempt.live.as_ref().is_none_or(Session::is_closed) {
            return false;
        }
        window
            .iter()
            .any(|handle| attempt.registered.contains(handle))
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
        attempt.registered.clear();
        attempt.observed = None;
        drop(held);
        self.changed.open();
        self.registered_changed.open();
        true
    }

    /// An open connection the presence no longer holds is one the beacon still counts as this
    /// machine's registration, so a peer would be told it is reachable on a connection nobody
    /// reads. `why` travels to the beacon as the close's reason.
    fn close(&self, token: u64, why: &'static [u8]) {
        if self.with_attempt(token, |attempt| attempt.close(why)) {
            self.registered_changed.open();
        }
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
        let epoch = self.store.epoch(&from);
        // An unknown payload is dropped before it can spend the sender's push budget.
        let Some(payload) = traverse::classify(introduction.payload()) else {
            return;
        };
        let Some(known) = self.admit_push(now, &epoch) else {
            return;
        };
        match payload {
            traverse::Payload::Coordination(candidates) => {
                self.store_coordination(candidates, known, now, &epoch);
            }
            traverse::Payload::Ceremony { opens } => {
                let held = Held {
                    introduction,
                    at: now,
                    known,
                    epoch,
                };
                self.deliver(from, held, opens);
            }
        }
    }

    /// The generation is taken under the coordination lock before the entry is written, so writers
    /// cannot insert generations out of order and a waiter that read the old one sees the new
    /// entry. A stranger's entry lives in its own bounded pool and never evicts a known peer's.
    fn store_coordination(&self, candidates: Candidates, known: bool, at: Instant, epoch: &Epoch) {
        let from = *epoch.peer();
        let mut coord = self.coord();
        let changed = epoch.apply(|| {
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
        });
        drop(coord);
        if changed.is_err() {
            return;
        }
        self.coord_changed.open();
    }

    fn deliver(&self, from: PeerId, held: Held, opens: bool) {
        let wakers = {
            let mut mail = self.mail();
            if held.epoch.apply(|| ()).is_err() {
                return;
            }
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

    fn poll_next_held(&self, flights: &Flights, context: &mut Context<'_>) -> Poll<Option<Held>> {
        let now = self.runtime().now();
        let mut mail = self.mail();
        let (peer, id) = match flights.wait {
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
                    return Poll::Ready(Some(held));
                }
                mail.any_openings.insert(id, context.waker().clone());
                return Poll::Pending;
            }
            Wait::Peer { peer, slot } => (peer, slot),
        };
        let Some(slot) = mail.slot(peer, id) else {
            return Poll::Ready(None);
        };
        // A flight whose sender has given up is dropped and the wait goes on.
        while let Some(held) = slot.flights.pop_front() {
            if held.fresh(now) {
                return Poll::Ready(Some(held));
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
            if held.epoch.stale() {
                return;
            }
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
    let mut lifetime = MAX_REGISTRATION_LIFETIME;
    // A fresh session registers every handle; a change registers only the new ones; the refresh
    // timer renews them all before the beacon's TTL. An incremental round keeps the refresh
    // deadline instead of pushing it out.
    let mut refresh_at: Option<Instant> = None;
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
            refresh_at = None;
            session
        };
        let seen = inner.handles_changed.generation();
        let now = inner.moment.now();
        let refresh = refresh_at.is_none();
        match inner.register_handles(&session, token, now, refresh).await {
            Ok(round) => {
                if let Some(answered) = round.lifetime {
                    lifetime = lifetime.min(answered);
                }
                let lifetime = lifetime.min(MAX_REGISTRATION_LIFETIME);
                // An attempt superseded during the round-trip wins.
                if round.stored {
                    if !inner.set(token, Status::Registered) {
                        continue;
                    }
                    if let Ok(address) = session.observed_address().await {
                        inner.set_observed(token, address);
                    }
                } else if inner.moved(token) {
                    continue;
                }
                let finished_at = inner.runtime().now();
                if refresh {
                    refresh_at = Some(finished_at + (lifetime / 3).max(MIN_REFRESH));
                }
                let refresh_due = refresh_at.expect("a full refresh sets its deadline");
                // A slow refusal's wait is honored in full, even past the refresh deadline: that
                // round is retried once the beacon allows it, then refreshes all handles.
                let next_due = if round.failed {
                    match round.retry_after {
                        Some(wait) => finished_at + wait.max(MIN_REFRESH),
                        None => (finished_at + MIN_REFRESH).min(refresh_due),
                    }
                } else {
                    refresh_due
                };
                // A session that closes before its next refresh is due is a failed presence
                // attempt: it advances the backoff, so a beacon that accepts a registration and
                // closes at once cannot drive a loop. A deliberate renew or stop moves the token,
                // and that close is not a failure.
                let wait = next_due.saturating_duration_since(finished_at);
                let runtime = inner.runtime();
                let closed = timeout(&*runtime, wait, session.closed());
                let changed = inner.handles_changed.wait_past(seen);
                match traverse::race2(closed, changed).await {
                    traverse::Either::Second(()) => {}
                    traverse::Either::First(Some(())) => {
                        if inner.moved(token) {
                            continue;
                        }
                        inner.close(token, b"the beacon closed the session before its refresh");
                        let error = BeaconError::Transport(
                            "the beacon closed the session before its next refresh was due"
                                .to_owned(),
                        );
                        inner.failed_dial(&mut dials, &error, token).await;
                    }
                    traverse::Either::First(None) => {
                        if inner.runtime().now() >= refresh_due {
                            refresh_at = None;
                            dials = 0;
                        }
                    }
                }
            }
            Err(error) => {
                // The session is what failed, not the beacon's memory of it; the current attempt
                // owns the live one.
                inner.close(token, b"this machine's registration failed on this session");
                refresh_at = None;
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
    /// One with no room is `Full`, everything else `Unreachable`.
    async fn failed_dial(&self, dials: &mut u32, error: &BeaconError, token: u64) {
        let next = dials.saturating_add(1).min(RECOVERY_DIALS);
        let wait = after(next, recheck(&self.beacon.me()));
        let retry_at = self.runtime().now() + wait;
        let state = match error {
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
