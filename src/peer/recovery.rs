//! The one retry policy for a pair: episodes of dials, doubling gaps, and the state a caller reads.
//! An episode dials at once, then doubles from `RECOVERY_FIRST_GAP` for at most `RECOVERY_DIALS`
//! dials, then dials once a `RECOVERY_RECHECK` — a peer that keeps refusing is never dialled at
//! handshake rate. A connection that carried nothing is paced on the same growing gap and spends no
//! dial; a beacon status (`Carried`) spends none either; trust and nowhere-to-dial are stops. A
//! connection a trust stop closed is not judged a failed dial: restoring trust starts a fresh
//! episode with no strike from that close.

use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::identity::{Fingerprint, PeerId};
use crate::peer::binding::version_disagreement;
use crate::peer::connect::TRUST_POLL;
use crate::peer::record::Untrusted;

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectFailure {
    BeaconUnreachable {
        peer: Fingerprint,
        cause: String,
    },
    /// The version byte is read before any frame, so the connection is not kept; a direct address
    /// that answered so is forgotten like one that answered with another key.
    Version {
        peer: Fingerprint,
        spoken: u8,
        theirs: u8,
    },
    /// A fact about the service and not the pair: the dial is retried because the beacon can be
    /// upgraded.
    BeaconVersion {
        peer: Fingerprint,
        spoken: u8,
        theirs: u8,
    },
    /// A person's act is a beacon on a machine with more memory.
    BeaconFull {
        peer: Fingerprint,
        cause: String,
    },
    /// `candidates` is every address the dial failed at, in the order it tried them, without
    /// repeats.
    NoDirectPath {
        peer: Fingerprint,
        candidates: Vec<SocketAddr>,
        cause: String,
    },
    /// The address is dropped from the record when this answer is made; a fresh statement is
    /// retried.
    WrongPeer {
        peer: Fingerprint,
        presented: Fingerprint,
        address: SocketAddr,
    },
    NotTrusted {
        peer: Fingerprint,
        cause: NotTrustedCause,
    },
    /// Nothing is decided about the peer: no dial is counted against it and a live connection
    /// stands.
    Deferred {
        peer: Fingerprint,
        detail: String,
    },
    /// A connection the peer closed at once, inside `KEEPER_SETTLE` and not by a timeout, and one
    /// this machine closed itself, spend a dial; a timeout and one that outlived the window spend
    /// none.
    Ended {
        peer: Fingerprint,
        address: SocketAddr,
        cause: String,
    },
    /// The same pacing as `Ended`, with no address to name, because a tunnel has none a product may
    /// act on.
    TunnelEnded {
        peer: Fingerprint,
        cause: String,
    },
    /// The one answer a dial reaches after every direct address failed and a usable beacon refused.
    TunnelRefused {
        peer: Fingerprint,
        reason: crate::peer::refusal::TunnelReason,
    },
    /// A status and not a failed dial: it spends no dial of the episode and is never recorded as
    /// what the pair last met.
    Carried,
    /// Configuration, not a network state that can pass: a person configures a beacon or pairs
    /// again.
    Nowhere {
        peer: Fingerprint,
    },
}

/// The one sentence for a pair the beacon already carries, so the places that word it cannot drift
/// apart.
pub(crate) const CARRIED: &str = "the beacon already carries this pair, so this request had nothing to pair with; the pair's own tunnel is live or being made";

/// The one sentence for a pair with nowhere to dial, so the places that word it cannot drift apart.
pub(crate) const NOWHERE: &str = "no beacon is configured and no address is remembered";

impl fmt::Display for ConnectFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BeaconUnreachable { peer, cause } => {
                // The prefix claims nothing the cause has not: naming the beacon would assert one
                // the first case rules out.
                write!(f, "could not reach {peer}: {cause}")
            }
            Self::Version {
                peer,
                spoken,
                theirs,
            } => {
                write!(f, "a connection that answered with {peer}'s key speaks ")?;
                version_disagreement(f, *spoken, *theirs)
            }
            Self::BeaconVersion {
                peer,
                spoken,
                theirs,
            } => {
                write!(f, "the beacon a dial for {peer} reached speaks ")?;
                crate::beacon::version_disagreement(f, *spoken, *theirs)
            }
            Self::BeaconFull { peer, cause } => {
                write!(f, "the beacon has no room for a dial for {peer}: {cause}")
            }
            Self::NoDirectPath {
                peer,
                candidates,
                cause,
            } => {
                // The set is a list and not a count: a reader acts on which addresses were tried.
                if candidates.is_empty() {
                    return write!(f, "no direct path to {peer}: {cause}");
                }
                let tried = candidates
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                write!(f, "no direct path to {peer} at {tried}: {cause}")
            }
            Self::WrongPeer {
                peer,
                presented,
                address,
            } => write!(
                f,
                "the address {address} proved {presented}, not {peer}: something other than the \
                 peer is at an address this machine was told is the peer's"
            ),
            Self::NotTrusted { peer, cause } => {
                write!(f, "{peer} is not trusted: {cause}")
            }
            Self::Deferred { peer, detail } => write!(
                f,
                "this machine could not read {peer}'s record this instant — {detail}; \
                 nothing is decided about the peer, and the pair is not refused"
            ),
            Self::Nowhere { peer } => write!(f, "there is nowhere to dial {peer}: {NOWHERE}"),
            Self::Ended {
                peer,
                address,
                cause,
            } => write!(
                f,
                "the connection to {peer} at {address} ended before the pair used it: {cause}; \
                 the pair is not refused, and it is dialled again after a growing wait"
            ),
            Self::TunnelEnded { peer, cause } => write!(
                f,
                "the connection to {peer} through the beacon ended: {cause}; the pair is not \
                 refused, and it is dialled again"
            ),
            Self::TunnelRefused { peer, reason } => {
                write!(f, "the tunnel to {peer} did not come up: {reason}")
            }
            Self::Carried => f.write_str(CARRIED),
        }
    }
}

impl std::error::Error for ConnectFailure {}

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotTrustedCause {
    NoRecord,
    Closed,
    Withdrawn,
    /// A decision: nothing is trusted on a file nobody could read, and the pair is stopped.
    Unreadable {
        detail: String,
    },
}

impl fmt::Display for NotTrustedCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoRecord => f.write_str("no record says a person paired this machine with it"),
            Self::Closed => {
                f.write_str("the pair is closed on this machine until a person clears it")
            }
            Self::Withdrawn => f.write_str("a person withdrew this machine's trust in it"),
            Self::Unreadable { detail } => write!(f, "its record cannot be read — {detail}"),
        }
    }
}

impl std::error::Error for NotTrustedCause {}

impl From<Untrusted> for NotTrustedCause {
    fn from(untrusted: Untrusted) -> Self {
        match untrusted {
            Untrusted::Withdrawn(_) => Self::Withdrawn,
            Untrusted::Closed(_) => Self::Closed,
            Untrusted::NotPaired(_) => Self::NoRecord,
        }
    }
}

/// Each later gap in the same episode doubles — 1, 2, 4, 8 and 16 seconds — and the wait after the
/// episode's last dial is the slow re-check.
pub const RECOVERY_FIRST_GAP: Duration = Duration::from_secs(1);

pub const RECOVERY_DIALS: u32 = 6;

/// A minute is short enough that a machine that came back is noticed without a person and long
/// enough that a peer that is gone costs one dial a minute rather than a stream of them.
pub const RECOVERY_RECHECK: Duration = Duration::from_secs(60);

/// Never added to a wait: a machine re-checks a little earlier than the nominal moment, never
/// later, so `RECOVERY_RECHECK` stays the bound a product may show.
const RECHECK_SPREAD: Duration = Duration::from_secs(5);

/// The share is a pure function of the key — no ambient randomness — and the same machine always
/// takes the same share off.
pub(crate) fn recheck(me: &PeerId) -> Duration {
    let key = me.as_bytes();
    let share = u64::from(u32::from_be_bytes([key[0], key[1], key[2], key[3]]));
    RECOVERY_RECHECK.saturating_sub(Duration::from_micros(share % RECHECK_SPREAD_MICROS))
}

const RECHECK_SPREAD_MICROS: u64 =
    RECHECK_SPREAD.as_secs() * 1_000_000 + RECHECK_SPREAD.subsec_micros() as u64;

/// One keeper round, so the wait a caller takes after a fault is exactly the moment the policy
/// named.
const DEFERRED_GAP: Duration = TRUST_POLL;

/// One place, because the pair's recovery and this machine's registration use the same policy.
pub(crate) fn after(dial: u32, recheck: Duration) -> Duration {
    if dial >= RECOVERY_DIALS {
        recheck
    } else {
        gap(dial)
    }
}

/// `dial` counts from one and is below the episode's cap here, so the shift is at most
/// `RECOVERY_DIALS` - 2.
fn gap(dial: u32) -> Duration {
    RECOVERY_FIRST_GAP.saturating_mul(1u32 << dial.saturating_sub(1))
}

/// `Connected` is the one state the policy never stores: the manager answers it from the connection
/// it holds. The moments are the injected runtime's, never a wall clock.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Recovery {
    /// A dial that reached the peer leaves this state as it was: nothing will re-dial the pair.
    Unwatched,
    Connected,
    /// Stored while a dial runs and while its connection is judged in the `KEEPER_SETTLE` window;
    /// one that ended inside it having carried nothing, and not by a timeout, is that dial failed.
    Dialling {
        /// A dial of a live episode counts itself, so the number is one more than the wait it
        /// followed; a used-up episode's re-check reports `RECOVERY_DIALS`.
        dial: u32,
        /// Kept while this dial runs so that a status answering it leaves the reason the pair
        /// already had as it was.
        last: Option<ConnectFailure>,
    },
    /// The episode's own gap after a dial that produced no connection, or the growing stall gap
    /// after a connection the pair did not use: the count belongs to the episode.
    Waiting {
        until: Instant,
        /// A connection the pair held and never used does not add one, neither does a local fault
        /// that deferred a dial, and neither does a status the beacon answered.
        dial: u32,
        /// Not always what earned this wait: a status earns the wait without becoming the reason.
        /// An arrival is not a dial, so its answer is `PeerState::last`.
        last: Option<ConnectFailure>,
    },
    /// The re-check is one dial of a used-up episode, so it stays `Exhausted` and a stall of it
    /// keeps the pair used up.
    Exhausted {
        until: Instant,
        dials: u32,
        /// `None` once the peer's own connection disproved it, which only a version refusal can be.
        last: Option<ConnectFailure>,
    },
    /// A stop is a decision, not a network state that passes; `ensure` re-opens it once its cause
    /// has gone, and so does a keeper the caller runs again.
    Stopped {
        cause: StopCause,
    },
}

/// A stop is a decision and not a network state that passes, so no timer waits it out; nothing
/// inside the crate restarts a stopped keeper by itself.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StopCause {
    /// A person decides trust, so only a person's restoration re-opens it, which `ensure` notices.
    NotTrusted(NotTrustedCause),
    /// What re-opens it is proof that the peer is somewhere — a dial that reached it, the peer's
    /// own connection, whose source address the record then holds, or a network change that finds
    /// a usable address in the record.
    Nowhere,
}

impl Recovery {
    fn waiting(until: Instant, dial: u32, last: Option<ConnectFailure>) -> Self {
        Self::Waiting { until, dial, last }
    }

    pub(crate) fn due(&self, now: Instant) -> bool {
        match self {
            Self::Unwatched => true,
            Self::Waiting { until, .. } | Self::Exhausted { until, .. } => now >= *until,
            Self::Connected | Self::Dialling { .. } | Self::Stopped { .. } => false,
        }
    }

    /// The check and the mark are one step, so two callers cannot both take the same dial; a
    /// used-up episode is not marked, its wait moving to `now + recheck`.
    pub(crate) fn begin(&mut self, now: Instant, recheck: Duration) -> Option<u32> {
        if !self.due(now) {
            return None;
        }
        match self {
            Self::Exhausted { until, dials, .. } => {
                *until = now + recheck;
                Some(*dials)
            }
            Self::Waiting { dial, last, .. } => {
                let dial = dial.saturating_add(1);
                *self = Self::Dialling {
                    dial,
                    last: last.clone(),
                };
                Some(dial)
            }
            _ => {
                *self = Self::Dialling {
                    dial: 1,
                    last: None,
                };
                Some(1)
            }
        }
    }

    /// Total over every state: a stop stays a stop, and an episode already used up stays used up at
    /// its cap.
    pub(crate) fn failed(&mut self, now: Instant, failure: ConnectFailure, recheck: Duration) {
        // A dial that produced a connection which then died is that dial, not a new one; a
        // connection nobody dialled for is the next.
        let dial = match self {
            Self::Dialling { dial, .. } => *dial,
            Self::Waiting { dial, .. } => dial.saturating_add(1),
            Self::Exhausted { dials, .. } => *dials,
            Self::Unwatched | Self::Connected | Self::Stopped { .. } => return,
        };
        *self = if dial >= RECOVERY_DIALS {
            Self::Exhausted {
                until: now + after(dial, recheck),
                dials: dial,
                last: Some(failure),
            }
        } else {
            Self::waiting(now + after(dial, recheck), dial, Some(failure))
        };
    }

    /// The episode is spent at once. `reached` never changes the episode state: what reopens a
    /// spent one is `restarted`, `wake`, `settled`, `located` or `trust_restored`.
    pub(crate) fn spent(&mut self, now: Instant, failure: ConnectFailure, recheck: Duration) {
        let dials = match self {
            Self::Dialling { .. } | Self::Waiting { .. } => RECOVERY_DIALS,
            Self::Exhausted { dials, .. } => *dials,
            Self::Unwatched | Self::Connected | Self::Stopped { .. } => return,
        };
        *self = Self::Exhausted {
            until: now + recheck,
            dials,
            last: Some(failure),
        };
    }

    /// Give a dial in flight back without counting it, and move the wait to one keeper round.
    /// `failure` is recorded only when no dial remains in the episode.
    fn give_back(&mut self, now: Instant, failure: Option<ConnectFailure>) {
        let Self::Dialling { dial, last } = self else {
            return;
        };
        let dial = dial.saturating_sub(1);
        let last = if dial == 0 {
            failure.or_else(|| last.clone())
        } else {
            last.clone()
        };
        *self = Self::waiting(now + DEFERRED_GAP, dial, last);
    }

    /// The dial is given back, the status is recorded nowhere, and only the wait moves, to one
    /// keeper round.
    pub(crate) fn already_carried(&mut self, now: Instant) {
        self.give_back(now, None);
    }

    /// A peer that went quiet is not a strike: counting it would turn a peer built with a shorter
    /// idle timeout than this machine's into a refusal. The count goes back to what it was before
    /// the dial and never jumps to the cap; the stall axis may delay a dial and never refund one.
    pub(crate) fn stalled(
        &mut self,
        now: Instant,
        stalls: u32,
        failure: ConnectFailure,
        recheck: Duration,
    ) {
        let dial = match self {
            // The dial in flight belongs to a used-up episode: the pair stays used up.
            Self::Exhausted { dials, .. } => {
                *self = Self::Exhausted {
                    until: now + recheck,
                    dials: *dials,
                    last: Some(failure),
                };
                return;
            }
            Self::Dialling { dial, .. } => dial.saturating_sub(1),
            Self::Waiting { dial, .. } => *dial,
            Self::Unwatched | Self::Connected | Self::Stopped { .. } => {
                return;
            }
        };
        *self = Self::waiting(now + after(stalls, recheck), dial, Some(failure));
    }

    /// The dial is deferred, not failed: it does not count against the peer and does not stop the
    /// pair.
    pub(crate) fn deferred(&mut self, now: Instant, failure: ConnectFailure) {
        let soonest = now + DEFERRED_GAP;
        *self = match self {
            Self::Stopped { .. } | Self::Dialling { .. } | Self::Exhausted { .. } => return,
            Self::Unwatched | Self::Connected => Self::waiting(soonest, 0, Some(failure)),
            Self::Waiting { until, dial, last } => {
                // A wait with no dial behind it keeps the gap it already had: a fault never
                // shortens it.
                let last = if *dial == 0 {
                    Some(failure)
                } else {
                    last.clone()
                };
                Self::waiting((*until).max(soonest), *dial, last)
            }
        };
    }

    /// A dial whose adoption read was deferred: the dial is given back, never counted against the
    /// peer, and the next dial waits one round.
    pub(crate) fn deferred_dial(&mut self, now: Instant, failure: ConnectFailure) {
        if matches!(self, Self::Dialling { .. }) {
            self.give_back(now, Some(failure));
        } else {
            self.deferred(now, failure);
        }
    }

    /// A connection nobody dialled for takes the next dial number rather than starting the run
    /// over, so a peer that dials in and drops is bounded like one this machine dials.
    pub(crate) fn adopted(&mut self) {
        match self {
            // A connection nobody dialled for — the peer's own — is the next dial.
            Self::Waiting { dial, last, .. } => {
                let dial = dial.saturating_add(1);
                *self = Self::Dialling {
                    dial,
                    last: last.clone(),
                };
            }
            // A used-up episode stays used up; a stop is a decision an arrival does not overrule.
            Self::Dialling { .. }
            | Self::Exhausted { .. }
            | Self::Stopped { .. }
            | Self::Unwatched
            | Self::Connected => {}
        }
    }

    /// A connection that carried anything and then died is a link failure, so the dial that follows
    /// is not made to wait out a gap it did not earn. `settled` does not clear a stop: `restarted`,
    /// `located` and `trust_restored` are what reopen one.
    pub(crate) fn settled(&mut self, now: Instant) {
        if !matches!(self, Self::Stopped { .. }) {
            *self = Self::waiting(now, 0, None);
        }
    }

    /// Only the reason goes: the episode keeps its count and its pace, because nothing about the
    /// dials changed.
    pub(crate) fn reached(&mut self) {
        let last = match self {
            Self::Dialling { last, .. }
            | Self::Waiting { last, .. }
            | Self::Exhausted { last, .. } => last,
            Self::Unwatched | Self::Connected | Self::Stopped { .. } => return,
        };
        if matches!(last, Some(ConnectFailure::Version { .. })) {
            *last = None;
        }
    }

    /// A new keeper took over from the last one: the stop is cleared and the episode starts over.
    /// The product makes the new keeper by re-spawning the peer runner, which a person's act such
    /// as restoring trust or changing the beacon configuration commonly triggers.
    pub(crate) fn restarted(&mut self, now: Instant) {
        *self = Self::waiting(now, 0, None);
    }

    /// A stopped pair is not woken — trust is a person's business, and a pair with nowhere to dial
    /// has nothing to dial; `trust_restored` and `located` are how a stop whose cause has gone
    /// comes back, the latter on a learned address or a network change that finds one. Neither is
    /// a connected one.
    pub(crate) fn wake(&mut self, now: Instant) {
        match self {
            Self::Unwatched | Self::Connected | Self::Dialling { .. } | Self::Stopped { .. } => {}
            Self::Waiting { .. } | Self::Exhausted { .. } => *self = Self::waiting(now, 0, None),
        }
    }

    /// A hint alone is not proof: a dial through it is what turns the claim into this. Trust is not
    /// affected — an address says where the peer is, not that a person paired with it.
    pub(crate) fn located(&mut self, now: Instant) {
        self.reopen(now, |cause| matches!(cause, StopCause::Nowhere));
    }

    /// A coordination payload re-arms only a waiting episode, never a used-up one.
    pub(crate) fn hurry(&mut self, now: Instant) {
        self.pace(now, false);
    }

    /// The count is kept, because a peer that keeps dropping a connection while the queue or the
    /// transfer waits must not escape the bound by having it re-armed every time.
    pub(crate) fn hurry_exhausted(&mut self, now: Instant) {
        self.pace(now, true);
    }

    fn pace(&mut self, now: Instant, exhausted: bool) {
        match self {
            Self::Waiting { until, .. } => *until = now,
            Self::Exhausted { until, .. } if exhausted => *until = now,
            _ => {}
        }
    }

    /// Only the trust is decided here; `located` is what re-opens a pair that stopped with nowhere
    /// to dial. Restoring trust starts a fresh episode: a connection the trust stop closed was
    /// marked judged and leaves no failed dial behind.
    pub(crate) fn trust_restored(&mut self, now: Instant) {
        self.reopen(now, |cause| matches!(cause, StopCause::NotTrusted(_)));
    }

    fn reopen(&mut self, now: Instant, gone: impl FnOnce(&StopCause) -> bool) {
        if let Self::Stopped { cause } = self
            && gone(cause)
        {
            *self = Self::waiting(now, 0, None);
        }
    }

    /// The last dial's failure, or — when no dial has run — the local fault that deferred the next
    /// one, or the stop's cause; `None` while a dial is in flight.
    pub(crate) fn down(&self, peer: Fingerprint) -> Option<ConnectFailure> {
        match self {
            Self::Waiting { last, .. } | Self::Exhausted { last, .. } => last.clone(),
            Self::Stopped { cause } => Some(cause.clone().failure(peer)),
            Self::Unwatched | Self::Connected | Self::Dialling { .. } => None,
        }
    }

    pub(crate) fn stop(&mut self, cause: StopCause) {
        *self = Self::Stopped { cause };
    }
}

impl fmt::Display for Recovery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unwatched => f.write_str("no keeper is running for this pair"),
            Self::Connected => f.write_str("connected"),
            Self::Dialling { dial, .. } => {
                write!(f, "dialling, dial {dial} of {RECOVERY_DIALS}")
            }
            // What a state is doing, never when its next dial will be: a reason to dial can move
            // the moment, so a sentence about the moment cannot stay true.
            Self::Waiting { dial, last, .. } => {
                if *dial == 0 {
                    f.write_str("waiting to dial")?;
                    match last {
                        Some(last @ ConnectFailure::Deferred { .. }) => {
                            write!(f, ", held up by a local fault: {last}")?;
                        }
                        Some(last) => write!(f, ", the pair already met {last}")?,
                        None => {}
                    }
                } else {
                    write!(
                        f,
                        "waiting to dial again, {dial} of {RECOVERY_DIALS} dials have reached \
                         nothing"
                    )?;
                    if let Some(last) = last {
                        write!(f, ", the last of which met {last}")?;
                    }
                }
                Ok(())
            }
            Self::Exhausted { dials, last, .. } => {
                write!(
                    f,
                    "not connected: {dials} dials have reached nothing, the last of which met ",
                )?;
                match last {
                    Some(last) => write!(f, "{last}")?,
                    None => f.write_str("a fact the pair's own connection disproved")?,
                }
                f.write_str("; the episode is used up")
            }
            Self::Stopped { cause } => write!(f, "stopped: {cause}"),
        }
    }
}

impl fmt::Display for StopCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotTrusted(cause) => write!(f, "this machine does not trust the peer: {cause}"),
            Self::Nowhere => write!(f, "{NOWHERE}, so there is nothing to dial"),
        }
    }
}

impl std::error::Error for StopCause {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotTrusted(cause) => Some(cause),
            Self::Nowhere => None,
        }
    }
}

impl StopCause {
    pub(crate) fn failure(self, peer: Fingerprint) -> ConnectFailure {
        match self {
            Self::NotTrusted(cause) => ConnectFailure::NotTrusted { peer, cause },
            Self::Nowhere => ConnectFailure::Nowhere { peer },
        }
    }
}
