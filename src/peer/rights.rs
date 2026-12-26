//! The decision: may this connection, as this assistant, exercise this capability on this
//! machine now?
//!
//! One order and no other: authenticate, the library's supply check (a capability this machine
//! has no supply for is refused as the floor step's answer before the right is read), right, the
//! floor; a product's supply may then refuse the request it was handed. Only this machine's own
//! person or its own default writes; the record is re-read before every question and every
//! write, and the audit entry is appended before the record changes, under the records' lock.

use std::fmt;
use std::panic::{self, AssertUnwindSafe};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use crate::identity::{Fingerprint, PublicKey};
use crate::peer::access::{Binding, Capability, Issuer, Pair, PersonName, Right, Standing};
use crate::peer::audit::{Act, AuditError, AuditLog, Entry, GrantKind};
use crate::peer::connect::{Connections, ConnectionsLink, RecordFault};
use crate::peer::folder::FolderName;
use crate::peer::held::Projection;
use crate::peer::moment::Moment;
use crate::peer::record::{
    Change, Locked, MAX_DURATION, PeerRecord, RecordError, RecordStore, Timestamp, Untrusted,
};
use crate::peer::store::Locking;
use crate::retry::Retry;

pub use crate::peer::refusal::Step;

pub use crate::peer::refusal::Refusal;

/// Crate-visible only: a consumer cannot name it, and only the rig builds one by hand.
#[cfg_attr(not(feature = "internals"), allow(dead_code))]
pub(crate) mod decision {
    use crate::identity::Fingerprint;
    use crate::peer::access::{Capability, Pair, Right};

    use super::Refusal;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Speaker {
        Authenticated(Fingerprint),
        Unauthenticated,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Question {
        pub speaker: Speaker,
        pub pair: Pair,
        pub capability: Capability,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Decision {
        Allowed { right: Right },
        Refused { refusal: Refusal },
    }

    impl Decision {
        #[must_use]
        pub const fn allowed(&self) -> Option<&Right> {
            match self {
                Self::Allowed { right } => Some(right),
                Self::Refused { .. } => None,
            }
        }
    }
}

pub(crate) use decision::{Decision, Question, Speaker};

/// The sender's side of the decision: not `Decision`, because the floor is not applied here
/// and the answer names the pair a message would travel under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Writing {
    Allowed(Pair),
    Unbound,
    Untrusted,
}

/// Every question is an act except a listing of this machine's catalogue, which gets its own
/// row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Asked {
    Act,
    Listing,
}

/// The receiver's side: the same fixed order and the same record as `decide`, and the
/// capability is the layer's, never the body's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Admission {
    Allowed {
        pair: Pair,
        right: Right,
        since: Option<Timestamp>,
    },
    Unbound,
    Refused(Refusal),
}

/// A closed set: every cause has its own class except `Gone`, which gathers the ones a reader
/// cannot tell apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Recheck {
    Holds,
    Withdrawn { at: Timestamp },
    Ended { at: Timestamp },
    Rebound,
    Gone,
}

/// A re-read that failed still separates a condition the next read may clear from one it will not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecheckOutcome {
    Standing(Recheck),
    Deferred,
    Unauthorised(Retry),
}

impl RecheckOutcome {
    fn classify(result: Result<Recheck, RightsError>) -> Self {
        match result {
            Ok(recheck) => Self::Standing(recheck),
            Err(error) if error.deferrable() => Self::Deferred,
            Err(error) => Self::Unauthorised(error.retry()),
        }
    }
}

/// One record re-read per peer and pair serves every live watch or view of that pair on a tick.
#[derive(Default)]
pub(crate) struct StandingCache {
    checked: Vec<((Fingerprint, Pair), RecheckOutcome)>,
}

impl StandingCache {
    pub(crate) fn standing(
        &mut self,
        peer: &Fingerprint,
        pair: &Pair,
        check: impl FnOnce() -> RecheckOutcome,
    ) -> RecheckOutcome {
        if let Some((_, outcome)) = self
            .checked
            .iter()
            .find(|((checked_peer, checked_pair), _)| checked_peer == peer && checked_pair == pair)
        {
            return *outcome;
        }
        let outcome = check();
        self.checked.push(((*peer, pair.clone()), outcome));
        outcome
    }
}

/// The product supplies it; it can only refuse what a right already gives, and a refusal is
/// not a withdrawal.
pub trait Floor: Send + Sync {
    fn refuses(&self, pair: &Pair, capability: Capability) -> Option<String>;
}

impl<F> Floor for F
where
    F: Fn(&Pair, Capability) -> Option<String> + Send + Sync,
{
    fn refuses(&self, pair: &Pair, capability: Capability) -> Option<String> {
        self(pair, capability)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoFloor;

impl Floor for NoFloor {
    fn refuses(&self, _pair: &Pair, _capability: Capability) -> Option<String> {
        None
    }
}

/// One flag per capability a product's supplies serve: a capability with no supply behind it is
/// refused as unsupplied before any right is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "one flag per capability a product supplies: the decision reads each on its own"
)]
pub(crate) struct Supplies {
    pub(crate) write: bool,
    pub(crate) take_files: bool,
    pub(crate) put_files: bool,
    pub(crate) see_screen: bool,
    pub(crate) work: bool,
}

impl Supplies {
    // Only the internals constructor reads `ALL`; the crate builds supplies field by field.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) const ALL: Self = Self {
        write: true,
        take_files: true,
        put_files: true,
        see_screen: true,
        work: true,
    };

    pub(crate) const NONE: Self = Self {
        write: false,
        take_files: false,
        put_files: false,
        see_screen: false,
        work: false,
    };

    #[must_use]
    pub(crate) const fn serves(self, capability: Capability) -> bool {
        match capability {
            Capability::WRITE => self.write,
            Capability::TAKE_FILES => self.take_files,
            Capability::PUT_FILES => self.put_files,
            Capability::SEE_SCREEN => self.see_screen,
            Capability::WORK => self.work,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Restored {
    pub default: DefaultAct,
    /// The lock is a separate person act, so a return does not clear it; an unfinished attempt
    /// is not reported, because it stops a ceremony and never a right.
    pub closed: Option<Closed>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DefaultAct {
    Held(Right),
    Stopped,
    Spent,
    Unserved,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Closed {
    pub failures: u8,
    pub max_failures: u8,
}

/// Cheap to clone: the record and the log are handles, built from one storage root and never
/// checked against each other.
#[derive(Clone)]
pub struct Rights {
    records: RecordStore,
    audit: AuditLog,
    supplies: Supplies,
    moment: Arc<dyn Moment>,
    /// The act lock: one act — a check and the writes it leads to — at a time for one `Rights`
    /// and its clones. Two `Rights` built separately do not share it; the record's own write
    /// guard keeps their writes from being lost.
    acts: Arc<Mutex<()>>,
    /// The per-peer change signals every layer's `Rights` over the same store shares.
    changes: Arc<crate::peer::held::Changes>,
    /// The machine's connections, once a machine is built over this handle: every record read is
    /// paced by the pair's recovery policy. A handle built without a machine reads directly.
    connections: ConnectionsLink,
}

impl Rights {
    #[must_use]
    pub(crate) fn new(
        records: RecordStore,
        audit: AuditLog,
        supplies: Supplies,
        moment: Arc<dyn Moment>,
    ) -> Self {
        let changes = records.changes();
        Self {
            records,
            audit,
            supplies,
            moment,
            acts: Arc::new(Mutex::new(())),
            changes,
            connections: ConnectionsLink::default(),
        }
    }

    /// Point this handle at the machine's connections, so every record read it makes is paced by
    /// the pair's recovery policy.
    pub(crate) fn attach_connections(&self, connections: &Arc<Connections>) {
        self.connections.attach(connections);
    }

    /// The peer runner wakes on this when a right of `peer` changed and the projection must be
    /// pushed.
    pub(crate) fn changes(&self) -> Arc<crate::peer::held::Changes> {
        Arc::clone(&self.changes)
    }

    /// Record that this peer's granted set changed, so a live connection pushes the new
    /// projection. A change made through any layer's `Rights` wakes the same signal.
    pub(crate) fn mark_changed(&self, peer: &Fingerprint) {
        self.changes.mark(peer);
    }

    /// Wake the peer runner only when the pair's granted set changed between the two snapshots.
    fn mark_if_changed(
        &self,
        peer: &Fingerprint,
        before: Option<Projection>,
        after: Option<Projection>,
    ) {
        let changed = match (before, after) {
            (None, None) => false,
            (Some(before), Some(after)) => !before.same_grants_as(&after),
            _ => true,
        };
        if changed {
            self.mark_changed(peer);
        }
    }

    /// What this machine grants `peer` under the pair the connection serves, as the granting
    /// machine sees it now; `None` when there is no trusted, paired record, and empty when the
    /// trust is withdrawn.
    pub(crate) fn projection(&self, peer: &Fingerprint) -> Option<Projection> {
        let record = self.reread(peer).ok()??;
        crate::peer::held::Projection::of(&record, &self.records.limits(), self.moment.now())
    }

    fn acts(&self) -> MutexGuard<'_, ()> {
        self.acts.lock().expect("the act lock is not poisoned")
    }

    /// A refusal is appended to the log before it is returned; an allowance is not, because it
    /// changes nothing. A question naming a pair the binding does not is refused at the right
    /// step.
    // The rig drives one decision; a product asks no question of its own.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn decide(
        &self,
        question: &Question,
        floor: &dyn Floor,
        now: Timestamp,
    ) -> Result<Decision, RightsError> {
        self.decide_asked(question, floor, now, Asked::Act, None)
    }

    /// The peer's record, asked of the machine's one paced read: a failed read is folded into the
    /// pair's recovery episode, so the file is not read again until the policy's wait is over, and
    /// a read inside that wait answers the fault on file without touching the file.
    pub(crate) fn reread(&self, peer: &Fingerprint) -> Result<Option<PeerRecord>, RightsError> {
        let Some(connections) = self.connections.get() else {
            return Ok(self.records.reread(peer)?);
        };
        match connections.record(peer) {
            Ok(record) => Ok(record),
            Err(RecordFault::Deferred(failure)) => Err(RightsError::Paced(
                crate::peer::refusal::from_connect(failure),
            )),
            Err(RecordFault::Unusable(error)) => Err(RightsError::Record(error)),
        }
    }

    /// Whether the peer's record vouches for the pair, from the same paced read: `None` when it
    /// does, the refusal when it does not.
    pub(crate) fn untrusted(&self, peer: &Fingerprint) -> Result<Option<Untrusted>, RightsError> {
        let record = self.reread(peer)?;
        Ok(self.records.verdict(peer, record))
    }

    /// The sender's question, answered from one fresh read: the record must be trusted and name
    /// a pair. A row is an inbound grant, never a permission this machine needs in order to
    /// speak.
    pub(crate) fn writing(&self, peer: &Fingerprint) -> Result<Writing, RightsError> {
        let Some(record) = self.reread(peer)? else {
            return Ok(Writing::Untrusted);
        };
        if !record.trusted(&self.records.limits()) {
            return Ok(Writing::Untrusted);
        }
        let Some(pair) = record.pair() else {
            return Ok(Writing::Unbound);
        };
        Ok(Writing::Allowed(pair))
    }

    /// A peer with no record at all is `Refusal::NotPaired`, unless an in-memory failure count
    /// closed it, which is `Refusal::Closed`.
    pub(crate) fn may_take_message(
        &self,
        peer: &Fingerprint,
        floor: &dyn Floor,
        now: Timestamp,
    ) -> Result<Admission, RightsError> {
        self.admission(peer, Capability::WRITE, floor, now, Asked::Act, None)
    }

    /// The capability is fixed here and never comes from the action's body or its kind.
    pub(crate) fn may_run_action(
        &self,
        peer: &Fingerprint,
        floor: &dyn Floor,
        now: Timestamp,
    ) -> Result<Admission, RightsError> {
        self.admission(peer, Capability::WORK, floor, now, Asked::Act, None)
    }

    /// Listing and invoking are both covered by "work on me", so being paired is not enough to
    /// see the catalogue.
    pub(crate) fn may_list_tools(
        &self,
        peer: &Fingerprint,
        floor: &dyn Floor,
        now: Timestamp,
    ) -> Result<Admission, RightsError> {
        self.admission(peer, Capability::WORK, floor, now, Asked::Listing, None)
    }

    /// Never the default, so a pair that holds only the default learns nothing about what this
    /// machine holds. Asked once, when a transfer or folder write is authorised: a right withdrawn
    /// while it runs ends the next one, not this one. The folder is named only by the folder layer,
    /// so a refusal row carries it; a transfer names none.
    pub(crate) fn may_put_file(
        &self,
        peer: &Fingerprint,
        floor: &dyn Floor,
        now: Timestamp,
        folder: Option<&FolderName>,
    ) -> Result<Admission, RightsError> {
        self.admission(peer, Capability::PUT_FILES, floor, now, Asked::Act, folder)
    }

    /// The capability is fixed here and never comes from the view's request.
    pub(crate) fn may_show_screen(
        &self,
        peer: &Fingerprint,
        floor: &dyn Floor,
        now: Timestamp,
    ) -> Result<Admission, RightsError> {
        self.admission(peer, Capability::SEE_SCREEN, floor, now, Asked::Act, None)
    }

    /// A byte stream is opened under the capability its product names; nothing else decides it.
    pub(crate) fn may_open_stream(
        &self,
        peer: &Fingerprint,
        capability: Capability,
        floor: &dyn Floor,
        now: Timestamp,
    ) -> Result<Admission, RightsError> {
        self.admission(peer, capability, floor, now, Asked::Act, None)
    }

    /// Listing, reading, fetching and watching a peer's folder are all "take files from me". The
    /// folder is named so a refusal row carries it; a folder-name listing names none.
    pub(crate) fn may_take_files(
        &self,
        peer: &Fingerprint,
        floor: &dyn Floor,
        now: Timestamp,
        folder: Option<&FolderName>,
    ) -> Result<Admission, RightsError> {
        self.admission(peer, Capability::TAKE_FILES, floor, now, Asked::Act, folder)
    }

    /// A watch is live, so it re-reads the right that allows it as a view does.
    pub(crate) fn folder_standing(
        &self,
        peer: &Fingerprint,
        pair: &Pair,
        now: Timestamp,
    ) -> RecheckOutcome {
        RecheckOutcome::classify(self.recheck(peer, pair, Capability::TAKE_FILES, now))
    }

    /// The screen layer asks this on its shared `TRUST_POLL` cadence, because a view is a live
    /// picture of a person's screen and the right that allows it must stop it. The decision asks
    /// it after the floor, so a change that landed meanwhile wins.
    pub(crate) fn recheck(
        &self,
        peer: &Fingerprint,
        pair: &Pair,
        capability: Capability,
        now: Timestamp,
    ) -> Result<Recheck, RightsError> {
        let Some(record) = self.reread(peer)? else {
            return Ok(Recheck::Gone);
        };
        if record.untrusted(&self.records.limits()).is_some() {
            return Ok(Recheck::Gone);
        }
        let current = record.pair();
        match current {
            Some(current) if current == *pair => {}
            Some(_) => return Ok(Recheck::Rebound),
            None => return Ok(Recheck::Gone),
        }
        let Some(right) = record.right(pair, capability) else {
            return Ok(Recheck::Gone);
        };
        Ok(match right.standing(now) {
            Standing::Live => Recheck::Holds,
            Standing::Withdrawn(at) => Recheck::Withdrawn { at },
            Standing::Ended(at) => Recheck::Ended { at },
        })
    }

    pub(crate) fn screen_standing(
        &self,
        peer: &Fingerprint,
        pair: &Pair,
        now: Timestamp,
    ) -> RecheckOutcome {
        RecheckOutcome::classify(self.recheck(peer, pair, Capability::SEE_SCREEN, now))
    }

    /// Only a pair nothing has named is `Admission::Unbound`.
    fn admission(
        &self,
        peer: &Fingerprint,
        capability: Capability,
        floor: &dyn Floor,
        now: Timestamp,
        asked: Asked,
        folder: Option<&FolderName>,
    ) -> Result<Admission, RightsError> {
        let Some(record) = self.reread(peer)? else {
            return Ok(Admission::Refused(self.records.absent(peer).into()));
        };
        let pair = record.pair();
        let since = record.last_withdrawn_at();
        let Some(pair) = pair else {
            return Ok(Admission::Unbound);
        };
        match self.decide_asked(
            &Question {
                speaker: Speaker::Authenticated(*peer),
                pair: pair.clone(),
                capability,
            },
            floor,
            now,
            asked,
            folder,
        )? {
            Decision::Allowed { right } => Ok(Admission::Allowed { pair, right, since }),
            Decision::Refused { refusal } => Ok(Admission::Refused(refusal)),
        }
    }

    fn decide_asked(
        &self,
        question: &Question,
        floor: &dyn Floor,
        now: Timestamp,
        asked: Asked,
        folder: Option<&FolderName>,
    ) -> Result<Decision, RightsError> {
        let acts = self.acts();
        let pair = &question.pair;
        let capability = question.capability;
        let refuse = |refusal: Refusal| self.refuse(question, refusal, now, asked, folder);
        let authenticated = match question.speaker {
            Speaker::Authenticated(peer) => peer == *pair.peer(),
            Speaker::Unauthenticated => false,
        };
        if !authenticated {
            return refuse(Refusal::NotAuthenticated);
        }
        let Some(record) = self.reread(pair.peer())? else {
            return refuse(self.records.absent(pair.peer()).into());
        };
        if let Some(untrusted) = record.untrusted(&self.records.limits()) {
            return refuse(untrusted.into());
        }
        if record
            .binding()
            .is_some_and(|binding| binding.fact().assistant() != pair.assistant())
        {
            return refuse(Refusal::NoRight { capability });
        }
        // What this machine cannot carry out is the floor step's answer before anything the row
        // says: no person's act gives a machine a supply it lacks.
        if !self.supplies.serves(capability) {
            return refuse(Refusal::NotSupplied { capability });
        }
        let Some(right) = record
            .right(pair, capability)
            .cloned()
            .map(|right| right.bounded(now))
        else {
            return refuse(Refusal::NoRight { capability });
        };
        match right.standing(now) {
            Standing::Live => {}
            Standing::Withdrawn(at) => return refuse(Refusal::RightWithdrawn { at }),
            Standing::Ended(at) => {
                if right.ended_at().is_none() {
                    self.note_ending(pair, capability, now).map(drop)?;
                }
                return refuse(Refusal::RightEnded { at });
            }
        }
        // The floor is asked with no act lock held: a floor that blocks delays only its own
        // caller rather than every peer's decision.
        drop(acts);
        let answer = panic::catch_unwind(AssertUnwindSafe(|| floor.refuses(pair, capability)));
        let _acts = self.acts();
        // A change that landed while the floor was being asked wins over the floor's answer.
        match self.recheck(pair.peer(), pair, capability, now)? {
            Recheck::Holds => {}
            Recheck::Withdrawn { at } => return refuse(Refusal::RightWithdrawn { at }),
            Recheck::Ended { at } => {
                self.note_ending(pair, capability, now).map(drop)?;
                return refuse(Refusal::RightEnded { at });
            }
            Recheck::Rebound | Recheck::Gone => return refuse(Refusal::NoRight { capability }),
        }
        match answer {
            Ok(None) => Ok(Decision::Allowed { right }),
            Ok(Some(reason)) => refuse(Refusal::Floor { reason }),
            Err(_) => refuse(Refusal::FloorBroken),
        }
    }

    /// A refusal the log cannot frame for its size is answered anyway: nothing changes when a
    /// question is refused.
    fn refuse(
        &self,
        question: &Question,
        refusal: Refusal,
        now: Timestamp,
        asked: Asked,
        folder: Option<&FolderName>,
    ) -> Result<Decision, RightsError> {
        let act = match asked {
            Asked::Act => Act::Refused {
                pair: question.pair.clone(),
                capability: question.capability,
                refusal: refusal.clone(),
                folder: folder.cloned(),
            },
            Asked::Listing => Act::ListingRefused {
                pair: question.pair.clone(),
                capability: question.capability,
                refusal: refusal.clone(),
            },
        };
        self.record_softly(&Entry { at: now, act })?;
        Ok(Decision::Refused { refusal })
    }

    /// A grant for a pair the binding does not name is kept — a person's act is not unmade —
    /// and `decide` refuses it while the machine is bound to another assistant. A capability
    /// this machine has no supply for is refused before anything is written.
    pub fn grant(
        &self,
        pair: &Pair,
        capability: Capability,
        by: PersonName,
        term: Option<Duration>,
    ) -> Result<Right, RightsError> {
        let now = self.moment.now();
        let _acts = self.acts();
        if !self.supplies.serves(capability) {
            return Err(RightsError::NotSupplied { capability });
        }
        self.write(pair, capability, Issuer::Person(by), term, now)
    }

    fn write(
        &self,
        pair: &Pair,
        capability: Capability,
        issuer: Issuer,
        term: Option<Duration>,
        now: Timestamp,
    ) -> Result<Right, RightsError> {
        if let Some(term) = term
            && term > MAX_DURATION
        {
            return Err(RightsError::TermTooLong { term });
        }
        let record = self.paired(pair.peer())?;
        let expires_at = term.map(|term| now.plus(term));
        let (right, kind) = match record.right(pair, capability) {
            None => (
                Right::new(pair.assistant().clone(), capability, expires_at, issuer),
                GrantKind::Created,
            ),
            Some(existing) => {
                let existing = existing.clone().bounded(now);
                let kind = match existing.standing(now) {
                    Standing::Live => GrantKind::Widened,
                    Standing::Withdrawn(_) | Standing::Ended(_) => GrantKind::Restored,
                };
                (existing.regranted(expires_at, issuer), kind)
            }
        };
        // The records' lock, then the entry, then the act: an act that cannot have the lock is
        // refused before anything is written.
        let mut locked = self.records.locked(pair.peer(), Locking::Bounded)?;
        let before = Some(Projection::of_record(
            &locked
                .current()?
                .ok_or(RightsError::Refused(Refusal::NotPaired))?,
            now,
        ));
        self.audit.append(&Entry {
            at: now,
            act: Act::Granted {
                pair: pair.clone(),
                capability,
                issuer: right.issuer().clone(),
                expires_at,
                kind,
            },
        })?;
        locked.put_right(right.clone())?;
        drop(locked);
        self.mark_if_changed(pair.peer(), before, self.projection(pair.peer()));
        Ok(right)
    }

    /// It acts once per pair, and never re-creates a right a person withdrew or a term ended. A
    /// machine with nowhere to put a message issues nothing and does not mark its act spent.
    fn issue_default_locked(
        &self,
        locked: &mut Locked<'_>,
        pair: &Pair,
        now: Timestamp,
    ) -> Result<DefaultAct, RightsError> {
        if !self.supplies.serves(Capability::WRITE) {
            return Ok(DefaultAct::Unserved);
        }
        let Some(record) = locked.current()? else {
            return Err(RightsError::Refused(Refusal::NotPaired));
        };
        let Some(grant) = default_grant(&record, pair, now)? else {
            return Ok(DefaultAct::Spent);
        };
        // The default's one act is its right and its marker, and the entry is written before
        // either can land.
        self.audit.append(&grant.entry)?;
        if let Some(right) = grant.right {
            locked.put_right(right)?;
        }
        locked.mark_default(pair, now)?;
        Ok(grant.acted)
    }

    /// The runner calls this when the far side's claim arrives for a peer a person already
    /// paired; a product has no call here.
    pub(crate) fn on_acquaintance(
        &self,
        pair: &Pair,
        now: Timestamp,
    ) -> Result<Option<Right>, RightsError> {
        let _acts = self.acts();
        let pair = decided_pair(&self.paired(pair.peer())?, pair);
        let mut locked = self.records.locked(pair.peer(), Locking::Bounded)?;
        let act = self.issue_default_locked(&mut locked, &pair, now);
        Ok(issued(act?))
    }

    /// A new assistant is a new pair, which starts from the default and inherits nothing.
    pub fn bind(&self, peer: &Fingerprint, binding: Binding) -> Result<Option<Right>, RightsError> {
        let now = self.moment.now();
        let _acts = self.acts();
        let binding = binding.stamped(now);
        let pair = Pair::of_binding(*peer, &binding);
        let _ = self.paired(peer)?;
        let mut locked = self.records.locked(peer, Locking::Bounded)?;
        let before = locked
            .current()?
            .map(|record| Projection::of_record(&record, now));
        locked.set_binding(binding)?;
        let act = self.issue_default_locked(&mut locked, &pair, now);
        drop(locked);
        self.mark_if_changed(peer, before, self.projection(peer));
        Ok(issued(act?))
    }

    /// Commits a finished pairing with the binding and the default right in one record publish:
    /// the audit row is appended before the record is written, and any failure leaves nothing
    /// recorded as paired. A record that already holds a binding is left bound as it was.
    pub(crate) fn commit_pairing(
        &self,
        key: &PublicKey,
        at: Timestamp,
        binding: &Binding,
    ) -> Result<(), RightsError> {
        let _acts = self.acts();
        let peer = key.fingerprint();
        let binding = binding.clone().stamped(at);
        let pair = Pair::of_binding(peer, &binding);
        let mut before = None;
        self.records.record_pairing_with(key, at, |record, at| {
            before = Some(Projection::of_record(record, at));
            if record.binding().is_some() {
                return Ok(Change::Nothing);
            }
            if record.is_withdrawn() {
                return Err(RightsError::Refused(Refusal::TrustWithdrawn));
            }
            record.set_binding(binding);
            if self.supplies.serves(Capability::WRITE)
                && let Some(grant) = default_grant(record, &pair, at)?
            {
                self.audit.append(&grant.entry)?;
                if let Some(right) = grant.right {
                    record.store_right(right);
                }
                record.spend_default(&pair, at);
            }
            Ok(Change::Write)
        })?;
        self.mark_if_changed(&peer, before, self.projection(&peer));
        Ok(())
    }

    /// A repeated withdrawal is not a new act: the row is answered as it stands and nothing is
    /// recorded.
    pub fn withdraw(
        &self,
        pair: &Pair,
        capability: Capability,
        by: PersonName,
    ) -> Result<Right, RightsError> {
        let now = self.moment.now();
        let _acts = self.acts();
        let record = self.paired(pair.peer())?;
        let Some(right) = record
            .right(pair, capability)
            .cloned()
            .map(|right| right.bounded(now))
        else {
            return Err(RightsError::NoSuchRight {
                pair: pair.clone(),
                capability,
            });
        };
        if right.withdrawn_at().is_some() {
            return Ok(right);
        }
        let right = right.withdrawn(now);
        let mut locked = self.records.locked(pair.peer(), Locking::Bounded)?;
        let before = Some(Projection::of_record(
            &locked
                .current()?
                .ok_or(RightsError::Refused(Refusal::NotPaired))?,
            now,
        ));
        self.audit.append(&Entry {
            at: now,
            act: Act::Withdrawn {
                pair: pair.clone(),
                capability,
                by,
            },
        })?;
        locked.put_right(right.clone())?;
        drop(locked);
        self.mark_if_changed(pair.peer(), before, self.projection(pair.peer()));
        Ok(right)
    }

    /// The withdrawal is one record publish — the flag, the rights and the default markers
    /// together — so there is no state in which the trust is gone and the rights still
    /// stand. The cleared rights wake a projection push when the record had any to project. A
    /// repeated withdrawal is a no-op: it answers zero, writes no audit row and leaves the record
    /// and its last withdrawal moment untouched. The binding stays: the key did not change, so a
    /// return needs no new comparison.
    pub fn withdraw_trust(&self, peer: &Fingerprint, by: PersonName) -> Result<usize, RightsError> {
        let now = self.moment.now();
        let _acts = self.acts();
        let record = self.existing(peer)?;
        if !record.is_paired() {
            return Err(RightsError::Refused(Refusal::NotPaired));
        }
        if record.is_withdrawn() {
            self.records
                .locked(peer, Locking::Bounded)?
                .withdraw_trust(now)?;
            return Ok(0);
        }
        let rights = record.rights().len();
        // The lock, then the entry, then the withdrawal: an act that cannot have the lock is
        // refused before its entry names it.
        let mut locked = self.records.locked(peer, Locking::Bounded)?;
        let before = Some(Projection::of_record(
            &locked
                .current()?
                .ok_or(RightsError::Refused(Refusal::NotPaired))?,
            now,
        ));
        self.audit.append(&Entry {
            at: now,
            act: Act::TrustWithdrawn {
                peer: *peer,
                by,
                rights,
            },
        })?;
        locked.withdraw_trust(now)?;
        drop(locked);
        self.mark_if_changed(peer, before, self.projection(peer));
        Ok(rights)
    }

    /// The pair is the binding's whenever this machine decided one, so a claim-derived pair after
    /// a rebind cannot issue the default. The act is over only when the default has acted: a
    /// call that finds the trust restored and the default still owed issues it. The attempt
    /// lock is a separate person act and is not cleared.
    pub fn restore_trust(&self, pair: &Pair, by: PersonName) -> Result<Restored, RightsError> {
        let now = self.moment.now();
        let _acts = self.acts();
        let record = self.existing(pair.peer())?;
        if !record.is_paired() {
            return Err(RightsError::Refused(Refusal::NotPaired));
        }
        let pair = decided_pair(&record, pair);
        let mut locked = self.records.locked(pair.peer(), Locking::Bounded)?;
        let Some(current) = locked.current()? else {
            return Err(RightsError::Refused(Refusal::NotPaired));
        };
        if !current.is_paired() {
            return Err(RightsError::Refused(Refusal::NotPaired));
        }
        let before = Some(Projection::of_record(&current, now));
        if current.is_withdrawn() {
            self.audit.append(&Entry {
                at: now,
                act: Act::TrustRestored {
                    peer: *pair.peer(),
                    by,
                },
            })?;
            locked.restore_trust()?;
        } else if current.default_spent(&pair).is_some() {
            return Err(RightsError::NotWithdrawn { peer: *pair.peer() });
        }
        let default = self.issue_default_locked(&mut locked, &pair, now);
        drop(locked);
        self.mark_if_changed(pair.peer(), before, self.projection(pair.peer()));
        let default = default?;
        let record = self.existing(pair.peer())?;
        let limits = self.records.limits();
        let closed = record.is_closed(&limits).then_some(Closed {
            failures: record.failures(),
            max_failures: limits.max_failures(),
        });
        Ok(Restored { default, closed })
    }

    /// An act that changed nothing is not an act, and the log is the record of what happened.
    pub fn clear_attempt_lock(
        &self,
        peer: &Fingerprint,
        by: PersonName,
    ) -> Result<(), RightsError> {
        let now = self.moment.now();
        let _acts = self.acts();
        let mut record = self.records.reread(peer)?;
        if record.is_none() {
            let cleared = {
                // The record lock excludes a pairing write for this key while the pending state
                // is checked, the audit row appended and the pending entry removed.
                let _locked = self.records.locked(peer, Locking::Bounded)?;
                self.records.clear_pending_after(peer, || {
                    self.audit
                        .append(&Entry {
                            at: now,
                            act: Act::AttemptLockCleared {
                                peer: *peer,
                                by: by.clone(),
                            },
                        })
                        .map_err(RightsError::from)
                })?
            };
            if cleared {
                return Ok(());
            }
            // A pairing that landed between the read and the pending clear is a record now, and
            // clearing its attempt is the record path's act.
            record = self.records.reread(peer)?;
        }
        let Some(record) = record else {
            return Err(RightsError::Refused(Refusal::NotPaired));
        };
        if record.failures() == 0 && record.attempt().is_none() {
            return Ok(());
        }
        let mut locked = self.records.locked(peer, Locking::Bounded)?;
        self.audit.append(&Entry {
            at: now,
            act: Act::AttemptLockCleared { peer: *peer, by },
        })?;
        if let Some(attempt) = locked.clear()? {
            self.records.disown_attempt(peer, attempt);
        }
        Ok(())
    }

    /// The sweep walks the records directory, not this handle's loaded copy; one peer it cannot
    /// read does not stop it for the rest.
    pub(crate) fn end_expired(&self, now: Timestamp) -> Result<usize, RightsError> {
        let _acts = self.acts();
        let mut ended = 0;
        let mut first_error = None;
        let peers = match self.records.listed() {
            Ok(peers) => peers,
            Err(error) => return Err(RightsError::Record(error)),
        };
        for peer in peers {
            let record = match self.reread(&peer) {
                Ok(Some(record)) => record,
                Ok(None) => continue,
                Err(error) if error.is_file_fault() || matches!(error, RightsError::Paced(_)) => {
                    continue;
                }
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                    continue;
                }
            };
            for right in record.rights().to_vec() {
                if right.ended_at().is_some() || !matches!(right.standing(now), Standing::Ended(_))
                {
                    continue;
                }
                let pair = Pair::from_parts(peer, right.assistant().clone());
                match self.note_ending(&pair, right.capability(), now) {
                    Ok(true) => ended += 1,
                    Ok(false) => {}
                    Err(error) if error.is_file_fault() => {}
                    Err(error) => {
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                    }
                }
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(ended),
        }
    }

    /// The record's answer, not a statement about what is live: `live` is what the pair may do
    /// here now.
    pub fn rights(&self, pair: &Pair) -> Result<Vec<Right>, RightsError> {
        let now = self.moment.now();
        Ok(self
            .reread(pair.peer())?
            .map(|record| {
                record
                    .rights_of(pair)
                    .cloned()
                    .map(|right| right.bounded(now))
                    .collect()
            })
            .unwrap_or_default())
    }

    pub fn live(&self, pair: &Pair) -> Result<Vec<Right>, RightsError> {
        let now = self.moment.now();
        Ok(self
            .reread(pair.peer())?
            .map(|record| live_rows(record.rights_of(pair), self.supplies, now))
            .unwrap_or_default())
    }

    #[must_use]
    pub fn standing(&self, right: &Right) -> Standing {
        right.standing(self.moment.now())
    }

    #[must_use]
    pub(crate) const fn audit(&self) -> &AuditLog {
        &self.audit
    }

    /// Append one refusal row a product's own decision leaves: it follows the right and the floor,
    /// and its reason is the closed set's product reason.
    pub(crate) fn audit_refusal(&self, at: Timestamp, act: Act) -> Result<(), RightsError> {
        self.audit
            .append(&Entry { at, act })
            .map_err(RightsError::Audit)
    }

    /// Append one refusal row this machine's product decided, under the pair's capability.
    pub(crate) fn audit_product_refusal(
        &self,
        at: Timestamp,
        pair: &Pair,
        capability: Capability,
        folder: Option<FolderName>,
    ) -> Result<(), RightsError> {
        self.audit_refusal(
            at,
            Act::Refused {
                pair: pair.clone(),
                capability,
                refusal: Refusal::Product,
                folder,
            },
        )
    }

    /// Record this machine's own product refusing an outgoing put (a transfer source or a folder
    /// write source) under the pair's putting capability.
    pub(crate) fn audit_local_put_refusal(
        &self,
        peer: &Fingerprint,
        folder: Option<FolderName>,
    ) -> Result<(), RightsError> {
        self.audit_local_product_refusal(peer, Capability::PUT_FILES, folder)
    }

    /// Record this machine's own product refusing an outgoing take (a fetch sink) under the
    /// pair's taking capability.
    pub(crate) fn audit_local_take_refusal(
        &self,
        peer: &Fingerprint,
        folder: Option<FolderName>,
    ) -> Result<(), RightsError> {
        self.audit_local_product_refusal(peer, Capability::TAKE_FILES, folder)
    }

    fn audit_local_product_refusal(
        &self,
        peer: &Fingerprint,
        capability: Capability,
        folder: Option<FolderName>,
    ) -> Result<(), RightsError> {
        let Some(record) = self.reread(peer)? else {
            return Ok(());
        };
        let Some(pair) = record.pair() else {
            return Ok(());
        };
        self.audit_product_refusal(self.moment.now(), &pair, capability, folder)
    }

    pub fn bound_pair(&self, peer: &Fingerprint) -> Result<Option<Pair>, RightsError> {
        let Some(record) = self.reread(peer)? else {
            return Ok(None);
        };
        Ok(record
            .binding()
            .map(|binding| Pair::of_binding(*peer, binding)))
    }

    /// An entry the log refuses for its size is nothing to record rather than a failure.
    fn record_softly(&self, entry: &Entry) -> Result<bool, RightsError> {
        match self.audit.append(entry) {
            Ok(()) => Ok(true),
            Err(AuditError::TooLarge { .. }) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// The entry comes before the row; a lock another writer holds defers both, because a fact
    /// and its report are written together or not at all. `false` is a row that was not
    /// marked, which a sweep must not count.
    fn note_ending(
        &self,
        pair: &Pair,
        capability: Capability,
        now: Timestamp,
    ) -> Result<bool, RightsError> {
        let mut locked = match self.records.locked(pair.peer(), Locking::Try) {
            Ok(locked) => locked,
            Err(RecordError::Busy { .. }) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        // The record under this lock is the one the act decides on, so an ending is recorded
        // once.
        let Some(record) = locked.current()? else {
            return Ok(false);
        };
        if !record.ends(pair, capability, now) {
            return Ok(false);
        }
        if !self.record_softly(&Entry {
            at: now,
            act: Act::Ended {
                pair: pair.clone(),
                capability,
            },
        })? {
            return Ok(false);
        }
        Ok(locked.mark_ended(pair, capability, now)?)
    }

    fn paired(&self, peer: &Fingerprint) -> Result<PeerRecord, RightsError> {
        let record = self.existing(peer)?;
        if !record.is_paired() {
            return Err(RightsError::Refused(Refusal::NotPaired));
        }
        if record.is_withdrawn() {
            return Err(RightsError::Refused(Refusal::TrustWithdrawn));
        }
        Ok(record)
    }

    fn existing(&self, peer: &Fingerprint) -> Result<PeerRecord, RightsError> {
        self.records
            .reread(peer)?
            .ok_or(RightsError::Refused(Refusal::NotPaired))
    }
}

/// The binding is this machine's own record of the pair, so on a machine that bound the peer
/// the pair is the binding's and never a label a caller passed.
fn decided_pair(record: &PeerRecord, pair: &Pair) -> Pair {
    record.binding().map_or_else(
        || pair.clone(),
        |binding| Pair::of_binding(*pair.peer(), binding),
    )
}

/// The one rule behind `Rights::live` and `PeerState::live_rights`, so the two surfaces cannot
/// answer differently about one record.
pub(crate) fn live_rows<'a>(
    rows: impl Iterator<Item = &'a Right>,
    supplies: Supplies,
    now: Timestamp,
) -> Vec<Right> {
    rows.map(|right| right.clone().bounded(now))
        .filter(|right| supplies.serves(right.capability()))
        .filter(|right| matches!(right.standing(now), Standing::Live))
        .collect()
}

fn issued(act: DefaultAct) -> Option<Right> {
    match act {
        DefaultAct::Held(right) => Some(right),
        DefaultAct::Stopped | DefaultAct::Spent | DefaultAct::Unserved => None,
    }
}

/// The default's one act as the record reads under the caller's lock; `None` when the marker
/// already spent it, and the right to store only when the default creates one.
struct DefaultGrant {
    acted: DefaultAct,
    entry: Entry,
    right: Option<Right>,
}

fn default_grant(
    record: &PeerRecord,
    pair: &Pair,
    now: Timestamp,
) -> Result<Option<DefaultGrant>, RightsError> {
    if !record.is_paired() {
        return Err(RightsError::Refused(Refusal::NotPaired));
    }
    if record.is_withdrawn() {
        return Err(RightsError::Refused(Refusal::TrustWithdrawn));
    }
    if record.default_spent(pair).is_some() {
        return Ok(None);
    }
    let (right, kind) = match record.right(pair, Capability::WRITE) {
        Some(existing) => (existing.clone().bounded(now), GrantKind::AlreadyHeld),
        None => (
            Right::new(
                pair.assistant().clone(),
                Capability::WRITE,
                None,
                Issuer::Default,
            ),
            GrantKind::Created,
        ),
    };
    let acted = match right.standing(now) {
        Standing::Live => DefaultAct::Held(right.clone()),
        Standing::Withdrawn(_) | Standing::Ended(_) => DefaultAct::Stopped,
    };
    let entry = Entry {
        at: now,
        act: Act::Granted {
            pair: pair.clone(),
            capability: Capability::WRITE,
            // The row's own issuer: when a person already wrote this capability, the log must
            // not attribute that person's right to the default.
            issuer: right.issuer().clone(),
            expires_at: right.expires_at(),
            kind,
        },
    };
    Ok(Some(DefaultGrant {
        acted,
        entry,
        right: (kind == GrantKind::Created).then_some(right),
    }))
}

#[derive(Debug)]
#[non_exhaustive]
pub enum RightsError {
    Record(RecordError),
    /// A record read that failed and is backing off with the pair's recovery episode: the fault
    /// to answer until the policy's wait is over.
    Paced(Refusal),
    Audit(AuditError),
    Refused(Refusal),
    NotWithdrawn {
        peer: Fingerprint,
    },
    NoSuchRight {
        pair: Pair,
        capability: Capability,
    },
    /// Nothing was written and nothing recorded: the log records what happened between a pair,
    /// and this is a fact about this machine's own configuration.
    NotSupplied {
        capability: Capability,
    },
    TermTooLong {
        term: Duration,
    },
}

impl RightsError {
    /// A fault of one record or audit file (damage or another version) is isolated to that file
    /// and reported by the machine's damage scan, not treated as a fault of this sweep.
    fn is_file_fault(&self) -> bool {
        match self {
            Self::Record(error) => error.is_file_fault(),
            Self::Audit(error) => error.is_file_fault(),
            _ => false,
        }
    }

    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::Record(error) => error.retry(),
            Self::Audit(error) => error.retry(),
            Self::Refused(refusal) | Self::Paced(refusal) => refusal.retry(),
            Self::NotWithdrawn { .. }
            | Self::NoSuchRight { .. }
            | Self::NotSupplied { .. }
            | Self::TermTooLong { .. } => Retry::Never,
        }
    }

    /// The crate's internal retry rule: a paced read is retried, a retryable refusal may pass, and
    /// the rest follow `RecordError::deferrable`.
    #[must_use]
    pub(crate) fn deferrable(&self) -> bool {
        match self {
            Self::Record(error) => error.deferrable(),
            Self::Paced(_) => true,
            Self::Audit(error) => error.deferrable(),
            Self::Refused(refusal) => refusal.retry().possible(),
            Self::NotWithdrawn { .. }
            | Self::NoSuchRight { .. }
            | Self::NotSupplied { .. }
            | Self::TermTooLong { .. } => false,
        }
    }
}

impl fmt::Display for RightsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Record(error) => write!(f, "{error}"),
            Self::Paced(refusal) => write!(f, "{refusal}"),
            Self::Audit(error) => write!(f, "{error}"),
            Self::Refused(refusal) => refusal.fmt(f),
            Self::NotWithdrawn { peer } => write!(
                f,
                "this machine's trust in {peer:?} is not withdrawn, and the return's default already acted for the pair"
            ),
            Self::NoSuchRight { pair, capability } => write!(
                f,
                "{:?} holds no `{capability}` right for `{}`",
                pair.peer(),
                pair.assistant()
            ),
            Self::NotSupplied { capability } => write!(
                f,
                "the machine has no supply for {capability}: a person's act cannot change it"
            ),
            Self::TermTooLong { term } => {
                write!(f, "the term {term:?} is longer than the crate can wait")
            }
        }
    }
}

impl std::error::Error for RightsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Record(error) => Some(error),
            Self::Audit(error) => Some(error),
            Self::Refused(_)
            | Self::Paced(_)
            | Self::NotWithdrawn { .. }
            | Self::NoSuchRight { .. }
            | Self::NotSupplied { .. }
            | Self::TermTooLong { .. } => None,
        }
    }
}

impl From<RecordError> for RightsError {
    fn from(error: RecordError) -> Self {
        Self::Record(error)
    }
}

impl From<AuditError> for RightsError {
    fn from(error: AuditError) -> Self {
        Self::Audit(error)
    }
}

impl fmt::Debug for Rights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rights")
            .field("records", &self.records)
            .field("audit", &self.audit)
            .field("supplies", &self.supplies)
            .finish_non_exhaustive()
    }
}

impl RightsError {
    /// Whether a person's act can change this: a refusal or a record follows its own answer, and
    /// the rest are a person's to repair.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Refused(refusal) | Self::Paced(refusal) => refusal.person_can_help(),
            Self::Record(error) => error.person_can_help(),
            Self::Audit(error) => error.person_can_help(),
            Self::NotWithdrawn { .. } | Self::NotSupplied { .. } => false,
            Self::NoSuchRight { .. } | Self::TermTooLong { .. } => true,
        }
    }
}
