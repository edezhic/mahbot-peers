//! The decision: may this connection, as this assistant, exercise this capability
//! on this machine now?
//!
//! # The one question
//!
//! Everything the peer layer records exists to answer `Rights::decide`, in the
//! plan's order and no other: authenticate, right, the floor. The answer
//! names either the right that allowed it or the step and the reason that refused,
//! and a reason is one of these: not authenticated, the machine is not trusted, no
//! right for this pair, the right was withdrawn, the right ended, the machine has no
//! supply for it, or the floor refused it — and [`Refusal::FloorBroken`] when the floor
//! panicked while it was asked. Each refusal belongs to exactly one step, so none can be
//! reported as another's; the refusal's wire step is the one place that mapping lives.
//!
//! Nothing executes here. The decision is an answer; whatever asked the question acts
//! on it.
//!
//! # Who may write
//!
//! Only this machine's own person, or this machine's own default policy. A write
//! attributed to a peer — or to any other machine — is refused before it changes
//! anything, and the refusal is written down: a peer asking for a right is a fact
//! worth keeping. The default has one act per pair: exactly "write to me", once,
//! when the pair comes into being, and again only when a person returns the machine
//! from a withdrawn trust. It covers messages and the addressed reply and nothing
//! else — file ingress is [`Capability::PUT_FILES`], a person's explicit grant on the
//! machine that bears the effect. It never re-creates a right a person withdrew or one that
//! ended, and it renews nothing; a right a person withdrew or one that ended stays
//! on file, and its presence is what stops the default acting again. The default is
//! not reachable through [`Rights::grant`]: its two moments are
//! `Rights::on_acquaintance` (and [`Rights::bind`]) and [`Rights::restore_trust`]. A machine
//! given nowhere to put a message issues no default at all, and does not mark its one act
//! spent: a machine restarted with a delivery sink still grants "write to me". A right says what the
//! peer may do here and never what this machine may do: the sender's question is `Rights::writing`,
//! and it reads no row.
//!
//! # What this machine can serve
//!
//! A capability is granted, and exercised, only when this machine was given somewhere to carry it
//! out: a delivery sink for "write to me", a file sink for "put files on me", a capture for "see
//! the screen", and an executor for "work on me" (`Supplies`). The crate reads its own
//! configuration for that — the supplies the product handed
//! [`Machine::open`](crate::peer::Machine::open) — and nothing else: it is this
//! machine's fact about itself and not a claim about the peer, and a peer's claim still grants
//! nothing. A grant this machine cannot serve is refused before anything is written
//! ([`RightsError::NotSupplied`]), and a right granted earlier — on a machine that had the supply
//! then — is refused at use with [`Refusal::NotSupplied`], recorded like every other refusal.
//!
//! # The floor
//!
//! The floor is this machine's standing say over what it will allow at all. It is asked once the
//! question's right is on file and live, and can only refuse what the right already gives, never
//! add; a capability this machine cannot serve is answered at the floor's step before any row is
//! looked at ([`Refusal::NotSupplied`]). A refusal at the floor is not a withdrawal: the right
//! stays on file and simply does not reach past the floor, and both facts are written down.
//!
//! The floor is asked with no act lock held, so a floor that blocks delays only its own caller
//! rather than every peer's decision, and a floor that panics is answered as
//! [`Refusal::FloorBroken`] — a refusal no person can help — instead of poisoning the lock every
//! later decision needs. A change to the right that lands while the floor is being asked wins
//! over the floor's answer: the record is read again before the answer is used, and a withdrawal,
//! an ending or a rebind is the answer.
//!
//! # A fresh answer, never a stale one
//!
//! The record is re-read before every question and every write, so a right withdrawn
//! or ended while a connection was up refuses the next question — including when the
//! process that withdrew it is the other one the self-update window keeps on this
//! root. The crate still reads no clock of its own: the host supplies one, and every moment this
//! module writes — the moment a grant is dated and the moment an ending is noticed — is read from
//! it.
//!
//! # The record of what happened
//!
//! Every grant, refusal, ending, withdrawal, return and attempt-lock clearing is
//! appended to `audit` before the record changes, so a crash may leave an
//! entry for an act that did not land and never an act nobody recorded. The records' lock is
//! taken before the entry, so an act that cannot have it is refused before anything is
//! written: `Busy` is answered only by a writer that holds the records longer than a publish
//! takes, and a records directory that has gone away is a fault of the moment, retried rather
//! than recorded. A log that cannot take a person's act refuses the act before it lands.
//! The entries a peer causes by asking can be caused again and again, so the log keeps them in a
//! part of its own, with a budget the person's part cannot take: a peer that floods the log
//! pushes its own earlier entries out and never a person's, and a person's own acts have room
//! whatever the peers do, as `audit` states. A peer therefore cannot fill the log
//! and take away the acts that stop it.

use std::fmt;
use std::panic::{self, AssertUnwindSafe};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use crate::identity::Fingerprint;
use crate::peer::access::{
    Authority, Binding, Capability, Issuer, Pair, PersonName, Right, Standing,
};
use crate::peer::audit::{Act, AuditError, AuditLog, Entry, GrantKind, WriteRefusal};
use crate::peer::moment::Moment;
use crate::peer::record::{PeerRecord, RecordError, RecordStore, Timestamp};
use crate::peer::store::Locking;

/// One step of the plan's order.
pub use crate::peer::refusal::Step;

/// Why the answer is no.
///
/// The rights step's variants are the ones a decision can produce; the rest of the one
/// vocabulary lives beside them so a product reads one type everywhere.
pub use crate::peer::refusal::Refusal;

/// The decision's question and answer, kept out of the product's path.
///
/// The seam asks no rights question itself: its layers do, and the product sees only the
/// acts and the state. The module is crate-visible so the workspace's own rig can drive the
/// decision; a consumer cannot name it.
#[cfg_attr(not(feature = "internals"), allow(dead_code))]
pub(crate) mod decision {
    use crate::identity::Fingerprint;
    use crate::peer::access::{Capability, Pair, Right};

    use super::Refusal;

    /// Who is asking: the key a completed handshake proved, or nobody.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Speaker {
        /// The key a completed handshake proved. The caller takes it from the
        /// connection, never from a message.
        Authenticated(Fingerprint),
        /// No completed handshake stands behind the question.
        Unauthenticated,
    }

    /// The one question: may this connection, as this assistant, exercise this
    /// capability on this machine now?
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Question {
        /// Who is asking.
        pub speaker: Speaker,
        /// The pair the product names: the machine and the assistant it is connected
        /// to. On the machine that decided the binding that is the binding's pair; on
        /// the other side it is the pair the claim names for its own person.
        pub pair: Pair,
        /// What is asked for.
        pub capability: Capability,
    }

    /// The answer.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Decision {
        /// The right that allowed it.
        Allowed { right: Right },
        /// The step and reason that refused.
        Refused { refusal: Refusal },
    }

    impl Decision {
        /// The right that allowed it, if it did.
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

/// Whether this machine may speak to a peer now, and as which pair.
///
/// The sender's side of the decision: `Rights::writing` answers it from the record alone. It is not
/// [`Decision`], because the floor is not applied here — the floor is what this machine allows
/// others to do, not what it may do — and because the answer names the pair a message would travel
/// under. The message layer's own question; a product asks
/// [`crate::peer::Messages::state`] instead, which is this answer for a queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Writing {
    /// The pair may be written to, and this is the pair.
    Allowed(Pair),
    /// There is no pair this machine can offer under yet: neither a binding this machine decided
    /// nor a claim has arrived. [`crate::peer::QueueState::WaitingForPair`] states which
    /// pairs those are.
    Unbound,
    /// The machine is not trusted: no pairing, a closed pair, or a withdrawn trust.
    Untrusted,
}

/// Which of the rights layer's questions a refusal is answering: a listing, or anything else.
///
/// Every question the layer asks is an act — taking a message, letting a file land, showing a
/// screen, running a command or a tool call — except a listing of this machine's catalogue, which
/// gets its own row so a person can tell a peer that tried to enumerate this machine's tools from
/// one that tried to use it. The capability and the order are the same either way; only the row a
/// refusal writes differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Asked {
    /// Anything but a listing: a message, a file, a view, a command or a tool call.
    Act,
    /// A listing of this machine's catalogue.
    Listing,
}

/// Whether this machine may take a peer's message, run a peer's action, let a peer's file land or
/// show a peer its screen now, and as which pair.
///
/// The receiver's side of the decision: `Rights::may_take_message`, `Rights::may_run_action`,
/// `Rights::may_take_file`, `Rights::may_show_screen` and `Rights::may_list_tools` answer it with
/// the same fixed order and the same record as [`Rights::decide`], and the layer above turns it
/// into whatever its own wire carries. The capability is the layer's, never the body's: the
/// layer's question fixes which one it is, and nothing a peer sends names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Admission {
    /// The request may be taken, as this pair and under this right.
    Allowed {
        /// The pair the request travels under.
        pair: Pair,
        /// The right that allowed it, recorded by the layers that write an act before their work.
        right: Right,
        /// This machine's most recent withdrawal of trust in the peer, from the same record
        /// read that named the pair. The action memory treats everything recorded before it as
        /// gone; the message, transfer, screen and tools layers ignore it.
        since: Option<Timestamp>,
    },
    /// There is no pair this machine can decide under yet: neither a binding this machine decided
    /// nor a claim has arrived. Nothing is decided, nothing is recorded and the floor is not asked;
    /// each layer above answers in its own wire's terms, and
    /// [`QueueState::WaitingForPair`](crate::peer::messages::QueueState::WaitingForPair) says what
    /// ends the wait.
    Unbound,
    /// The decision refused this request.
    Refused(Refusal),
}

/// Whether the right a decision was made under still stands, as a fresh read answers it.
///
/// A closed set. The screen tells the viewer which one ended a view, so the viewer's product shows
/// it without a sentence from the far side, and the rights decision answers a change that landed
/// while the floor was being asked in the same words. Every cause has its own class except
/// [`Self::Gone`], which gathers the ones a reader cannot tell apart: a record that no longer
/// supports the right, however it stopped doing so.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Recheck {
    /// The right still stands.
    Holds,
    /// A person withdrew it, at this moment.
    Withdrawn {
        /// When the right was withdrawn.
        at: Timestamp,
    },
    /// Its term passed, at this moment.
    Ended {
        /// When the term ended.
        at: Timestamp,
    },
    /// The record names another pair now: this machine is bound to another assistant.
    Rebound,
    /// The record no longer supports the right, however it stopped doing so; `standing` is where
    /// the cases are decided.
    Gone,
}

/// This machine's standing say over what it will allow at all.
///
/// The crate never decides what the host's policy says: the product supplies it, and it can only
/// refuse what a right already gives — `None` keeps the right, `Some(reason)` refuses it in the
/// host's own words — and a refusal is not a withdrawal.
///
/// The floor is asked with no lock held, so a floor that blocks delays only the caller it was
/// asked for, and it is asked inside a catch: a floor that panics is answered as
/// [`Refusal::FloorBroken`] and the pair's service goes on.
pub trait Floor: Send + Sync {
    /// `None` when the floor keeps what the right gives, the host's own words when it
    /// does not.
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

/// The floor that refuses nothing: this machine's own say, named by the caller, not
/// the crate's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoFloor;

impl Floor for NoFloor {
    fn refuses(&self, _pair: &Pair, _capability: Capability) -> Option<String> {
        None
    }
}

/// What this machine can carry out: one supply per capability that needs one.
///
/// Four capabilities are served by a product's supply and one is not. "Write to me" needs a
/// delivery sink, "put files on me" a file sink, "see the screen" a capture and "work on me" an
/// executor; "take files from me" is always served because nothing serves it and the rule
/// deliberately does not apply to it. A capability byte this build does not know is served too: a
/// right for one grants nothing, so it needs no supply.
///
/// The crate reads its own configuration for this — the supplies the product handed
/// [`Machine::open`](crate::peer::Machine::open) — and nothing else. It is this machine's fact
/// about itself, never a claim about the peer, and a peer's claim still grants nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "one flag per capability a product supplies: the decision reads each on its own"
)]
pub(crate) struct Supplies {
    /// The delivery sink: whether this machine can take a message.
    pub(crate) write: bool,
    /// The file sink: whether a peer's file can land here.
    pub(crate) put_files: bool,
    /// The capture: whether this machine can show its screen.
    pub(crate) see_screen: bool,
    /// The executor: whether this machine can run work.
    pub(crate) work: bool,
}

impl Supplies {
    /// Every capability supplied: the machine a product wired every surface into.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) const ALL: Self = Self {
        write: true,
        put_files: true,
        see_screen: true,
        work: true,
    };

    /// None of the four supplies a product surface gives. A layer whose capability is served
    /// without one — "take files from me" is served by nothing — states this, and a machine with
    /// no delivery sink, file sink, capture or executor is the same value.
    pub(crate) const NONE: Self = Self {
        write: false,
        put_files: false,
        see_screen: false,
        work: false,
    };

    /// Whether this machine can carry `capability` out.
    #[must_use]
    pub(crate) const fn serves(self, capability: Capability) -> bool {
        match capability {
            Capability::WRITE => self.write,
            Capability::PUT_FILES => self.put_files,
            Capability::SEE_SCREEN => self.see_screen,
            Capability::WORK => self.work,
            // `TAKE_FILES` is always served because nothing serves it and the rule deliberately
            // does not apply to it, and a capability this build does not know grants nothing, so
            // it needs no supply either.
            _ => true,
        }
    }
}

/// What a return from a withdrawn trust left standing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Restored {
    /// What the default's one act did for the pair.
    pub default: DefaultAct,
    /// The pairing attempt lock, when it still closes the pair after the return.
    ///
    /// The lock is a separate person act — [`Rights::clear_attempt_lock`] — so a
    /// return does not clear it; it says it is there rather than answering a right
    /// that cannot be used. `None` means the failed comparisons no longer close the
    /// pair; an unfinished attempt is not reported, because it stops a new ceremony
    /// until it expires and never a right.
    pub closed: Option<Closed>,
}

/// What the default's one act did for a pair a person brought back, which the returned
/// [`Restored`] states rather than leaving to a `None`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DefaultAct {
    /// The pair holds this right now: this act created it, or it was already on file — a person's
    /// row, or the default's own from a crash before its marker was written. The right's issuer
    /// says whose row it is; the log's [`GrantKind`] says whether this act made it.
    Held(Right),
    /// The pair's "write to me" was withdrawn or its term ended: the default never re-creates what
    /// a person stopped or what a term ended.
    Stopped,
    /// The default had already acted for this pair before, so it did nothing now.
    Spent,
    /// This machine serves no "write to me": nothing was issued and the default's one act is still
    /// owed, so a return on a machine that has a delivery sink finishes it.
    Unserved,
}

/// A pairing attempt lock that still closes a pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Closed {
    /// The failed comparisons counted against the pair.
    pub failures: u8,
    /// The count that closes it: [`crate::peer::Limits::max_failures`].
    pub max_failures: u8,
}

/// This machine's rights, the decision and the record of it.
///
/// Cheap to clone: the record and the log are handles. The machine runner builds both from one
/// storage root, and nothing here checks that it did: a mismatched pair is a construction
/// mistake, and making construction fallible for it would charge every correct construction for
/// a state only a bug produces.
#[derive(Clone)]
pub struct Rights {
    records: RecordStore,
    audit: AuditLog,
    /// What this machine can carry out, fixed for this handle's life: a capability with no supply
    /// is refused when it is granted and again when it is used.
    supplies: Supplies,
    /// The clock every act is stamped from: the one this machine was given.
    moment: Arc<dyn Moment>,
    /// The act lock: one act — a check and the writes it leads to — at a time for one
    /// `Rights` and its clones, so two callers of one value cannot interleave a
    /// default's check with a person's grant. Two `Rights` built separately over one
    /// store do not share it; the record's own write guard is what keeps their writes
    /// from being lost, and a doubled default entry is two true statements rather than
    /// a wrong record.
    acts: Arc<Mutex<()>>,
}

impl Rights {
    /// Build the decision over a record, the log that records it, what this machine can serve and
    /// the clock it stamps every act from.
    ///
    /// Crate-internal: a product gets its rights from the machine runner, which is the one
    /// handle whose withdrawal closes the pair, and which computes the supplies from its own
    /// configuration. The rig builds one over a store it already has.
    #[must_use]
    pub(crate) fn new(
        records: RecordStore,
        audit: AuditLog,
        supplies: Supplies,
        moment: Arc<dyn Moment>,
    ) -> Self {
        Self {
            records,
            audit,
            supplies,
            moment,
            acts: Arc::new(Mutex::new(())),
        }
    }

    /// The act lock, held across one act's check and its writes.
    fn acts(&self) -> MutexGuard<'_, ()> {
        self.acts.lock().expect("the act lock is not poisoned")
    }

    /// The record this decision reads.
    pub(crate) const fn records(&self) -> &RecordStore {
        &self.records
    }

    /// Decide the one question, in the plan's order.
    ///
    /// A refusal is appended to the log before it is returned; an entry the log refuses for its
    /// size is answered without one, because nothing changed and the answer does not depend on the
    /// record of it. An allowance is not appended: it changes nothing, and the act that follows it
    /// is the caller's to record with the right it names.
    ///
    /// The pair the question names must be the pair this machine decided, when it
    /// decided one: a machine bound to another assistant is that pair, and the rows
    /// of the pair it left are the record of what it held, not a right it still has.
    /// A question naming a pair the binding does not is refused at the right step.
    /// A machine that has not bound itself has no binding, and the pair is the one the
    /// claim names for its own person — [`Pair::of_claim`] — which is that person's act.
    // The rig reaches this one through `internals`; a build without the feature has no caller.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn decide(
        &self,
        question: &Question,
        floor: &dyn Floor,
        now: Timestamp,
    ) -> Result<Decision, RightsError> {
        self.decide_asked(question, floor, now, Asked::Act)
    }

    /// Whether this machine may speak to `peer` now, and as which pair.
    ///
    /// The sender's question, answered from one fresh read of the record: the record must be
    /// trusted, and it must name a pair — the binding's when this machine decided one, the claim's
    /// otherwise. Only a pair nothing has named is [`Writing::Unbound`];
    /// [`crate::peer::QueueState::WaitingForPair`] states which pairs those are.
    ///
    /// Nothing else is asked, on any machine: a row is an inbound grant, saying what the peer may do
    /// here, and never a permission this machine needs in order to speak. A pair's "write to me"
    /// withdrawn or ended stops the peer writing here — the receiver's decision refuses it — and
    /// changes nothing about this machine's own sending. The person's act that stops contact with a
    /// peer is [`Self::withdraw_trust`], which closes the pair and ends the peer's runner.
    ///
    /// Nothing is written and nothing is recorded — the answer changes no state, and the entry that
    /// matters is the receiver's.
    ///
    /// # Errors
    ///
    /// The record's own refusal.
    pub(crate) fn writing(&self, peer: &Fingerprint) -> Result<Writing, RightsError> {
        let Some(record) = self.records.reread(peer)? else {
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

    /// The receiver's question: may a message from `peer` be taken now?
    ///
    /// The same fixed order and the same record of what happened as [`Self::decide`]: the
    /// question is the pair's assistant asking to "write to me", with the floor. A peer with no
    /// record at all is [`Refusal::NotPaired`], the authenticate step's answer.
    ///
    /// # Errors
    ///
    /// The record's and the log's own refusals.
    pub(crate) fn may_take_message(
        &self,
        peer: &Fingerprint,
        floor: &dyn Floor,
        now: Timestamp,
    ) -> Result<Admission, RightsError> {
        self.admission(peer, Capability::WRITE, floor, now, Asked::Act)
    }

    /// The receiver's question: may an action from `peer` be run now?
    ///
    /// The same order and the same record as [`Self::may_take_message`], with the right the
    /// plan gives a command: "work on me". The capability is fixed here and never comes from
    /// the action's body or its kind; the action layer names no capability at all, which is
    /// what the `actions.no_capability_from_a_body` invariant scans for. A second kind of
    /// action would extend this mapping where the right belongs, not in the layer that carries
    /// the bytes.
    ///
    /// # Errors
    ///
    /// The record's and the log's own refusals.
    pub(crate) fn may_run_action(
        &self,
        peer: &Fingerprint,
        floor: &dyn Floor,
        now: Timestamp,
    ) -> Result<Admission, RightsError> {
        self.admission(peer, Capability::WORK, floor, now, Asked::Act)
    }

    /// The receiver's question: may `peer` see the tools this machine offers now?
    ///
    /// The same order and the same record as [`Self::may_run_action`], with the same "work on
    /// me" right: listing and invoking are both covered by that one right, so merely being
    /// paired is not enough to see the catalogue. The floor is asked with the pair and the
    /// capability only, so it cannot say "may run tools but may not see the catalogue". A
    /// refusal is recorded as [`Act::ListingRefused`], except a request with no record for the
    /// pair, which has no pair to record against, so a person reading the log can tell a peer that
    /// tried to enumerate this machine's tools from one that tried to run something.
    ///
    /// # Errors
    ///
    /// The record's and the log's own refusals.
    pub(crate) fn may_list_tools(
        &self,
        peer: &Fingerprint,
        floor: &dyn Floor,
        now: Timestamp,
    ) -> Result<Admission, RightsError> {
        self.admission(peer, Capability::WORK, floor, now, Asked::Listing)
    }

    /// The receiver's question: may a file from `peer` land on this machine now?
    ///
    /// The same order and the same record as [`Self::may_take_message`], with the right
    /// the plan gives a file: "put files on me". It is never the default, so a pair
    /// that holds only the default is refused at the right step and learns nothing
    /// about what this machine holds. The capability is fixed here and never comes
    /// from the transfer's name or its bytes, which is what the
    /// `transfers.name_decides_nothing` invariant scans for: the layer above names the
    /// permission only through the right this answer returns.
    ///
    /// The decision is asked once, when a transfer is authorised: a transfer that
    /// resumes after a reconnect is the same transfer, and a right withdrawn while it
    /// runs ends the next one, not this one. The binding is re-checked when it
    /// resumes, by the transfer layer, against the pair this answer names.
    ///
    /// # Errors
    ///
    /// The record's and the log's own refusals.
    pub(crate) fn may_take_file(
        &self,
        peer: &Fingerprint,
        floor: &dyn Floor,
        now: Timestamp,
    ) -> Result<Admission, RightsError> {
        self.admission(peer, Capability::PUT_FILES, floor, now, Asked::Act)
    }

    /// The receiver's question: may this machine show `peer` its screen now?
    ///
    /// The same order and the same record as [`Self::may_take_message`], with
    /// [`Capability::SEE_SCREEN`] — what that one capability covers is its own to state. The
    /// capability is fixed here and never comes from the view's request, which is what the
    /// `screen.capability_from_the_layer` invariant scans for.
    ///
    /// # Errors
    ///
    /// The record's and the log's own refusals.
    pub(crate) fn may_show_screen(
        &self,
        peer: &Fingerprint,
        floor: &dyn Floor,
        now: Timestamp,
    ) -> Result<Admission, RightsError> {
        self.admission(peer, Capability::SEE_SCREEN, floor, now, Asked::Act)
    }

    /// Whether the right a decision was made under still stands, read fresh.
    ///
    /// The screen layer asks this on the keeper's five-second round, wherever the view is
    /// waiting — between captures, while a frame waits for the viewer's acknowledgement, and at
    /// the top of every pass — because a view is a live picture of a person's screen and the
    /// right that allows it must stop it rather than the next request. The decision asks it after
    /// the floor has answered, so a withdrawal, an ending or a rebind that landed while the floor
    /// was being asked wins over the floor's answer.
    ///
    /// The pair is re-derived from the record the way [`Self::admission`] derives it, so a machine
    /// bound to another assistant is a different pair and the right allowed under the old one is
    /// over. Nothing is written and nothing is refused: an ending is the decision's to record when
    /// the next question meets it, and this only answers what the caller must do now.
    ///
    /// # Errors
    ///
    /// The record's own refusal.
    pub(crate) fn recheck(
        &self,
        peer: &Fingerprint,
        pair: &Pair,
        capability: Capability,
        now: Timestamp,
    ) -> Result<Recheck, RightsError> {
        let Some(record) = self.records.reread(peer)? else {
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

    /// The screen's own re-check: whether the pair still holds a live "see the screen" right.
    ///
    /// The layer names no capability of its own, which is what keeps a view's request from
    /// selecting one; see [`Self::standing`] for the answer.
    ///
    /// # Errors
    ///
    /// The record's own refusal.
    pub(crate) fn screen_standing(
        &self,
        peer: &Fingerprint,
        pair: &Pair,
        now: Timestamp,
    ) -> Result<Recheck, RightsError> {
        self.recheck(peer, pair, Capability::SEE_SCREEN, now)
    }

    /// The one admission every service asks: a fresh record, the pair it names, the decision.
    ///
    /// Only a pair nothing has named is [`Admission::Unbound`]; see
    /// [`crate::peer::QueueState::WaitingForPair`].
    fn admission(
        &self,
        peer: &Fingerprint,
        capability: Capability,
        floor: &dyn Floor,
        now: Timestamp,
        asked: Asked,
    ) -> Result<Admission, RightsError> {
        let Some(record) = self.records.reread(peer)? else {
            // No record is no acquaintance: the handshake would already have refused this
            // peer, so the answer is the one the authenticate step gives.
            return Ok(Admission::Refused(Refusal::NotPaired));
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
        )? {
            Decision::Allowed { right } => Ok(Admission::Allowed { pair, right, since }),
            Decision::Refused { refusal } => Ok(Admission::Refused(refusal)),
        }
    }

    /// The one decision, with the kind of request it answers: an act, or a listing.
    fn decide_asked(
        &self,
        question: &Question,
        floor: &dyn Floor,
        now: Timestamp,
        asked: Asked,
    ) -> Result<Decision, RightsError> {
        let acts = self.acts();
        let pair = &question.pair;
        let authenticated = match question.speaker {
            Speaker::Authenticated(peer) => peer == *pair.peer(),
            Speaker::Unauthenticated => false,
        };
        if !authenticated {
            return self.refuse(question, Refusal::NotAuthenticated, now, asked);
        }
        let record = self.records.reread(pair.peer())?;
        let Some(record) = record else {
            return self.refuse(question, Refusal::NotPaired, now, asked);
        };
        if let Some(untrusted) = record.untrusted(&self.records.limits()) {
            return self.refuse(question, untrusted.into(), now, asked);
        }
        if record
            .binding()
            .is_some_and(|binding| binding.fact().assistant() != pair.assistant())
        {
            return self.refuse(
                question,
                Refusal::NoRight {
                    capability: question.capability,
                },
                now,
                asked,
            );
        }
        // What this machine cannot carry out is the answer before anything the row says: a row may
        // be live, withdrawn, ended or absent, and none of it binds where the machine has nowhere to
        // put a message, a file or a screen. It is the floor step's answer — no person's act gives a
        // machine a supply it lacks — and it is recorded like every other refusal.
        if !self.supplies.serves(question.capability) {
            return self.refuse(
                question,
                Refusal::NotSupplied {
                    capability: question.capability,
                },
                now,
                asked,
            );
        }
        let Some(right) = record.right(pair, question.capability).cloned() else {
            return self.refuse(
                question,
                Refusal::NoRight {
                    capability: question.capability,
                },
                now,
                asked,
            );
        };
        match right.standing(now) {
            Standing::Live => {}
            Standing::Withdrawn(at) => {
                return self.refuse(question, Refusal::RightWithdrawn { at }, now, asked);
            }
            Standing::Ended(at) => {
                if right.ended_at().is_none() {
                    self.note_ending(pair, question.capability, now).map(drop)?;
                }
                return self.refuse(question, Refusal::RightEnded { at }, now, asked);
            }
        }
        // The floor is asked with no act lock held: a floor that blocks delays only its own
        // caller rather than every peer's decision, and a floor that panics is answered as a
        // refusal instead of poisoning the lock every later decision needs.
        drop(acts);
        let answer = panic::catch_unwind(AssertUnwindSafe(|| {
            floor.refuses(pair, question.capability)
        }));
        let _acts = self.acts();
        // A change to the right that landed while the floor was being asked wins over the floor's
        // answer: the record is read again, and a withdrawal, an ending, a rebind or a record that
        // no longer supports the pair is the answer.
        match self.recheck(pair.peer(), pair, question.capability, now)? {
            Recheck::Holds => {}
            Recheck::Withdrawn { at } => {
                return self.refuse(question, Refusal::RightWithdrawn { at }, now, asked);
            }
            Recheck::Ended { at } => {
                self.note_ending(pair, question.capability, now).map(drop)?;
                return self.refuse(question, Refusal::RightEnded { at }, now, asked);
            }
            // Another assistant is this machine's pair now, or the record stopped supporting the
            // pair altogether: either way the question's pair holds no right to reach the floor
            // with.
            Recheck::Rebound | Recheck::Gone => {
                return self.refuse(
                    question,
                    Refusal::NoRight {
                        capability: question.capability,
                    },
                    now,
                    asked,
                );
            }
        }
        match answer {
            Ok(None) => Ok(Decision::Allowed { right }),
            Ok(Some(reason)) => self.refuse(question, Refusal::Floor { reason }, now, asked),
            Err(_) => self.refuse(question, Refusal::FloorBroken, now, asked),
        }
    }

    /// Write the refusal down and answer it.
    ///
    /// A refusal the log cannot frame — an entry past the log's own entry cap — is answered
    /// anyway: nothing changes when a question is refused, so the answer does not depend on the
    /// record of it. Every other fault of the log is the log's and is propagated, so a refusal
    /// nobody could record is not silently answered as if it had been. A peer that keeps asking
    /// cannot take away a person's acts — the log's peer-driven part evicts the asking peer's own
    /// entries to make room, never a person's.
    ///
    /// A request that arrives with no record for the pair never reaches here: there is no pair
    /// to record against, so no row is written and the refusal is answered as it stands.
    fn refuse(
        &self,
        question: &Question,
        refusal: Refusal,
        now: Timestamp,
        asked: Asked,
    ) -> Result<Decision, RightsError> {
        let act = match asked {
            Asked::Act => Act::Refused {
                pair: question.pair.clone(),
                capability: question.capability,
                refusal: refusal.clone(),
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

    /// Create, widen or restore a right, on the authority the product names.
    ///
    /// A person's grant sets the term it names and becomes the row's issuer, so a
    /// guest assistant a person widens past "write to me" records that person's act.
    /// The default is not reachable here: its moments are a pair coming into being — a bind,
    /// whether the ceremony's or the product's, and a claim that names the pair — and
    /// [`Self::restore_trust`], so there is one path to its one act per pair. A grant for a pair
    /// the binding does not name is kept — a person's act is not unmade — and `Self::decide`
    /// refuses it while the machine is bound to another assistant; a move back to that assistant
    /// resumes the pair's rows.
    ///
    /// A capability this machine has no supply for is refused before anything is written, as
    /// [`RightsError::NotSupplied`]: no row, no entry, nothing changed.
    ///
    /// # Errors
    ///
    /// [`RightsError::Write`] for a write attributed to a peer — the one refusal a
    /// peer's word always gets — [`RightsError::NotSupplied`] for a capability this machine
    /// cannot serve, and the record's and the log's own errors.
    pub fn grant(
        &self,
        pair: &Pair,
        capability: Capability,
        by: Authority,
        term: Option<Duration>,
    ) -> Result<Right, RightsError> {
        let now = self.moment.now();
        let _acts = self.acts();
        match by {
            Authority::Peer(peer) => {
                let refusal = WriteRefusal::RemoteAuthority { peer };
                self.refuse_write(pair, capability, refusal.clone(), now)?;
                Err(refusal.into())
            }
            Authority::Person(person) => {
                if !self.supplies.serves(capability) {
                    return Err(RightsError::NotSupplied { capability });
                }
                self.write(pair, capability, Issuer::Person(person), term, now)
            }
        }
    }

    /// A person's grant: create, widen or restore the pair's row.
    fn write(
        &self,
        pair: &Pair,
        capability: Capability,
        issuer: Issuer,
        term: Option<Duration>,
        now: Timestamp,
    ) -> Result<Right, RightsError> {
        let record = self.paired(pair.peer())?;
        let expires_at = term.map(|term| now.plus(term));
        let (right, kind) = match record.right(pair, capability) {
            None => (
                Right::new(pair.assistant().clone(), capability, expires_at, issuer),
                GrantKind::Created,
            ),
            Some(existing) => {
                let kind = match existing.standing(now) {
                    Standing::Live => GrantKind::Widened,
                    Standing::Withdrawn(_) | Standing::Ended(_) => GrantKind::Restored,
                };
                (existing.clone().regranted(expires_at, issuer), kind)
            }
        };
        // The records' lock, then the entry, then the act. The lock is taken first so an act
        // that cannot have it is refused before anything is written; the entry comes before the
        // record so a crash may leave a recorded grant that did not land, never a grant nobody
        // recorded.
        let mut locked = self.records.locked(pair.peer(), Locking::Bounded)?;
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
        Ok(right)
    }

    /// Issue "write to me" for the pair unless the default already acted for it.
    ///
    /// This is the default's whole policy: one capability, once per pair, and again
    /// only when a person returns the machine from a withdrawn trust — which removes
    /// the rows and the marker, so the pair comes into being again. A row already on file
    /// is left as it stands — a person's, or the default's own from a crash before its
    /// marker: a live one is answered as the pair's, and a stopped one is answered as
    /// stopped, because the default never re-creates what a person withdrew or what a term
    /// ended.
    ///
    /// A machine with nowhere to put a message issues nothing and does not mark its one act
    /// spent: the right is still owed, so a machine restarted with a delivery sink grants it.
    fn issue_default(&self, pair: &Pair, now: Timestamp) -> Result<DefaultAct, RightsError> {
        if !self.supplies.serves(Capability::WRITE) {
            return Ok(DefaultAct::Unserved);
        }
        let record = self.paired(pair.peer())?;
        if record.default_spent(pair).is_some() {
            return Ok(DefaultAct::Spent);
        }
        // A row already on file is left as it stands — `DefaultAct::Held` says what the pair then
        // holds — and the marker records the default's one act as spent either way.
        let (right, kind) = match record.right(pair, Capability::WRITE) {
            Some(existing) => (existing.clone(), GrantKind::AlreadyHeld),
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
        // The lock, then the entry, then the two writes: the default's one act is its right and
        // its marker, and the entry that records it is written before either can land.
        let mut locked = self.records.locked(pair.peer(), Locking::Bounded)?;
        self.audit.append(&Entry {
            at: now,
            act: Act::Granted {
                pair: pair.clone(),
                capability: Capability::WRITE,
                // The row's own issuer: when a person already wrote this capability,
                // the default added nothing and the log must not attribute that
                // person's right to the default.
                issuer: right.issuer().clone(),
                expires_at: right.expires_at(),
                kind,
            },
        })?;
        if kind == GrantKind::Created {
            locked.put_right(right.clone())?;
        }
        locked.mark_default(pair, now)?;
        Ok(acted)
    }

    /// Issue the default for a pair that has just come into being.
    ///
    /// The machine runner calls this when the far side's claim arrives for a peer a person already
    /// paired: on a machine with no binding it is the only automatic act that names the pair
    /// ([`Self::bind`] is the product's, and the ceremony's bind issues the default itself). A
    /// product has no call here: the runner is the one path. The pair is the binding's whenever
    /// this machine decided one, and the caller's otherwise — the other side of a connection,
    /// where the pair comes from the claim. `None` means nothing was issued now: the default
    /// already acted for the pair, the pair's row was stopped, or this machine serves no
    /// "write to me" and its one act is still owed.
    pub(crate) fn on_acquaintance(
        &self,
        pair: &Pair,
        now: Timestamp,
    ) -> Result<Option<Right>, RightsError> {
        let _acts = self.acts();
        let pair = decided_pair(&self.paired(pair.peer())?, pair);
        Ok(issued(self.issue_default(&pair, now)?))
    }

    /// Decide the connection level for `peer`, and issue the default for the pair
    /// the binding makes.
    ///
    /// The binding is this machine's own decision; the other side is shown it as a
    /// claim and allows nothing on its strength. A new assistant is a new pair, which
    /// starts from the default and inherits nothing from the pair the machine left.
    pub fn bind(&self, peer: &Fingerprint, binding: Binding) -> Result<Option<Right>, RightsError> {
        let now = self.moment.now();
        let _acts = self.acts();
        let binding = binding.stamped(now);
        let pair = Pair::of_binding(*peer, &binding);
        self.paired(peer)?;
        self.records.set_binding(peer, binding)?;
        Ok(issued(self.issue_default(&pair, now)?))
    }

    /// A person withdraws a right. The next question about it is refused, with no new
    /// connection needed, and the row stays on file.
    ///
    /// A right already withdrawn is answered as it stands and nothing is recorded:
    /// a repeated withdrawal is not a new act.
    pub fn withdraw(
        &self,
        pair: &Pair,
        capability: Capability,
        by: PersonName,
    ) -> Result<Right, RightsError> {
        let now = self.moment.now();
        let _acts = self.acts();
        let record = self.paired(pair.peer())?;
        let Some(right) = record.right(pair, capability).cloned() else {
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
        self.audit.append(&Entry {
            at: now,
            act: Act::Withdrawn {
                pair: pair.clone(),
                capability,
                by,
            },
        })?;
        locked.put_right(right.clone())?;
        Ok(right)
    }

    /// A person withdraws trust in a whole machine: the rights it held are removed, its next
    /// handshake is refused, and the peer's runner stops reaching for it.
    ///
    /// Nothing on this call depends on who holds which handle. The runner reads the record
    /// from disk on every round — before a dial, before a handshake and while a connection is
    /// up — so a withdrawal written through this handle, another one, or the other process the
    /// self-update window keeps on this root stops it: the live connection is closed and the
    /// peer's runner ends with [`Refusal::TrustWithdrawn`] within one keeper round, which is
    /// at most `TRUST_POLL`. A pair no runner watches is not reached at all.
    ///
    /// The withdrawal is one record publish — the flag, the rights and the default
    /// markers together — so there is no state in which the trust is gone and the
    /// rights still stand. The count is how many rights rows this call read on its way
    /// in; the publish removes what its own re-read finds, which is the same set unless
    /// another writer added a row in between. A repeated withdrawal answers zero,
    /// because the first act removed them and its entry says how many. A right a newer
    /// build wrote for a capability this build does not know is removed by the same
    /// publish and is not counted, because this build cannot read the row.
    ///
    /// The binding stays: the key did not change, so a return needs no new
    /// comparison.
    pub fn withdraw_trust(&self, peer: &Fingerprint, by: PersonName) -> Result<usize, RightsError> {
        let now = self.moment.now();
        let _acts = self.acts();
        let record = self.existing(peer)?;
        if !record.is_paired() {
            return Err(RightsError::Refused(Refusal::NotPaired));
        }
        if record.is_withdrawn() {
            // The act is over and its entry says how many rows it removed. A record that
            // still holds rights under the flag — a hand edit that left them — is finished
            // here, and this call removed none.
            if !self
                .records
                .locked(peer, Locking::Bounded)?
                .withdraw_trust(now)?
            {
                return Err(RightsError::Refused(Refusal::NotPaired));
            }
            return Ok(0);
        }
        let rights = record.rights().len();
        // The lock, then the entry, then the withdrawal: the pair is stopped by the record, and
        // an act that cannot have the lock is refused before its entry names it. One publish is
        // what makes the withdrawal one act.
        let mut locked = self.records.locked(peer, Locking::Bounded)?;
        self.audit.append(&Entry {
            at: now,
            act: Act::TrustWithdrawn {
                peer: *peer,
                by,
                rights,
            },
        })?;
        if !locked.withdraw_trust(now)? {
            return Err(RightsError::Refused(Refusal::NotPaired));
        }
        drop(locked);
        Ok(rights)
    }

    /// A person restores a withdrawn machine: acquaintance returns with no new
    /// comparison, and the default issues again for the pair the machine is bound to.
    ///
    /// The pair is the binding's whenever this machine decided one — the same pair a
    /// question names — and the caller's otherwise, which is the other side of a
    /// connection, where the pair comes from the claim and is the person's act. A
    /// caller that passes a claim-derived pair after a rebind therefore cannot issue
    /// the default for a pair this machine is not bound to. Nothing a person granted
    /// before the withdrawal comes back.
    ///
    /// # One act, finished by calling again
    ///
    /// The return is the flag's clearing *and* the default's issue, and a caller that
    /// stops between them would leave a machine that came back with no right. So the
    /// act is over only when the default has acted for the pair: a call that finds
    /// the trust already restored and the default already issued answers
    /// [`RightsError::NotWithdrawn`], and a call that finds the trust restored and
    /// the default still owed issues it. A retry after a failure therefore finishes
    /// the act instead of reporting that it is over.
    ///
    /// The same finish applies to a pair whose trust was never withdrawn: a call for a
    /// machine this one trusts, whose default is still owed, issues the default and
    /// answers [`Restored`] with a `Granted` entry and no `TrustRestored` — the right is
    /// owed, and the return is the act that owes it. That entry names the row's own
    /// issuer: the default when the default created the right, the person when a row
    /// that person already wrote is reused.
    ///
    /// [`Restored::default`] says which of these happened rather than leaving a `None` to mean
    /// several: [`DefaultAct::Held`] for a right the pair holds now — one this act created, or one
    /// already on file — [`DefaultAct::Stopped`] for a row a person withdrew or a term ended,
    /// [`DefaultAct::Spent`] for a pair the default had already acted for, and
    /// [`DefaultAct::Unserved`] for a machine that serves no "write to me". Nothing is marked in
    /// the last case, so the default's one act is still owed and the same call on a machine that
    /// has a delivery sink finishes it.
    ///
    /// # What still stands
    ///
    /// The pairing attempt lock is a separate person act, so the return does not
    /// clear it. When it still closes the pair — the machine failed its comparisons
    /// three times — every question about it is refused as untrusted however the
    /// return went, and [`Restored::closed`] says so plainly instead of answering a
    /// right that cannot be used.
    ///
    /// # Errors
    ///
    /// [`RightsError::Refused`] for a machine this one never paired,
    /// [`RightsError::NotWithdrawn`] for a return that is over, and the record's and
    /// the log's own errors.
    pub fn restore_trust(&self, pair: &Pair, by: PersonName) -> Result<Restored, RightsError> {
        let now = self.moment.now();
        let _acts = self.acts();
        let record = self.existing(pair.peer())?;
        if !record.is_paired() {
            return Err(RightsError::Refused(Refusal::NotPaired));
        }
        let pair = decided_pair(&record, pair);
        if record.is_withdrawn() {
            let mut locked = self.records.locked(pair.peer(), Locking::Bounded)?;
            self.audit.append(&Entry {
                at: now,
                act: Act::TrustRestored {
                    peer: *pair.peer(),
                    by,
                },
            })?;
            locked.restore_trust()?;
        } else if record.default_spent(&pair).is_some() {
            return Err(RightsError::NotWithdrawn { peer: *pair.peer() });
        }
        let default = self.issue_default(&pair, now)?;
        let record = self.existing(pair.peer())?;
        let limits = self.records.limits();
        let closed = (record.failures() >= limits.max_failures()).then_some(Closed {
            failures: record.failures(),
            max_failures: limits.max_failures(),
        });
        Ok(Restored { default, closed })
    }

    /// A person clears the pairing attempt lock: the failures and any unfinished
    /// attempt, not the pairing and not a right.
    ///
    /// A lock with nothing to clear is answered as cleared and records nothing: an
    /// act that changed nothing is not an act, and the log is the record of what
    /// happened.
    pub fn clear_attempt_lock(
        &self,
        peer: &Fingerprint,
        by: PersonName,
    ) -> Result<(), RightsError> {
        let now = self.moment.now();
        let _acts = self.acts();
        let record = self.existing(peer)?;
        if record.failures() == 0 && record.attempt().is_none() {
            return Ok(());
        }
        let mut locked = self.records.locked(peer, Locking::Bounded)?;
        self.audit.append(&Entry {
            at: now,
            act: Act::AttemptLockCleared { peer: *peer, by },
        })?;
        locked.clear()?;
        Ok(())
    }

    /// Record every right whose term has passed, answering how many rows the sweep marked ended.
    ///
    /// The machine runner calls this at start-up and on its own cadence, so a term that
    /// passes with no question asked still leaves a record. A product has no call here. The sweep
    /// walks the records directory, not this handle's loaded copy, so a record another process on
    /// the same root wrote has its lapsed rights ended here too. One peer the sweep cannot read
    /// does not stop it for the rest: the first refusal is answered after every other peer has been
    /// tried, as [`crate::peer::RecordStore::prune_expired`] answers its own. An ending whose
    /// record has gone before the row could be marked is not counted, because there is no record
    /// left to carry the row; the ending itself is written whatever the log holds, so it never
    /// refuses for want of room.
    pub(crate) fn end_expired(&self, now: Timestamp) -> Result<usize, RightsError> {
        let _acts = self.acts();
        let mut ended = 0;
        let mut first_error = None;
        let peers = match self.records.listed() {
            Ok(peers) => peers,
            Err(error) => return Err(RightsError::Record(error)),
        };
        for peer in peers {
            let record = match self.records.reread(&peer) {
                Ok(Some(record)) => record,
                Ok(None) => continue,
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(RightsError::Record(error));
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

    /// Every row on file for one pair, read fresh.
    ///
    /// This is the record's answer and not a statement about what is live: the rows as the record
    /// holds them, with their issuers, terms and standings — including a row a person withdrew or a
    /// term ended, and one whose capability this machine cannot serve. [`Self::live`] is the view of
    /// what the pair may do here now.
    pub fn rights(&self, pair: &Pair) -> Result<Vec<Right>, RightsError> {
        Ok(self
            .records
            .reread(pair.peer())?
            .map(|record| record.rights_of(pair).cloned().collect())
            .unwrap_or_default())
    }

    /// The rows of one pair that are live for this machine, read fresh: `live_rows` is the rule.
    pub fn live(&self, pair: &Pair) -> Result<Vec<Right>, RightsError> {
        let now = self.moment.now();
        Ok(self
            .records
            .reread(pair.peer())?
            .map(|record| live_rows(record.rights_of(pair), self.supplies, now))
            .unwrap_or_default())
    }

    /// Where one row stands now, read against this machine's clock.
    ///
    /// The same rule [`Self::live`] applies to a whole pair, asked about one row a product is
    /// showing.
    #[must_use]
    pub fn standing(&self, right: &Right) -> Standing {
        right.standing(self.moment.now())
    }

    /// The log this decision writes.
    ///
    /// Crate-internal: the product reads the same log through
    /// [`Machine::audit`](crate::peer::Machine::audit), so the one path a caller names is the
    /// machine's.
    #[must_use]
    pub(crate) const fn audit(&self) -> &AuditLog {
        &self.audit
    }

    /// The pair this machine decided for `peer`, read fresh.
    ///
    /// The product asks with this on the machine that made the decision, so the pair a
    /// question names is that decision and not a label from a message. A machine that has bound
    /// itself to the assistant its claim names answers that binding; one that has not answers
    /// `None`, and the pair is then the one its person names from the claim —
    /// [`Pair::of_claim`] — which is the person's act and not the crate's.
    pub fn bound_pair(&self, peer: &Fingerprint) -> Result<Option<Pair>, RightsError> {
        let Some(record) = self.records.reread(peer)? else {
            return Ok(None);
        };
        Ok(record
            .binding()
            .map(|binding| Pair::of_binding(*peer, binding)))
    }

    /// Write a refused write down; a log that cannot take the entry changes nothing, because
    /// the refusal is the answer either way.
    fn refuse_write(
        &self,
        pair: &Pair,
        capability: Capability,
        reason: WriteRefusal,
        now: Timestamp,
    ) -> Result<(), RightsError> {
        self.record_softly(&Entry {
            at: now,
            act: Act::WriteRefused {
                pair: pair.clone(),
                capability,
                reason,
            },
        })
        .map(drop)
    }

    /// Append a peer-driven entry, answering whether the log took it.
    ///
    /// An entry the log refuses for its size is nothing to record rather than a failure: a refusal
    /// is answered either way, and an ending is a fact of the clock.
    fn record_softly(&self, entry: &Entry) -> Result<bool, RightsError> {
        match self.audit.append(entry) {
            Ok(()) => Ok(true),
            Err(AuditError::TooLarge { .. }) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Write down an ending a question or a sweep noticed: the lock, the entry, the row.
    ///
    /// The entry comes before the row, like every other act: a crash may leave an ending the row
    /// does not show, never a row whose ending nobody recorded. An entry the log cannot take leaves
    /// the row unmarked — the right refuses either way, because its term passed — and a
    /// lock another writer holds this instant defers both to the next question, because a fact
    /// and its report are written together or not at all.
    ///
    /// Answers whether the row was stamped ended: `false` is one it did not mark — the log did not
    /// take the entry, so neither the entry nor the row is written; another writer held the
    /// lock, so both are deferred; or the record no longer carries a row that stands ended, where
    /// neither the entry nor the row is written — which a sweep must not count.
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
        // The record under this lock is the one the act decides on: a right another process ended
        // first is not ended again, so the audit says it happened once.
        if !locked.ends(pair, capability, now)? {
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

    /// The peer's record, read fresh, held to being a pair this machine may write
    /// rights for: paired, and not withdrawn.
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

    /// The peer's record, read fresh, whatever state it is in.
    fn existing(&self, peer: &Fingerprint) -> Result<PeerRecord, RightsError> {
        self.records
            .reread(peer)?
            .ok_or(RightsError::Refused(Refusal::NotPaired))
    }
}

/// The pair this machine decided for `record`'s machine, when it decided one; the
/// caller's pair otherwise.
///
/// The binding is this machine's own record of the pair, so on a machine that bound the peer the
/// pair a default is issued for is the binding's and never a label a caller passed. A machine that
/// has not bound itself has no binding, and its pair is the one the far side's claim names.
fn decided_pair(record: &PeerRecord, pair: &Pair) -> Pair {
    record.binding().map_or_else(
        || pair.clone(),
        |binding| Pair::of_binding(*pair.peer(), binding),
    )
}

/// The rows that are live for this machine: a standing of live and a capability it can serve.
///
/// The one rule behind [`Rights::live`] and [`crate::peer::PeerState::live_rights`], so the two
/// surfaces cannot answer differently about one record.
pub(crate) fn live_rows<'a>(
    rows: impl Iterator<Item = &'a Right>,
    supplies: Supplies,
    now: Timestamp,
) -> Vec<Right> {
    rows.filter(|right| supplies.serves(right.capability()))
        .filter(|right| matches!(right.standing(now), Standing::Live))
        .cloned()
        .collect()
}

/// The right a default act left the pair holding, when it left one: what the two callers that
/// answer a right — [`Rights::bind`] and [`Rights::on_acquaintance`] — report, while
/// [`Rights::restore_trust`] answers the whole [`DefaultAct`].
fn issued(act: DefaultAct) -> Option<Right> {
    match act {
        DefaultAct::Held(right) => Some(right),
        DefaultAct::Stopped | DefaultAct::Spent | DefaultAct::Unserved => None,
    }
}

/// Why a write or a question could not be answered.
#[derive(Debug)]
#[non_exhaustive]
pub enum RightsError {
    /// The record could not be read or written.
    Record(RecordError),
    /// The log could not be read or written.
    Audit(AuditError),
    /// The pair is not working, in the one vocabulary: not paired, trust withdrawn, or a
    /// record that cannot be read.
    Refused(Refusal),
    /// The peer's trust is not withdrawn and the return's default has already acted
    /// for the pair, so the return is over.
    NotWithdrawn { peer: Fingerprint },
    /// The write was refused before it changed anything; the log has the reason.
    Write(WriteRefusal),
    /// There is no such right on file to withdraw.
    NoSuchRight { pair: Pair, capability: Capability },
    /// The machine has no supply for it: a person's act cannot change it.
    ///
    /// Nothing was written and nothing recorded, deliberately: the log records what happened between
    /// a pair, and this is a fact about this machine's own configuration — a grant the product
    /// wired nothing for, not an authorisation event about the peer. A write a peer attempted is
    /// recorded, because that one is about the pair; this one is not.
    NotSupplied { capability: Capability },
}

impl RightsError {
    /// Whether this is a fault of the moment that another attempt may pass, rather than a
    /// decision a person must act on.
    ///
    /// The name and the rule are [`RecordError::deferrable`]'s, so one word means one thing
    /// across the crate: the two refusals this layer carries ([`Self::Record`], [`Self::Audit`])
    /// defer exactly when the refusal inside them does, and every decision it makes itself — a
    /// pair that is not paired, a trust that is withdrawn or was never withdrawn, a write it
    /// refused, a right it holds no row for, a capability this machine cannot serve — is not
    /// deferrable.
    #[must_use]
    pub fn deferrable(&self) -> bool {
        match self {
            Self::Record(error) => error.deferrable(),
            Self::Audit(error) => error.deferrable(),
            Self::Refused(_)
            | Self::NotWithdrawn { .. }
            | Self::Write(_)
            | Self::NoSuchRight { .. }
            | Self::NotSupplied { .. } => false,
        }
    }
}

impl fmt::Display for RightsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Record(error) => write!(f, "{error}"),
            Self::Audit(error) => write!(f, "{error}"),
            Self::Refused(refusal) => refusal.fmt(f),
            Self::NotWithdrawn { peer } => write!(
                f,
                "this machine's trust in {peer:?} is not withdrawn, and the return's default already acted for the pair"
            ),
            Self::Write(refusal) => write!(f, "{refusal}"),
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
        }
    }
}

impl std::error::Error for RightsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Record(error) => Some(error),
            Self::Audit(error) => Some(error),
            Self::Refused(_)
            | Self::NotWithdrawn { .. }
            | Self::Write(_)
            | Self::NoSuchRight { .. }
            | Self::NotSupplied { .. } => None,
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

impl From<WriteRefusal> for RightsError {
    fn from(refusal: WriteRefusal) -> Self {
        Self::Write(refusal)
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
    /// Whether a person's act can change this: the one question every failure answers the same way.
    ///
    /// A fault [`Self::deferrable`] calls the moment's is the machine's to retry; a trust that is
    /// not withdrawn and a capability this machine cannot serve are not a person's to mend.
    /// Everything else is a person's to repair.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Refused(refusal) => refusal.person_can_help(),
            Self::Record(error) => error.person_can_help(),
            Self::Audit(error) => error.person_can_help(),
            Self::Write(refusal) => refusal.person_can_help(),
            Self::NotWithdrawn { .. } | Self::NotSupplied { .. } => false,
            _ => !self.deferrable(),
        }
    }
}
