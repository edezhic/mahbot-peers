//! The decision: may this connection, under this pair's label, exercise this operation on this
//! machine now?
//!
//! One order and no other: authenticate, the library's supply check (an operation this machine
//! has no supply for is refused as the floor step's answer before the right is read), right, the
//! floor; a product's supply may then refuse the request it was handed. The product declares the
//! right names it uses and maps each guarded operation to one of them when it opens the machine.
//! Only this machine's own person writes; the record is re-read before every question and every
//! write. Events for the acts and refusals are best-effort, emitted outside the library's locks
//! and only for what the record changed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::panic::{self, AssertUnwindSafe};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;

use crate::identity::{Fingerprint, PublicKey};
use crate::peer::access::{Binding, MAX_RIGHTS, Pair, PersonName, Right, RightName, Standing};
use crate::peer::actions::ActionError;
use crate::peer::connect::{Connections, ConnectionsLink, RecordFault};
use crate::peer::event;
use crate::peer::folder::FolderName;
use crate::peer::forget::{Epoch, Forgetting, Stale};
use crate::peer::held::Projection;
use crate::peer::messages::MessageError;
use crate::peer::moment::Moment;
use crate::peer::record::{
    Cleared, MAX_DURATION, PeerRecord, RecordError, RecordStore, Timestamp, Untrusted,
};
use crate::peer::store::Locking;
use crate::retry::Retry;

/// One operation this library guards with a right the product names.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Operation {
    ReceiveMessage,
    RunAction,
    ListFolderNames,
    ListFolder,
    ReadFile,
    FetchFile,
    WriteFile,
    ReplaceFile,
    DeleteFile,
    RenameFile,
    OpenStream,
    ReceiveAttachments,
}

impl Operation {
    pub(crate) const ALL: [Self; 12] = [
        Self::ReceiveMessage,
        Self::RunAction,
        Self::ListFolderNames,
        Self::ListFolder,
        Self::ReadFile,
        Self::FetchFile,
        Self::WriteFile,
        Self::ReplaceFile,
        Self::DeleteFile,
        Self::RenameFile,
        Self::OpenStream,
        Self::ReceiveAttachments,
    ];
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ReceiveMessage => "receiving a message",
            Self::RunAction => "an action",
            Self::ListFolderNames => "listing the folder names",
            Self::ListFolder => "listing a folder",
            Self::ReadFile => "reading a file",
            Self::FetchFile => "fetching a file",
            Self::WriteFile => "writing a file",
            Self::ReplaceFile => "replacing a file",
            Self::DeleteFile => "deleting a file",
            Self::RenameFile => "renaming a file",
            Self::OpenStream => "a byte stream",
            Self::ReceiveAttachments => "receiving a message's attachments",
        })
    }
}

const _: () = assert!(
    !Operation::ALL.is_empty() && Operation::ALL.len() <= u16::BITS as usize,
    "one supply bit per guarded operation"
);

/// The rights a product declares and which of them each guarded operation needs. Built with
/// `right` and `operation`, then handed to `MachineConfig::rights`; `Machine::open` refuses a
/// duplicate name, a count over [`MAX_RIGHTS`], or an operation mapped to a name it did not
/// declare.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RightsConfig {
    rights: Vec<RightName>,
    operations: BTreeMap<Operation, RightName>,
}

impl RightsConfig {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Declare one right name.
    #[must_use]
    pub fn right(mut self, right: RightName) -> Self {
        self.rights.push(right);
        self
    }

    /// Say which of the declared rights `operation` needs; a later mapping of the same operation
    /// replaces the earlier one.
    #[must_use]
    pub fn operation(mut self, operation: Operation, right: RightName) -> Self {
        self.operations.insert(operation, right);
        self
    }

    pub(crate) fn right_for(&self, operation: Operation) -> Option<&RightName> {
        self.operations.get(&operation)
    }

    pub(crate) fn validate(&self) -> Result<(), RightsConfigError> {
        if self.rights.len() > MAX_RIGHTS {
            return Err(RightsConfigError::TooManyRights { limit: MAX_RIGHTS });
        }
        let mut seen = BTreeSet::new();
        for right in &self.rights {
            if !seen.insert(right) {
                return Err(RightsConfigError::DuplicateRight {
                    right: right.clone(),
                });
            }
        }
        for (operation, right) in &self.operations {
            if !seen.contains(right) {
                return Err(RightsConfigError::UndeclaredRight {
                    operation: *operation,
                    right: right.clone(),
                });
            }
        }
        Ok(())
    }

    pub(crate) fn declares(&self, right: &RightName) -> bool {
        self.rights.contains(right)
    }

    /// Whether any operation mapped to `right` has a supply on this machine.
    pub(crate) fn supplied(&self, supplies: Supplies, right: &RightName) -> bool {
        self.operations
            .iter()
            .any(|(operation, name)| name == right && supplies.serves(*operation))
    }
}

/// A rights configuration `Machine::open` refuses.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RightsConfigError {
    DuplicateRight {
        right: RightName,
    },
    TooManyRights {
        limit: usize,
    },
    UndeclaredRight {
        operation: Operation,
        right: RightName,
    },
}

impl RightsConfigError {
    /// A configuration the host passed is fixed by changing it, so a retry cannot help.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        Retry::Never
    }

    /// The host chose the names and the mapping; no person's act on a pair can mend it.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        false
    }
}

impl fmt::Display for RightsConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateRight { right } => write!(f, "the right `{right}` is declared twice"),
            Self::TooManyRights { limit } => {
                write!(f, "more than {limit} rights are declared")
            }
            Self::UndeclaredRight { operation, right } => write!(
                f,
                "`{operation}` is mapped to `{right}`, which the product did not declare"
            ),
        }
    }
}

impl std::error::Error for RightsConfigError {}

pub use crate::peer::refusal::Step;

pub use crate::peer::refusal::Refusal;

/// Crate-visible only: a consumer cannot name it, and only the rig builds one by hand.
#[cfg_attr(not(feature = "internals"), allow(dead_code))]
pub(crate) mod decision {
    use crate::identity::Fingerprint;
    use crate::peer::access::{Pair, Right};

    use super::{Operation, Refusal};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Speaker {
        Authenticated(Fingerprint),
        Unauthenticated,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Question {
        pub speaker: Speaker,
        pub pair: Pair,
        pub operation: Operation,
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

/// The receiver's side: the same fixed order and the same record as `decide`, and the
/// operation is the layer's, never the body's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Admission {
    Allowed {
        pair: Pair,
        right: Right,
        since: Option<Timestamp>,
    },
    Unbound,
    Refused(Refusal),
    /// A forget overtook the decision: answer nothing.
    Stale,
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

/// The product supplies it; it can only refuse what a right already gives, and a refusal is
/// not a withdrawal. It is asked with the pair and the right's name, inline on whatever thread is
/// deciding the request and with no library lock held; it may be called concurrently from several
/// threads and must synchronize its own state, and must not block the runtime driving the machine
/// (blocking on the host's own worker thread is fine).
pub trait Floor: Send + Sync {
    fn refuses(&self, pair: &Pair, right: &RightName) -> Option<String>;
}

impl<F> Floor for F
where
    F: Fn(&Pair, &RightName) -> Option<String> + Send + Sync,
{
    fn refuses(&self, pair: &Pair, right: &RightName) -> Option<String> {
        self(pair, right)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoFloor;

impl Floor for NoFloor {
    fn refuses(&self, _pair: &Pair, _right: &RightName) -> Option<String> {
        None
    }
}

/// One bit per guarded operation a product's supplies serve: an operation with no supply behind
/// it is refused as unsupplied before any right is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Supplies(u16);

impl Supplies {
    // Only the internals constructor reads `ALL`; the crate builds supplies per operation.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) const ALL: Self = Self(u16::MAX >> (u16::BITS as usize - Operation::ALL.len()));

    pub(crate) const NONE: Self = Self(0);

    #[must_use]
    pub(crate) const fn serves(self, operation: Operation) -> bool {
        self.0 & (1 << operation as usize) != 0
    }

    #[must_use]
    pub(crate) const fn with(mut self, operation: Operation, supplied: bool) -> Self {
        let bit = 1u16 << operation as usize;
        if supplied {
            self.0 |= bit;
        } else {
            self.0 &= !bit;
        }
        self
    }

    pub(crate) const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// The operations the message layer supplies.
    pub(crate) const fn messages(deliveries: bool, attachments: bool) -> Self {
        Self::NONE
            .with(Operation::ReceiveMessage, deliveries)
            .with(Operation::ReceiveAttachments, attachments)
    }

    /// The operations the action layer supplies.
    pub(crate) const fn actions(executor: bool) -> Self {
        Self::NONE.with(Operation::RunAction, executor)
    }

    /// The folder operations the folder layer supplies.
    pub(crate) const fn folders(folders: bool) -> Self {
        Self::NONE
            .with(Operation::ListFolderNames, folders)
            .with(Operation::ListFolder, folders)
            .with(Operation::ReadFile, folders)
            .with(Operation::FetchFile, folders)
            .with(Operation::WriteFile, folders)
            .with(Operation::ReplaceFile, folders)
            .with(Operation::DeleteFile, folders)
            .with(Operation::RenameFile, folders)
    }

    /// The operations the stream layer supplies.
    pub(crate) const fn streams(handler: bool) -> Self {
        Self::NONE.with(Operation::OpenStream, handler)
    }
}

/// Cheap to clone: the record is a handle, built from one storage.
#[derive(Clone)]
pub struct Rights {
    records: RecordStore,
    supplies: Supplies,
    config: RightsConfig,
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
    /// The machine this handle belongs to, once a machine is built over it, so a person's forget
    /// reaches every layer.
    machine: Arc<Mutex<Option<Weak<dyn Forgetting>>>>,
}

impl Rights {
    #[must_use]
    pub(crate) fn new(
        records: RecordStore,
        supplies: Supplies,
        config: RightsConfig,
        moment: Arc<dyn Moment>,
    ) -> Self {
        let changes = records.changes();
        Self {
            records,
            supplies,
            config,
            moment,
            acts: Arc::new(Mutex::new(())),
            changes,
            connections: ConnectionsLink::default(),
            machine: Arc::new(Mutex::new(None)),
        }
    }

    /// The right name the product mapped to `operation`, if any.
    pub(crate) fn right_for(&self, operation: Operation) -> Option<&RightName> {
        self.config.right_for(operation)
    }

    /// Whether this machine's product declared `right`. A stored right whose name is no longer
    /// declared unlocks nothing and is not live.
    #[must_use]
    pub fn declares(&self, right: &RightName) -> bool {
        self.config.declares(right)
    }

    /// Point this handle at the machine's connections, so every record read it makes is paced by
    /// the pair's recovery policy.
    pub(crate) fn attach_connections(&self, connections: &Arc<Connections>) {
        self.connections.attach(connections);
    }

    /// Point this handle at its machine, so a person's forget clears every layer as well as the
    /// record.
    pub(crate) fn attach_machine(&self, inner: Weak<dyn Forgetting>) {
        *self
            .machine
            .lock()
            .expect("the machine link is not poisoned") = Some(inner);
    }

    /// A person's act: erase every durable record this machine keeps for `peer` and clear every
    /// in-memory trace of it, without a wire message and without marking a rights change. The
    /// forgetting token is held until this call returns, so no operation captures the new epoch
    /// before the act lands; a handle with no machine has nothing to clear and refuses as not
    /// paired.
    ///
    /// The act does not wait for callbacks already entered: a step that had already passed its
    /// check before the generation advanced may finish, including its callback or outgoing frame,
    /// but writes nothing durable for the pair and does not disturb a pair paired again afterwards.
    /// A fingerprint the machine holds nothing for still advances its generation, so work already
    /// in flight for it is refused, and answers not paired.
    pub fn forget(&self, peer: &Fingerprint) -> Result<(), RightsError> {
        let Some(inner) = self
            .machine
            .lock()
            .expect("the machine link is not poisoned")
            .as_ref()
            .and_then(Weak::upgrade)
        else {
            return Err(RightsError::Refused(Refusal::NotPaired));
        };
        let _token = self.records.begin_forget(peer);
        let result = inner.forget_pair(peer);
        if result.is_ok() {
            event::forgotten(peer);
        }
        result
    }

    /// The peer runner wakes on this when a right of `peer` changed and the projection must be
    /// pushed.
    pub(crate) fn changes(&self) -> Arc<crate::peer::held::Changes> {
        Arc::clone(&self.changes)
    }

    /// Capture `peer`'s current epoch for work that may race a forget.
    #[must_use]
    pub(crate) fn epoch(&self, peer: &Fingerprint) -> Epoch {
        self.records.epoch(peer)
    }

    /// Refuse stale work once a forget overtook `epoch`.
    fn current(epoch: &Epoch) -> Result<(), RightsError> {
        epoch
            .apply(|| ())
            .map_err(|Stale| RightsError::Refused(Refusal::NotPaired))
    }

    /// Whether the store holds any record for `peer`, readable or damaged.
    #[must_use]
    pub(crate) fn present(&self, peer: &Fingerprint) -> bool {
        self.records.present(peer)
    }

    /// Record that this peer's granted set changed, so a live connection pushes the new
    /// projection. A change made through any layer's `Rights` wakes the same signal; a forget
    /// overtaking `epoch` writes nothing.
    pub(crate) fn mark_changed(&self, epoch: &Epoch) {
        self.changes.mark(epoch);
    }

    /// Wake the peer runner only when the pair's granted set changed between the two snapshots.
    fn mark_if_changed(
        &self,
        before: Option<Projection>,
        after: Option<Projection>,
        epoch: &Epoch,
    ) {
        let changed = match (before, after) {
            (None, None) => false,
            (Some(before), Some(after)) => !before.same_grants_as(&after),
            _ => true,
        };
        if changed {
            self.mark_changed(epoch);
        }
    }

    /// What this machine grants `peer` under the pair the connection serves, as the granting
    /// machine sees it now; `None` when there is no trusted, paired record, and empty when the
    /// trust is withdrawn.
    pub(crate) fn projection(&self, peer: &Fingerprint) -> Option<Projection> {
        let record = self.reread(peer).ok()??;
        crate::peer::held::Projection::of(
            &record,
            &self.records.limits(),
            self.moment.now(),
            &self.config,
            self.supplies,
        )
    }

    fn acts(&self) -> MutexGuard<'_, ()> {
        self.acts.lock().expect("the act lock is not poisoned")
    }

    /// A refusal is emitted as an event before it is returned; an allowance is not, because it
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
        self.decide_question(question, floor, now, None)
    }

    /// The peer's record, asked of the machine's one paced read: a failed read is folded into the
    /// pair's recovery episode, so the record is not read again until the policy's wait is over,
    /// and a read inside that wait answers the fault already filed without touching the storage.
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
    /// a pair. A right is an inbound grant, never a permission this machine needs in order to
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
    /// closed it, which is `Refusal::Closed`. A message with attachments is admitted under
    /// `ReceiveMessage` first and then under `ReceiveAttachments`, so the refusal names the
    /// operation that refused.
    pub(crate) fn may_take_message(
        &self,
        epoch: &Epoch,
        floor: &dyn Floor,
        now: Timestamp,
    ) -> Result<Admission, RightsError> {
        self.admission(
            epoch,
            Operation::ReceiveMessage,
            Wanted::Mapped,
            floor,
            now,
            None,
        )
    }

    /// The attachments operation a message with attachments needs beside `ReceiveMessage`.
    pub(crate) fn may_take_attachments(
        &self,
        epoch: &Epoch,
        floor: &dyn Floor,
        now: Timestamp,
    ) -> Result<Admission, RightsError> {
        self.admission(
            epoch,
            Operation::ReceiveAttachments,
            Wanted::Mapped,
            floor,
            now,
            None,
        )
    }

    /// The operation is fixed here and never comes from the action's body.
    pub(crate) fn may_run_action(
        &self,
        epoch: &Epoch,
        floor: &dyn Floor,
        now: Timestamp,
    ) -> Result<Admission, RightsError> {
        self.admission(
            epoch,
            Operation::RunAction,
            Wanted::Mapped,
            floor,
            now,
            None,
        )
    }

    /// Listing the folder names, listing, reading or fetching a peer's folder, and writing,
    /// replacing, deleting or renaming in it are guarded by the operation's right. The folder is
    /// named so a refusal event carries it; a folder-name listing names none.
    pub(crate) fn may_folder(
        &self,
        epoch: &Epoch,
        operation: Operation,
        floor: &dyn Floor,
        now: Timestamp,
        folder: Option<&FolderName>,
    ) -> Result<Admission, RightsError> {
        self.admission(epoch, operation, Wanted::Mapped, floor, now, folder)
    }

    /// A byte stream's request carries the right name its opener needs; the receiver checks the
    /// name is one it declared and the pair holds it.
    pub(crate) fn may_open_stream(
        &self,
        epoch: &Epoch,
        right: &RightName,
        floor: &dyn Floor,
        now: Timestamp,
    ) -> Result<Admission, RightsError> {
        self.admission(
            epoch,
            Operation::OpenStream,
            Wanted::Named(right),
            floor,
            now,
            None,
        )
    }

    /// A live byte stream asks this on its `TRUST_POLL` cadence, because the right that allows it
    /// must stop it. The decision asks it after the floor, so a change that landed meanwhile wins.
    pub(crate) fn recheck(
        &self,
        peer: &Fingerprint,
        pair: &Pair,
        right: &RightName,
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
        let Some(right) = record.right(pair, right) else {
            return Ok(Recheck::Gone);
        };
        Ok(match right.standing(now) {
            Standing::Live => Recheck::Holds,
            Standing::Withdrawn(at) => Recheck::Withdrawn { at },
            Standing::Ended(at) => Recheck::Ended { at },
        })
    }

    /// Only a pair nothing has named is `Admission::Unbound`.
    fn admission(
        &self,
        epoch: &Epoch,
        operation: Operation,
        wanted: Wanted<'_>,
        floor: &dyn Floor,
        now: Timestamp,
        folder: Option<&FolderName>,
    ) -> Result<Admission, RightsError> {
        let peer = epoch.peer();
        let Some(record) = self.reread(peer)? else {
            if epoch.stale() {
                return Ok(Admission::Stale);
            }
            return Ok(Admission::Refused(self.records.absent(peer).into()));
        };
        if epoch.stale() {
            return Ok(Admission::Stale);
        }
        let pair = record.pair();
        let since = record.last_withdrawn_at();
        let Some(pair) = pair else {
            return Ok(Admission::Unbound);
        };
        let (decision, ended, right) = self.decide_core(Core {
            speaker: Speaker::Authenticated(*peer),
            pair: &pair,
            operation,
            wanted,
            floor,
            now,
            epoch,
        })?;
        if epoch.stale() {
            return Ok(Admission::Stale);
        }
        Self::record_decision(&pair, operation, right.as_ref(), ended, &decision, folder);
        match decision {
            Decision::Allowed { right } => Ok(Admission::Allowed { pair, right, since }),
            Decision::Refused { refusal } => Ok(Admission::Refused(refusal)),
        }
    }

    /// A refusal and an ending are emitted as events after the locks they were decided under are
    /// released, and only for what the record actually changed.
    fn decide_question(
        &self,
        question: &Question,
        floor: &dyn Floor,
        now: Timestamp,
        folder: Option<&FolderName>,
    ) -> Result<Decision, RightsError> {
        let epoch = self.records.epoch(question.pair.peer());
        let (decision, ended, right) = self.decide_core(Core {
            speaker: question.speaker,
            pair: &question.pair,
            operation: question.operation,
            wanted: Wanted::Mapped,
            floor,
            now,
            epoch: &epoch,
        })?;
        if epoch.stale() {
            return Ok(Decision::Refused {
                refusal: Refusal::NotPaired,
            });
        }
        Self::record_decision(
            &question.pair,
            question.operation,
            right.as_ref(),
            ended,
            &decision,
            folder,
        );
        Ok(decision)
    }

    fn record_decision(
        pair: &Pair,
        operation: Operation,
        right: Option<&RightName>,
        ended: bool,
        decision: &Decision,
        folder: Option<&FolderName>,
    ) {
        if ended && let Some(right) = right {
            event::ended(pair, right);
        }
        if let Decision::Refused { refusal } = decision {
            event::refused(pair, right, operation, refusal, folder);
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one decision reads authenticate, supply, right, floor and recheck in one order"
    )]
    fn decide_core(
        &self,
        core: Core<'_>,
    ) -> Result<(Decision, bool, Option<RightName>), RightsError> {
        let Core {
            speaker,
            pair,
            operation,
            wanted,
            floor,
            now,
            epoch,
        } = core;
        let acts = self.acts();
        let refuse = |refusal: Refusal| (Decision::Refused { refusal }, false, None);
        let authenticated = match speaker {
            Speaker::Authenticated(peer) => peer == *pair.peer(),
            Speaker::Unauthenticated => false,
        };
        if !authenticated {
            return Ok(refuse(Refusal::NotAuthenticated));
        }
        let Some(record) = self.reread(pair.peer())? else {
            return Ok(refuse(self.records.absent(pair.peer()).into()));
        };
        if let Some(untrusted) = record.untrusted(&self.records.limits()) {
            return Ok(refuse(untrusted.into()));
        }
        // What this machine cannot carry out is the floor step's answer before anything the right
        // says: no person's act gives a machine a supply it lacks.
        if !self.supplies.serves(operation) {
            return Ok((
                Decision::Refused {
                    refusal: Refusal::NotSupplied { operation },
                },
                false,
                None,
            ));
        }
        let name = match wanted {
            Wanted::Mapped => match self.config.right_for(operation) {
                Some(right) => right.clone(),
                None => {
                    return Ok((
                        Decision::Refused {
                            refusal: Refusal::Unmapped { operation },
                        },
                        false,
                        None,
                    ));
                }
            },
            Wanted::Named(right) => {
                if self.config.right_for(operation).is_none() {
                    return Ok((
                        Decision::Refused {
                            refusal: Refusal::Unmapped { operation },
                        },
                        false,
                        None,
                    ));
                }
                right.clone()
            }
        };
        if !self.config.declares(&name) {
            return Ok((
                Decision::Refused {
                    refusal: Refusal::UnknownRight {
                        right: name.clone(),
                    },
                },
                false,
                Some(name),
            ));
        }
        if record
            .binding()
            .is_some_and(|binding| binding.fact().label() != pair.label())
        {
            return Ok((
                Decision::Refused {
                    refusal: Refusal::NoRight {
                        right: name.clone(),
                    },
                },
                false,
                Some(name),
            ));
        }
        let Some(right) = record
            .right(pair, &name)
            .cloned()
            .map(|right| right.bounded(now))
        else {
            return Ok((
                Decision::Refused {
                    refusal: Refusal::NoRight {
                        right: name.clone(),
                    },
                },
                false,
                Some(name),
            ));
        };
        match right.standing(now) {
            Standing::Live => {}
            Standing::Withdrawn(at) => {
                return Ok((
                    Decision::Refused {
                        refusal: Refusal::RightWithdrawn { at },
                    },
                    false,
                    Some(name),
                ));
            }
            Standing::Ended(at) => {
                let ended =
                    right.ended_at().is_none() && self.note_ending(pair, &name, now, epoch)?;
                return Ok((
                    Decision::Refused {
                        refusal: Refusal::RightEnded { at },
                    },
                    ended,
                    Some(name),
                ));
            }
        }
        // The floor is asked with no library lock held: a floor that blocks delays only its own
        // caller rather than every peer's decision. A forget that overtook the epoch refuses
        // before asking the floor.
        drop(acts);
        let answer =
            epoch.call(|| panic::catch_unwind(AssertUnwindSafe(|| floor.refuses(pair, &name))));
        let _acts = self.acts();
        let Some(answer) = answer else {
            return Ok((
                Decision::Refused {
                    refusal: Refusal::NotPaired,
                },
                false,
                Some(name),
            ));
        };
        // A change that landed while the floor was being asked wins over the floor's answer.
        let ended = match self.recheck(pair.peer(), pair, &name, now)? {
            Recheck::Holds => false,
            Recheck::Withdrawn { at } => {
                return Ok((
                    Decision::Refused {
                        refusal: Refusal::RightWithdrawn { at },
                    },
                    false,
                    Some(name),
                ));
            }
            Recheck::Ended { at } => {
                let ended = self.note_ending(pair, &name, now, epoch)?;
                return Ok((
                    Decision::Refused {
                        refusal: Refusal::RightEnded { at },
                    },
                    ended,
                    Some(name),
                ));
            }
            Recheck::Rebound | Recheck::Gone => {
                return Ok((
                    Decision::Refused {
                        refusal: Refusal::NoRight {
                            right: name.clone(),
                        },
                    },
                    false,
                    Some(name),
                ));
            }
        };
        let decision = match answer {
            Ok(None) => Decision::Allowed { right },
            Ok(Some(reason)) => Decision::Refused {
                refusal: Refusal::Floor { reason },
            },
            Err(_) => Decision::Refused {
                refusal: Refusal::FloorBroken,
            },
        };
        Ok((decision, ended, Some(name)))
    }

    /// A grant for a pair the binding does not name is kept — a person's act is not unmade —
    /// and `decide` refuses it while the machine is bound to another label. A name the product
    /// did not declare is refused as an unknown right; a declared right no supplied operation
    /// serves is refused as unsupplied. Nothing is granted by the library itself.
    pub fn grant(
        &self,
        pair: &Pair,
        right: RightName,
        by: PersonName,
        term: Option<Duration>,
    ) -> Result<Right, RightsError> {
        let now = self.moment.now();
        let acts = self.acts();
        if !self.config.declares(&right) {
            return Err(RightsError::UnknownRight { right });
        }
        if !self.config.supplied(self.supplies, &right) {
            return Err(RightsError::NotSupplied { right });
        }
        let epoch = self.records.epoch(pair.peer());
        let granted = self.write(pair, right, by, term, now, &epoch)?;
        drop(acts);
        event::granted(pair, &granted.right, granted.kind.as_str());
        Ok(granted.right)
    }

    fn write(
        &self,
        pair: &Pair,
        right: RightName,
        issuer: PersonName,
        term: Option<Duration>,
        now: Timestamp,
        epoch: &Epoch,
    ) -> Result<Granted, RightsError> {
        if let Some(term) = term
            && term > MAX_DURATION
        {
            return Err(RightsError::TermTooLong { term });
        }
        let record = self.paired(pair.peer())?;
        let expires_at = term.map(|term| now.plus(term));
        let (right, kind) = match record.right(pair, &right) {
            None => (
                Right::new(pair.label().clone(), right, expires_at, issuer),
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
        // The records' lock, then the act: an act that cannot have the lock is refused before
        // anything is written.
        let mut locked = self.records.locked(pair.peer(), Locking::Bounded)?;
        Self::current(epoch)?;
        let before = Some(Projection::of_record(
            &locked
                .current()?
                .ok_or(RightsError::Refused(Refusal::NotPaired))?,
            now,
            &self.config,
            self.supplies,
        ));
        locked.put_right(right.clone())?;
        drop(locked);
        self.mark_if_changed(before, self.projection(pair.peer()), epoch);
        Ok(Granted { right, kind })
    }

    /// A new label is a new pair, which inherits nothing; binding grants nothing by itself.
    pub fn bind(&self, peer: &Fingerprint, binding: Binding) -> Result<(), RightsError> {
        let now = self.moment.now();
        let acts = self.acts();
        let epoch = self.records.epoch(peer);
        let binding = binding.stamped(now);
        let _ = self.paired(peer)?;
        let mut locked = self.records.locked(peer, Locking::Bounded)?;
        Self::current(&epoch)?;
        let before = locked
            .current()?
            .map(|record| Projection::of_record(&record, now, &self.config, self.supplies));
        locked.set_binding(binding)?;
        drop(locked);
        self.mark_if_changed(before, self.projection(peer), &epoch);
        drop(acts);
        Ok(())
    }

    /// Commits a finished pairing with the binding in one record publish; any failure leaves
    /// nothing recorded as paired. A record that already holds a binding is left bound as it was.
    pub(crate) fn commit_pairing(
        &self,
        key: &PublicKey,
        at: Timestamp,
        secret: &[u8; crate::peer::rendezvous::SECRET_LEN],
        binding: &Binding,
        epoch: &Epoch,
    ) -> Result<(), RightsError> {
        let acts = self.acts();
        let peer = key.fingerprint();
        let binding = binding.clone().stamped(at);
        let mut before = None;
        self.records
            .record_pairing_with(key, at, secret, epoch, |record, at| {
                before = Some(Projection::of_record(
                    record,
                    at,
                    &self.config,
                    self.supplies,
                ));
                if record.binding().is_some() {
                    return Ok(());
                }
                if record.is_withdrawn() {
                    return Err(RightsError::Refused(Refusal::TrustWithdrawn));
                }
                record.set_binding(binding);
                Ok(())
            })?;
        self.mark_if_changed(before, self.projection(&peer), epoch);
        drop(acts);
        Ok(())
    }

    /// A repeated withdrawal is not a new act: the right is answered as it stands and nothing is
    /// emitted. A name the product did not declare is refused as an unknown right.
    pub fn withdraw(
        &self,
        pair: &Pair,
        right: RightName,
        by: PersonName,
    ) -> Result<Right, RightsError> {
        let now = self.moment.now();
        let acts = self.acts();
        let epoch = self.records.epoch(pair.peer());
        if !self.config.declares(&right) {
            return Err(RightsError::UnknownRight { right });
        }
        let record = self.paired(pair.peer())?;
        let Some(existing) = record
            .right(pair, &right)
            .cloned()
            .map(|right| right.bounded(now))
        else {
            return Err(RightsError::NoSuchRight {
                pair: pair.clone(),
                right,
            });
        };
        if existing.withdrawn_at().is_some() {
            return Ok(existing);
        }
        let right = existing.withdrawn(now);
        let mut locked = self.records.locked(pair.peer(), Locking::Bounded)?;
        Self::current(&epoch)?;
        let before = Some(Projection::of_record(
            &locked
                .current()?
                .ok_or(RightsError::Refused(Refusal::NotPaired))?,
            now,
            &self.config,
            self.supplies,
        ));
        locked.put_right(right.clone())?;
        drop(locked);
        self.mark_if_changed(before, self.projection(pair.peer()), &epoch);
        drop(acts);
        event::withdrawn(pair, right.name(), by);
        Ok(right)
    }

    /// The withdrawal is one record publish — the flag and the rights together — so there is no
    /// state in which the trust is gone and the rights still stand. The cleared rights wake a
    /// projection push when the record had any to project. A repeated withdrawal is a no-op: it
    /// answers zero, emits nothing and leaves the record and its last withdrawal moment untouched.
    /// The binding stays: the key did not change, so a return needs no new comparison.
    pub fn withdraw_trust(&self, peer: &Fingerprint, by: PersonName) -> Result<usize, RightsError> {
        let now = self.moment.now();
        let acts = self.acts();
        let epoch = self.records.epoch(peer);
        let record = self.existing(peer)?;
        if !record.is_paired() {
            return Err(RightsError::Refused(Refusal::NotPaired));
        }
        if record.is_withdrawn() {
            let mut locked = self.records.locked(peer, Locking::Bounded)?;
            if epoch.stale() {
                return Err(RightsError::Refused(Refusal::NotPaired));
            }
            locked.withdraw_trust(now)?;
            return Ok(0);
        }
        let rights = record.rights().len();
        // The lock, then the withdrawal: an act that cannot have the lock is refused before
        // anything is written.
        let mut locked = self.records.locked(peer, Locking::Bounded)?;
        Self::current(&epoch)?;
        let before = Some(Projection::of_record(
            &locked
                .current()?
                .ok_or(RightsError::Refused(Refusal::NotPaired))?,
            now,
            &self.config,
            self.supplies,
        ));
        locked.withdraw_trust(now)?;
        drop(locked);
        self.mark_if_changed(before, self.projection(peer), &epoch);
        drop(acts);
        event::trust_withdrawn(peer, by, rights);
        Ok(rights)
    }

    /// The pair is the binding's whenever this machine decided one. A return restores the trust
    /// and grants nothing: the attempt lock is a separate person act and is not cleared.
    pub fn restore_trust(&self, pair: &Pair, by: PersonName) -> Result<(), RightsError> {
        let now = self.moment.now();
        let acts = self.acts();
        let epoch = self.records.epoch(pair.peer());
        let record = self.existing(pair.peer())?;
        if !record.is_paired() {
            return Err(RightsError::Refused(Refusal::NotPaired));
        }
        let pair = decided_pair(&record, pair);
        let mut locked = self.records.locked(pair.peer(), Locking::Bounded)?;
        Self::current(&epoch)?;
        let Some(current) = locked.current()? else {
            return Err(RightsError::Refused(Refusal::NotPaired));
        };
        if !current.is_paired() {
            return Err(RightsError::Refused(Refusal::NotPaired));
        }
        if !current.is_withdrawn() {
            return Err(RightsError::NotWithdrawn { peer: *pair.peer() });
        }
        let before = Some(Projection::of_record(
            &current,
            now,
            &self.config,
            self.supplies,
        ));
        locked.restore_trust()?;
        drop(locked);
        self.mark_if_changed(before, self.projection(pair.peer()), &epoch);
        drop(acts);
        event::trust_restored(pair.peer(), by);
        Ok(())
    }

    /// An act that changed nothing is not an act and emits nothing.
    pub fn clear_attempt_lock(
        &self,
        peer: &Fingerprint,
        by: PersonName,
    ) -> Result<(), RightsError> {
        let acts = self.acts();
        let epoch = self.records.epoch(peer);
        let mut record = self.records.reread(peer)?;
        if record.is_none() {
            let cleared = {
                // The record lock excludes a pairing write for this key while the pending state
                // is checked and the pending entry removed.
                let _locked = self.records.locked(peer, Locking::Bounded)?;
                if epoch.stale() {
                    return Err(RightsError::Refused(Refusal::NotPaired));
                }
                self.records.clear_pending(peer)
            };
            if cleared {
                drop(acts);
                event::attempt_lock_cleared(peer, by);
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
        Self::current(&epoch)?;
        let cleared = match locked.clear()? {
            Cleared::Nothing => false,
            Cleared::Wrote(attempt) => {
                if let Some(attempt) = attempt {
                    self.records.disown_attempt(peer, attempt);
                }
                true
            }
        };
        drop(locked);
        drop(acts);
        if cleared {
            event::attempt_lock_cleared(peer, by);
        }
        Ok(())
    }

    /// The sweep walks the peer records in storage, not this handle's loaded copy; one peer it cannot
    /// read does not stop it for the rest.
    pub(crate) fn end_expired(&self, now: Timestamp) -> Result<usize, RightsError> {
        let acts = self.acts();
        let mut ended = 0;
        let mut endings = Vec::new();
        let mut first_error = None;
        let peers = match self.records.listed() {
            Ok(peers) => peers,
            Err(error) => return Err(RightsError::Record(error)),
        };
        for peer in peers {
            let epoch = self.records.epoch(&peer);
            let record = match self.reread(&peer) {
                Ok(Some(record)) => record,
                Ok(None) => continue,
                Err(error) if error.is_damage() || matches!(error, RightsError::Paced(_)) => {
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
                let pair = Pair::from_parts(peer, right.label().clone());
                match self.note_ending(&pair, right.name(), now, &epoch) {
                    Ok(true) => {
                        ended += 1;
                        endings.push((pair, right.name().clone()));
                    }
                    Ok(false) => {}
                    Err(error) if error.is_damage() => {}
                    Err(error) => {
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                    }
                }
            }
        }
        drop(acts);
        for (pair, right) in &endings {
            event::ended(pair, right);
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
            .map(|record| self.live_rows(record.rights_of(pair), now))
            .unwrap_or_default())
    }

    /// The one rule behind `Rights::live` and `PeerState::live_rights`, so the two surfaces cannot
    /// answer differently about one record: only a declared right a supplied operation needs can
    /// be live.
    pub(crate) fn live_rows<'a>(
        &self,
        rows: impl Iterator<Item = &'a Right>,
        now: Timestamp,
    ) -> Vec<Right> {
        rows.map(|right| right.clone().bounded(now))
            .filter(|right| self.config.declares(right.name()))
            .filter(|right| self.config.supplied(self.supplies, right.name()))
            .filter(|right| matches!(right.standing(now), Standing::Live))
            .collect()
    }

    #[must_use]
    pub fn standing(&self, right: &Right) -> Standing {
        right.standing(self.moment.now())
    }

    /// Emit a refusal this machine's own product decided for an outgoing operation; the record's
    /// own pair names it, and no record means no event. A record that cannot be read is the
    /// caller's error.
    pub(crate) fn note_local_refusal(
        &self,
        peer: &Fingerprint,
        operation: Operation,
        folder: Option<&FolderName>,
    ) -> Result<(), RightsError> {
        let epoch = self.records.epoch(peer);
        let Some(record) = self.reread(peer)? else {
            return Ok(());
        };
        if epoch.stale() {
            return Ok(());
        }
        let Some(pair) = record.pair() else {
            return Ok(());
        };
        event::refused(
            &pair,
            self.config.right_for(operation),
            operation,
            &Refusal::Product,
            folder,
        );
        Ok(())
    }

    pub fn bound_pair(&self, peer: &Fingerprint) -> Result<Option<Pair>, RightsError> {
        let Some(record) = self.reread(peer)? else {
            return Ok(None);
        };
        Ok(record
            .binding()
            .map(|binding| Pair::of_binding(*peer, binding)))
    }

    /// A lock another writer holds defers the marking: `false` is an ending that was not marked,
    /// which a sweep must not count and no event may report.
    fn note_ending(
        &self,
        pair: &Pair,
        right: &RightName,
        now: Timestamp,
        epoch: &Epoch,
    ) -> Result<bool, RightsError> {
        let mut locked = match self.records.locked(pair.peer(), Locking::Try) {
            Ok(locked) => locked,
            Err(RecordError::Busy { .. }) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        if epoch.stale() {
            return Ok(false);
        }
        // The record under this lock is the one the act decides on, so an ending is recorded
        // once.
        let Some(record) = locked.current()? else {
            return Ok(false);
        };
        if !record.ends(pair, right, now) {
            return Ok(false);
        }
        Ok(locked.mark_ended(pair, right, now)?)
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

/// How a grant changed the record: a new right, a widened live one, or a restored one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GrantKind {
    Created,
    Widened,
    Restored,
}

impl GrantKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Widened => "widened",
            Self::Restored => "restored",
        }
    }
}

/// One grant an act made: the right as the record now holds it and how the act changed it.
struct Granted {
    right: Right,
    kind: GrantKind,
}

/// One rights decision's inputs, grouped so the epoch travels beside the rest.
#[derive(Clone, Copy)]
struct Core<'a> {
    speaker: Speaker,
    pair: &'a Pair,
    operation: Operation,
    wanted: Wanted<'a>,
    floor: &'a dyn Floor,
    now: Timestamp,
    epoch: &'a Epoch,
}

/// The operation a decision resolves its right name from.
#[derive(Clone, Copy, Debug)]
enum Wanted<'a> {
    Mapped,
    Named(&'a RightName),
}

#[derive(Debug)]
#[non_exhaustive]
pub enum RightsError {
    Record(RecordError),
    /// A record read that failed and is backing off with the pair's recovery episode: the fault
    /// to answer until the policy's wait is over.
    Paced(Refusal),
    Refused(Refusal),
    NotWithdrawn {
        peer: Fingerprint,
    },
    NoSuchRight {
        pair: Pair,
        right: RightName,
    },
    /// The name is not one this machine's product declared.
    UnknownRight {
        right: RightName,
    },
    /// Nothing was written: this is a fact about this machine's own configuration.
    NotSupplied {
        right: RightName,
    },
    TermTooLong {
        term: Duration,
    },
}

impl RightsError {
    /// A damaged record is isolated and reported by the machine's damage scan, not treated as a
    /// fault of this sweep.
    fn is_damage(&self) -> bool {
        match self {
            Self::Record(error) => error.is_damage(),
            _ => false,
        }
    }

    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::Record(error) => error.retry(),
            Self::Refused(refusal) | Self::Paced(refusal) => refusal.retry(),
            Self::NotWithdrawn { .. }
            | Self::NoSuchRight { .. }
            | Self::UnknownRight { .. }
            | Self::NotSupplied { .. }
            | Self::TermTooLong { .. } => Retry::Never,
        }
    }

    /// The storage failure behind this failure, when a storage operation raised it.
    pub(crate) fn storage_source(&self) -> Option<&crate::peer::storage::StorageError> {
        match self {
            Self::Record(error) => error.storage_source(),
            _ => None,
        }
    }

    /// The crate's internal retry rule: a paced read is retried, a retryable refusal may pass, and
    /// the rest follow `RecordError::deferrable`.
    #[must_use]
    pub(crate) fn deferrable(&self) -> bool {
        match self {
            Self::Record(error) => error.deferrable(),
            Self::Paced(_) => true,
            Self::Refused(refusal) => refusal.retry().possible(),
            Self::NotWithdrawn { .. }
            | Self::NoSuchRight { .. }
            | Self::UnknownRight { .. }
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
            Self::Refused(refusal) => refusal.fmt(f),
            Self::NotWithdrawn { peer } => {
                write!(f, "this machine's trust in {peer:?} is not withdrawn")
            }
            Self::NoSuchRight { pair, right } => write!(
                f,
                "{:?} holds no `{right}` right for `{}`",
                pair.peer(),
                pair.label()
            ),
            Self::UnknownRight { right } => write!(
                f,
                "the product declared no right named `{right}`: a person's act cannot declare one"
            ),
            Self::NotSupplied { right } => write!(
                f,
                "the machine supplies no operation the right `{right}` needs: a person's act \
                 cannot change it"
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
            Self::Refused(_)
            | Self::Paced(_)
            | Self::NotWithdrawn { .. }
            | Self::NoSuchRight { .. }
            | Self::UnknownRight { .. }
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

impl From<MessageError> for RightsError {
    fn from(error: MessageError) -> Self {
        match error {
            MessageError::Record(error) => Self::Record(error),
            MessageError::Rights(error) => error,
            MessageError::Store { key, source } => Self::Record(RecordError::Store { key, source }),
            other => Self::Refused(Refusal::from(other)),
        }
    }
}

impl From<ActionError> for RightsError {
    fn from(error: ActionError) -> Self {
        match error {
            ActionError::Record(error) => Self::Record(error),
            ActionError::Rights(error) => error,
            ActionError::Store { key, source } => Self::Record(RecordError::Store { key, source }),
            other => Self::Refused(Refusal::from(other)),
        }
    }
}

impl fmt::Debug for Rights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rights")
            .field("records", &self.records)
            .field("supplies", &self.supplies)
            .field("config", &self.config)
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
            Self::NotWithdrawn { .. } | Self::UnknownRight { .. } | Self::NotSupplied { .. } => {
                false
            }
            Self::NoSuchRight { .. } | Self::TermTooLong { .. } => true,
        }
    }
}
