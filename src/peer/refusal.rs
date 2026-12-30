//! The one vocabulary for a pair that is not working: one spelling per fact, and
//! `Refusal::person_can_help` and `Refusal::retry` answer the two independent questions — whether a
//! person's act can change it, and whether trying again later with nobody changing anything may
//! succeed, with the shortest relative wait the library knows.

use std::fmt;
use std::net::SocketAddr;

use crate::identity::Fingerprint;
use crate::peer::access::RightName;
use crate::peer::record::Timestamp;
use crate::peer::rights::Operation;
use crate::retry::Retry;

/// A refusal is a fact about this machine, about what a connection or an address answered, or about
/// the far product's decision, never a claim about the peer itself.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    NotAuthenticated,
    NotPaired,
    TrustWithdrawn,
    Closed,
    /// Its bytes are not a record this build reads; deleting what the trouble names clears it.
    RecordUnusable {
        detail: String,
    },
    RightWithdrawn {
        at: Timestamp,
    },
    RightEnded {
        at: Timestamp,
    },
    NoRight {
        right: RightName,
    },
    /// The name is not one this machine's product declared.
    UnknownRight {
        right: RightName,
    },
    /// The floor is one of the machine's supplies, so the host reconfigures it: this refusal is not
    /// a person's to mend.
    Floor {
        reason: String,
    },
    NotSupplied {
        operation: Operation,
    },
    /// The product mapped no right to the operation.
    Unmapped {
        operation: Operation,
    },
    FloorBroken,
    WrongKey {
        answered: Vec<(SocketAddr, Fingerprint)>,
    },
    NoPath {
        candidates: Vec<SocketAddr>,
        cause: String,
    },
    BeaconUnreachable {
        cause: String,
    },
    /// Not `BeaconUnreachable`: the beacon answered, a place can come free, and a person's act is a
    /// beacon on a machine with more memory.
    BeaconFull {
        cause: String,
    },
    Lost {
        address: SocketAddr,
        cause: String,
    },
    TunnelLost {
        cause: String,
    },
    /// A beacon with no room is the capacity fact `BeaconFull` names, one step later.
    Tunnel {
        reason: TunnelReason,
    },
    /// A retry may mend it; it is not a decision about the peer.
    Momentary {
        detail: String,
        retry: Retry,
    },
    /// A person repairs or clears it; it is not a statement about the peer, and `retry` says
    /// whether waiting alone may also pass it.
    Layer {
        detail: String,
        retry: Retry,
    },
    Failed {
        detail: String,
    },
    /// Two or more distinct failures reported together: each listed once in canonical order (its
    /// rendered text, then its debug form breaking ties), `person_can_help` true when any
    /// constituent can help, and `retry` the merge of theirs.
    #[non_exhaustive]
    Several {
        failures: Vec<Refusal>,
        retry: Retry,
        can_help: bool,
    },
    /// Configuration, not a network state that can pass.
    Nowhere,
    /// The other machine's product chose a folder name this machine does not expose.
    UnknownFolder,
    /// A product refused the request: this machine's own supply on the receiving side, or the far
    /// side's product as a caller learns it. A person cannot mend another product's decision.
    Product,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelReason {
    NotAsked,
    AtCapacity,
    WrongPeer,
}

impl fmt::Display for TunnelReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAsked => f.write_str("the peer was not asking for this machine"),
            Self::AtCapacity => f.write_str(
                "the beacon has no room: as many connections, tunnels carried or requests held — \
                 in all, or for this connection alone — as its share of the host's memory allows",
            ),
            Self::WrongPeer => f.write_str("the beacon paired this machine with another machine"),
        }
    }
}

impl TunnelReason {
    /// True for the beacon's capacity alone, which a person enlarges exactly as for `BeaconFull`.
    #[must_use]
    pub const fn person_can_help(self) -> bool {
        matches!(self, Self::AtCapacity)
    }

    /// Whether trying the tunnel again later, with nobody changing anything, may succeed: a
    /// capacity limit frees, while a peer that was not asking or a mis-paired tunnel may pair on a
    /// fresh request.
    #[must_use]
    pub const fn retry(self) -> Retry {
        match self {
            Self::AtCapacity => Retry::Later,
            Self::NotAsked | Self::WrongPeer => Retry::Now,
        }
    }
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Authenticate,
    Right,
    Floor,
    Folder,
    /// The far machine's product decided against the request; it is not the host's floor.
    Product,
}

impl Step {
    pub(crate) const fn as_byte(self) -> u8 {
        match self {
            Self::Authenticate => 1,
            Self::Right => 2,
            Self::Floor => 3,
            Self::Folder => 4,
            Self::Product => 5,
        }
    }

    pub(crate) const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Authenticate),
            2 => Some(Self::Right),
            3 => Some(Self::Floor),
            4 => Some(Self::Folder),
            5 => Some(Self::Product),
            _ => None,
        }
    }

    /// The wire carries a step and not the refusal, so this answer is coarse: `Authenticate` is
    /// true even for refusals no person's act changes, such as `WrongKey` and `NoPath`. A product
    /// holding the refusal asks `Refusal::person_can_help` for the precise answer.
    #[must_use]
    pub const fn person_can_help(self) -> bool {
        matches!(self, Self::Authenticate | Self::Right)
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Authenticate => f.write_str("authenticate"),
            Self::Right => f.write_str("right"),
            Self::Floor => f.write_str("the floor"),
            Self::Folder => f.write_str("the folder"),
            Self::Product => f.write_str("the product"),
        }
    }
}

impl Refusal {
    /// The distinct failures this refusal carries: itself alone, or each constituent of a
    /// combined trouble in canonical order.
    #[must_use]
    pub fn failures(&self) -> Vec<Self> {
        match self {
            Self::Several { failures, .. } => failures.clone(),
            other => vec![other.clone()],
        }
    }

    /// One refusal carrying `failures` together, each distinct failure once and in canonical order
    /// (its rendered text, then its debug form breaking ties): `None` for no failures, the failure
    /// itself for one, and the combined form for several. Exact-equal sightings collapse to one;
    /// distinct failures that happen to read alike stay distinct, each in its own classification.
    /// The combined `retry` is the conservative merge of its constituents and `person_can_help` is
    /// true when any constituent can help.
    #[must_use]
    pub fn combine(failures: &[Self]) -> Option<Self> {
        let mut flat: Vec<Self> = Vec::new();
        for failure in failures {
            match failure {
                Self::Several { failures, .. } => flat.extend(failures.iter().cloned()),
                other => flat.push(other.clone()),
            }
        }
        Self::several(flat)
    }

    /// The canonical combination of failures in `failures`: exact-equal sightings collapse to one,
    /// the rest are sorted by their rendered text with the debug form breaking ties, `None` for
    /// none, the failure itself for one and the combined form for several.
    pub(crate) fn several(mut failures: Vec<Self>) -> Option<Self> {
        failures.sort_by_cached_key(canonical_order);
        failures.dedup();
        match failures.len() {
            0 => None,
            1 => failures.into_iter().next(),
            _ => {
                let retry = failures
                    .iter()
                    .fold(Retry::Now, |merged, failure| merged.merge(failure.retry()));
                let can_help = failures.iter().any(Self::person_can_help);
                Some(Self::Several {
                    failures,
                    retry,
                    can_help,
                })
            }
        }
    }

    /// A right the pair does not hold is answered as the right step; a fact about this machine's
    /// product configuration — an unsupplied, unmapped or undeclared right, or the host's floor —
    /// as the floor step; a folder or product decision as its own; and every other refusal — a
    /// connection reason, because no pair was reached to ask a right about — reads as the
    /// authenticate step.
    #[must_use]
    pub(crate) const fn wire_step(&self) -> Step {
        match self {
            Self::NoRight { .. } | Self::RightWithdrawn { .. } | Self::RightEnded { .. } => {
                Step::Right
            }
            Self::Floor { .. }
            | Self::NotSupplied { .. }
            | Self::Unmapped { .. }
            | Self::UnknownRight { .. }
            | Self::FloorBroken => Step::Floor,
            Self::UnknownFolder => Step::Folder,
            Self::Product => Step::Product,
            _ => Step::Authenticate,
        }
    }

    /// True for everything a person decides or repairs — a pairing, a trust, a right, a record this
    /// machine will not use, a layer decision, a beacon with no room, a pair with nowhere to dial
    /// that a person gives a beacon or an address — and false for the network, a beacon that cannot
    /// be reached, a moment, this machine's own supplies, a configuration the host passed and the
    /// host's floor.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        match self {
            Self::NotPaired
            | Self::TrustWithdrawn
            | Self::Closed
            | Self::RecordUnusable { .. }
            | Self::BeaconFull { .. }
            | Self::RightWithdrawn { .. }
            | Self::RightEnded { .. }
            | Self::NoRight { .. }
            | Self::Layer { .. }
            | Self::Nowhere => true,
            Self::Tunnel { reason } => reason.person_can_help(),
            Self::Several { can_help, .. } => *can_help,
            Self::NotAuthenticated
            | Self::NoPath { .. }
            | Self::BeaconUnreachable { .. }
            | Self::Lost { .. }
            | Self::TunnelLost { .. }
            | Self::WrongKey { .. }
            | Self::Momentary { .. }
            | Self::Floor { .. }
            | Self::NotSupplied { .. }
            | Self::Unmapped { .. }
            | Self::UnknownRight { .. }
            | Self::FloorBroken
            | Self::Failed { .. }
            | Self::UnknownFolder
            | Self::Product => false,
        }
    }

    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        match self {
            Self::Momentary { retry, .. }
            | Self::Layer { retry, .. }
            | Self::Several { retry, .. } => *retry,
            Self::NotAuthenticated
            | Self::WrongKey { .. }
            | Self::NoPath { .. }
            | Self::BeaconUnreachable { .. }
            | Self::Lost { .. }
            | Self::TunnelLost { .. } => Retry::Now,
            Self::BeaconFull { .. } => Retry::Later,
            Self::Tunnel { reason } => reason.retry(),
            Self::NotPaired
            | Self::TrustWithdrawn
            | Self::Closed
            | Self::RecordUnusable { .. }
            | Self::RightWithdrawn { .. }
            | Self::RightEnded { .. }
            | Self::NoRight { .. }
            | Self::UnknownRight { .. }
            | Self::Floor { .. }
            | Self::NotSupplied { .. }
            | Self::Unmapped { .. }
            | Self::FloorBroken
            | Self::Failed { .. }
            | Self::Nowhere
            | Self::UnknownFolder
            | Self::Product => Retry::Never,
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAuthenticated => f.write_str("the connection did not prove which peer it is"),
            Self::NotPaired => f.write_str("no person paired this machine with the peer"),
            Self::TrustWithdrawn => f.write_str("trust in the peer was withdrawn"),
            Self::Closed => {
                f.write_str("the pair is closed by failed comparisons until a person clears it")
            }
            Self::RecordUnusable { detail } if detail.is_empty() => {
                f.write_str("the peer's record is not one this machine may use")
            }
            Self::RecordUnusable { detail } => {
                write!(
                    f,
                    "the peer's record is not one this machine may use: {detail}"
                )
            }
            Self::RightWithdrawn { at } => write!(
                f,
                "the right was withdrawn at unix second {}",
                at.unix_seconds()
            ),
            Self::RightEnded { at } => {
                write!(f, "the right ended at unix second {}", at.unix_seconds())
            }
            Self::NoRight { right } => write!(f, "the pair holds no `{right}` right"),
            Self::UnknownRight { right } => {
                write!(
                    f,
                    "this machine's product declared no right named `{right}`"
                )
            }
            Self::Floor { reason } => write!(f, "the floor refused: {reason}"),
            Self::NotSupplied { operation } => {
                write!(f, "this machine has no supply for {operation}")
            }
            Self::Unmapped { operation } => {
                write!(f, "the product mapped no right to {operation}")
            }
            Self::FloorBroken => f.write_str("the floor panicked while it was asked"),
            Self::WrongKey { answered } => {
                let first = answered.first();
                match (first, answered.len()) {
                    (Some((address, presented)), 1) => {
                        write!(
                            f,
                            "{address} answered with another machine's key ({presented})"
                        )
                    }
                    (Some((address, presented)), count) => write!(
                        f,
                        "{count} addresses answered with another machine's key, {address} first \
                         ({presented})"
                    ),
                    (None, _) => f.write_str("an address answered with another machine's key"),
                }
            }
            Self::NoPath { candidates, cause } => {
                if candidates.is_empty() {
                    write!(f, "no direct path to the peer: {cause}")
                } else {
                    write!(
                        f,
                        "no direct path to the peer at {} address{}: {cause}",
                        candidates.len(),
                        if candidates.len() == 1 { "" } else { "es" }
                    )
                }
            }
            Self::BeaconUnreachable { cause } => {
                write!(f, "the beacon could not be asked: {cause}")
            }
            Self::BeaconFull { cause } => {
                write!(f, "the beacon has no room for another machine: {cause}")
            }
            Self::Lost { address, cause } => {
                write!(
                    f,
                    "the connection at {address} ended before the pair used it: {cause}"
                )
            }
            Self::TunnelLost { cause } => {
                write!(f, "the connection through the beacon ended: {cause}")
            }
            // The reasons name the beacon themselves, so this says which stage answered.
            Self::Tunnel { reason } => write!(f, "the tunnel did not come up: {reason}"),
            Self::Momentary { detail, .. } => write!(f, "a fault of the moment: {detail}"),
            Self::Layer { detail, .. } => write!(f, "a layer of this machine refused: {detail}"),
            Self::Failed { detail } => write!(f, "a fault no person's act changes: {detail}"),
            Self::Several { failures, .. } => write_several(f, failures),
            Self::Nowhere => f.write_str(crate::peer::recovery::NOWHERE),
            Self::UnknownFolder => f.write_str("this machine exposes no folder by that name"),
            Self::Product => f.write_str("a product refused the request"),
        }
    }
}

impl std::error::Error for Refusal {}

fn write_several(f: &mut fmt::Formatter<'_>, failures: &[Refusal]) -> fmt::Result {
    for (index, failure) in failures.iter().enumerate() {
        if index > 0 {
            f.write_str("; ")?;
        }
        write!(f, "{failure}")?;
    }
    Ok(())
}

/// A failure's full rendered text and debug spelling, the canonical order of a combined refusal and
/// the way two sightings of one failure choose the same spelling whatever arrived first. Identity is
/// [`FailureId`], attached where a failure is raised.
fn canonical_order(refusal: &Refusal) -> (String, String) {
    (refusal.to_string(), format!("{refusal:?}"))
}

/// Merge two sightings of one failure: the conservative retry and person-can-help answer, with a
/// canonical representation chosen independently of which sighting arrived first.
pub(crate) fn merge_sightings(left: &Refusal, right: &Refusal) -> Refusal {
    if left == right {
        return left.clone();
    }
    let retry = left.retry().merge(right.retry());
    let can_help = left.person_can_help() || right.person_can_help();
    let chosen = if canonical_order(left) <= canonical_order(right) {
        left
    } else {
        right
    };
    reclassify(chosen, retry, can_help)
}

/// Give a sighting the merged conservative classification while keeping its own spelling.
fn reclassify(refusal: &Refusal, retry: Retry, can_help: bool) -> Refusal {
    if refusal.retry() == retry && refusal.person_can_help() == can_help {
        return refusal.clone();
    }
    match refusal {
        Refusal::Layer { detail, .. }
        | Refusal::Momentary { detail, .. }
        | Refusal::Failed { detail } => split(retry, can_help, detail),
        other => split(retry, can_help, &other.to_string()),
    }
}

/// A failure's source-level identity: what raised it and what it concerns. Two sightings with the
/// same identity are one failure; a split refusal with no stronger source identity falls back to
/// its kind and bare text.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum FailureId {
    /// A storage failure, identified by the storage error's own source token.
    Storage(String),
    /// One record's own damage or size failure, identified by its record key.
    Record(String),
    /// A record key this build does not recognise.
    UnknownRecord(String),
    /// A failure about one peer, identified by the peer and its source role.
    Peer(Fingerprint, &'static str),
    /// A machine-scoped failure from a source that has no peer or record key.
    Source(&'static str),
    /// A split refusal that carries no stronger source identity than its own kind and text.
    Detail { kind: &'static str, detail: String },
}

/// One failure on a trouble surface: its source identity and the refusal a person reads.
#[derive(Clone, Debug)]
pub(crate) struct Failure {
    pub(crate) id: FailureId,
    pub(crate) refusal: Refusal,
}

impl Failure {
    pub(crate) fn unknown_record(key: String, refusal: Refusal) -> Self {
        Self {
            id: FailureId::UnknownRecord(key),
            refusal,
        }
    }

    pub(crate) fn peer(peer: Fingerprint, role: &'static str, refusal: Refusal) -> Self {
        Self {
            id: FailureId::Peer(peer, role),
            refusal,
        }
    }
}

impl From<crate::peer::storage::StorageError> for Failure {
    fn from(error: crate::peer::storage::StorageError) -> Self {
        let id = FailureId::Storage(error.identity().to_owned());
        let refusal = split(error.retry(), error.person_can_help(), &error);
        Self { id, refusal }
    }
}

impl From<crate::peer::storage::StorageFinding> for Failure {
    fn from(finding: crate::peer::storage::StorageFinding) -> Self {
        let id = FailureId::Storage(finding.identity().to_owned());
        let refusal = split(finding.retry(), finding.person_can_help(), &finding);
        Self { id, refusal }
    }
}

impl From<crate::peer::store::Damage> for Failure {
    fn from(damage: crate::peer::store::Damage) -> Self {
        Self {
            id: damage.id,
            refusal: damage.refusal,
        }
    }
}

impl From<crate::peer::record::RecordError> for Failure {
    fn from(error: crate::peer::record::RecordError) -> Self {
        if let Some(source) = error.storage_source() {
            return Self::from(source.clone());
        }
        let id = record_failure_id(&error);
        Self {
            id,
            refusal: error.into(),
        }
    }
}

impl From<crate::peer::connect::RecordFault> for Failure {
    fn from(fault: crate::peer::connect::RecordFault) -> Self {
        use crate::peer::connect::RecordFault;
        match fault {
            RecordFault::Deferred(failure) => {
                let id = connect_failure_id(&failure);
                let refusal = from_connect(failure);
                Self { id, refusal }
            }
            RecordFault::Unusable(error) => Self::from(error),
        }
    }
}

impl From<crate::peer::messages::MessageError> for Failure {
    fn from(error: crate::peer::messages::MessageError) -> Self {
        if let Some(source) = error.storage_source() {
            return Self::from(source.clone());
        }
        let id = message_failure_id(&error);
        Self {
            id,
            refusal: error.into(),
        }
    }
}

impl From<crate::peer::actions::ActionError> for Failure {
    fn from(error: crate::peer::actions::ActionError) -> Self {
        if let Some(source) = error.storage_source() {
            return Self::from(source.clone());
        }
        let id = action_failure_id(&error);
        Self {
            id,
            refusal: error.into(),
        }
    }
}

impl From<crate::peer::rights::RightsError> for Failure {
    fn from(error: crate::peer::rights::RightsError) -> Self {
        if let Some(source) = error.storage_source() {
            return Self::from(source.clone());
        }
        let id = rights_failure_id(&error);
        Self {
            id,
            refusal: error.into(),
        }
    }
}

pub(crate) fn record_failure_id(error: &crate::peer::record::RecordError) -> FailureId {
    use crate::peer::record::RecordError;
    match error {
        RecordError::Store { source, .. } | RecordError::Listing { source } => {
            FailureId::Storage(source.identity().to_owned())
        }
        RecordError::Malformed { key, .. } | RecordError::TooLarge { key, .. } => {
            FailureId::Record(key.clone())
        }
        RecordError::Busy { peer } => FailureId::Peer(*peer, "record-busy"),
        RecordError::AttemptInProgress { peer, .. } => {
            FailureId::Peer(*peer, "attempt-in-progress")
        }
        RecordError::Closed { peer } => FailureId::Peer(*peer, "closed"),
        RecordError::Claim { peer, .. } => FailureId::Peer(*peer, "claim-refused"),
        RecordError::Binding { .. } => FailureId::Source("binding-refused"),
        RecordError::TrustWithdrawn { peer } => FailureId::Peer(*peer, "trust-withdrawn"),
        RecordError::Unpaired { peer, .. } => FailureId::Peer(*peer, "not-paired"),
    }
}

fn rights_failure_id(error: &crate::peer::rights::RightsError) -> FailureId {
    use crate::peer::rights::RightsError;
    match error {
        RightsError::Record(error) => record_failure_id(error),
        RightsError::Paced(refusal) | RightsError::Refused(refusal) => refusal_failure_id(refusal),
        RightsError::NotWithdrawn { peer } => FailureId::Peer(*peer, "not-withdrawn"),
        RightsError::NoSuchRight { .. } => FailureId::Source("no-such-right"),
        RightsError::UnknownRight { .. } => FailureId::Source("unknown-right"),
        RightsError::NotSupplied { .. } => FailureId::Source("right-not-supplied"),
        RightsError::TermTooLong { .. } => FailureId::Source("term-too-long"),
    }
}

pub(crate) fn message_failure_id(error: &crate::peer::messages::MessageError) -> FailureId {
    use crate::peer::messages::MessageError;
    match error {
        MessageError::Store { source, .. } => FailureId::Storage(source.identity().to_owned()),
        MessageError::Malformed { key, .. } => FailureId::Record(key.clone()),
        MessageError::Record(error) => record_failure_id(error),
        MessageError::Rights(error) => rights_failure_id(error),
        MessageError::Refused(refusal) => refusal_failure_id(refusal),
        MessageError::Full { peer, .. } => FailureId::Peer(*peer, "queue-full"),
        MessageError::Delivery { peer } => FailureId::Peer(*peer, "delivery-panicked"),
        MessageError::Provider { peer } => FailureId::Peer(*peer, "provider-panicked"),
        MessageError::Outcomes { peer } => FailureId::Peer(*peer, "outcomes-panicked"),
        MessageError::NoProvider { peer } => FailureId::Peer(*peer, "no-provider"),
        MessageError::WireId { peer } => FailureId::Peer(*peer, "wire-id"),
        MessageError::Reference { .. } => FailureId::Source("message-reference-refused"),
        MessageError::Frame { .. } => FailureId::Source("message-frame-refused"),
        MessageError::Document { .. } => FailureId::Source("message-document-refused"),
    }
}

pub(crate) fn action_failure_id(error: &crate::peer::actions::ActionError) -> FailureId {
    use crate::peer::actions::ActionError;
    match error {
        ActionError::Store { source, .. } => FailureId::Storage(source.identity().to_owned()),
        ActionError::Malformed { key, .. } => FailureId::Record(key.clone()),
        ActionError::Record(error) => record_failure_id(error),
        ActionError::Rights(error) => rights_failure_id(error),
        ActionError::Refused(refusal) => refusal_failure_id(refusal),
        ActionError::Body { .. } => FailureId::Source("action-body-refused"),
        ActionError::NotSent { peer } => FailureId::Peer(*peer, "action-not-sent"),
        ActionError::Unprepared { peer } => FailureId::Peer(*peer, "action-unprepared"),
        ActionError::Untraced { peer, .. } => FailureId::Peer(*peer, "action-untraced"),
        ActionError::Execution { peer } => FailureId::Peer(*peer, "action-execution-panicked"),
        ActionError::Frame { .. } => FailureId::Source("action-frame-refused"),
    }
}

fn connect_failure_id(failure: &crate::peer::recovery::ConnectFailure) -> FailureId {
    use crate::peer::recovery::ConnectFailure as C;
    use crate::peer::recovery::NotTrustedCause;
    match failure {
        C::BeaconUnreachable { peer, .. } => FailureId::Peer(*peer, "beacon-unreachable"),
        C::BeaconFull { peer, .. } => FailureId::Peer(*peer, "beacon-full"),
        C::NoDirectPath { peer, .. } => FailureId::Peer(*peer, "no-direct-path"),
        C::WrongPeer { peer, .. } => FailureId::Peer(*peer, "wrong-peer"),
        C::NotTrusted { peer, cause } => FailureId::Peer(
            *peer,
            match cause {
                NotTrustedCause::NoRecord => "not-paired",
                NotTrustedCause::Closed => "closed",
                NotTrustedCause::Withdrawn => "trust-withdrawn",
                NotTrustedCause::Unreadable { .. } => "record-unreadable",
            },
        ),
        C::Deferred { id, .. } | C::RecordUnreadable { id, .. } => id.as_ref().clone(),
        C::Ended { peer, .. } => FailureId::Peer(*peer, "connection-ended"),
        C::TunnelEnded { peer, .. } => FailureId::Peer(*peer, "tunnel-ended"),
        C::TunnelRefused { peer, .. } => FailureId::Peer(*peer, "tunnel-refused"),
        C::Carried => FailureId::Source("tunnel-carried"),
        C::Nowhere { peer } => FailureId::Peer(*peer, "nowhere"),
    }
}

/// A structured refusal raised directly has its variant as its source identity; split failures are
/// always built from an error that names its own identity.
fn refusal_failure_id(refusal: &Refusal) -> FailureId {
    use Refusal as R;
    match refusal {
        R::NotAuthenticated => FailureId::Source("not-authenticated"),
        R::NotPaired => FailureId::Source("not-paired"),
        R::TrustWithdrawn => FailureId::Source("trust-withdrawn"),
        R::Closed => FailureId::Source("closed"),
        R::RecordUnusable { .. } => FailureId::Source("record-unusable"),
        R::RightWithdrawn { .. } => FailureId::Source("right-withdrawn"),
        R::RightEnded { .. } => FailureId::Source("right-ended"),
        R::NoRight { .. } => FailureId::Source("no-right"),
        R::UnknownRight { .. } => FailureId::Source("unknown-right"),
        R::Floor { .. } => FailureId::Source("floor"),
        R::NotSupplied { .. } => FailureId::Source("not-supplied"),
        R::Unmapped { .. } => FailureId::Source("unmapped"),
        R::FloorBroken => FailureId::Source("floor-broken"),
        R::WrongKey { .. } => FailureId::Source("wrong-key"),
        R::NoPath { .. } => FailureId::Source("no-path"),
        R::BeaconUnreachable { .. } => FailureId::Source("beacon-unreachable"),
        R::BeaconFull { .. } => FailureId::Source("beacon-full"),
        R::Lost { .. } => FailureId::Source("connection-lost"),
        R::TunnelLost { .. } => FailureId::Source("tunnel-lost"),
        R::Tunnel { .. } => FailureId::Source("tunnel"),
        R::Momentary { detail, .. } => FailureId::Detail {
            kind: "momentary",
            detail: detail.clone(),
        },
        R::Layer { detail, .. } => FailureId::Detail {
            kind: "layer",
            detail: detail.clone(),
        },
        R::Failed { detail } => FailureId::Detail {
            kind: "failed",
            detail: detail.clone(),
        },
        R::Several { .. } => FailureId::Source("several"),
        R::Nowhere => FailureId::Source("nowhere"),
        R::UnknownFolder => FailureId::Source("unknown-folder"),
        R::Product => FailureId::Source("product"),
    }
}

fn unreadable_record(detail: String, retry: Retry) -> Refusal {
    if retry == Retry::Never {
        Refusal::RecordUnusable { detail }
    } else {
        Refusal::Layer { detail, retry }
    }
}

pub(crate) fn from_not_trusted(cause: crate::peer::recovery::NotTrustedCause) -> Refusal {
    use crate::peer::recovery::NotTrustedCause;
    match cause {
        NotTrustedCause::NoRecord => Refusal::NotPaired,
        NotTrustedCause::Closed => Refusal::Closed,
        NotTrustedCause::Withdrawn => Refusal::TrustWithdrawn,
        NotTrustedCause::Unreadable { detail, retry } => unreadable_record(detail, retry),
    }
}

pub(crate) fn from_connect(failure: crate::peer::recovery::ConnectFailure) -> Refusal {
    use crate::peer::recovery::ConnectFailure;
    match failure {
        ConnectFailure::BeaconUnreachable { cause, .. } => Refusal::BeaconUnreachable { cause },
        ConnectFailure::BeaconFull { cause, .. } => Refusal::BeaconFull { cause },
        ConnectFailure::NoDirectPath {
            candidates, cause, ..
        } => Refusal::NoPath { candidates, cause },
        ConnectFailure::WrongPeer {
            presented, address, ..
        } => Refusal::WrongKey {
            answered: vec![(address, presented)],
        },
        ConnectFailure::NotTrusted { cause, .. } => from_not_trusted(cause),
        ConnectFailure::Deferred { detail, retry, .. } => split(retry, false, &detail),
        ConnectFailure::RecordUnreadable {
            detail,
            retry,
            person_can_help,
            kind,
            ..
        } => record_trouble_refusal(kind, &detail, retry, person_can_help),
        ConnectFailure::Ended { address, cause, .. } => Refusal::Lost { address, cause },
        ConnectFailure::TunnelEnded { cause, .. } => Refusal::TunnelLost { cause },
        ConnectFailure::TunnelRefused { reason, .. } => Refusal::Tunnel { reason },
        // A status and not a refusal, in the one sentence every place that words it uses.
        ConnectFailure::Carried => Refusal::Momentary {
            detail: crate::peer::recovery::CARRIED.to_owned(),
            retry: Retry::Now,
        },
        ConnectFailure::Nowhere { .. } => Refusal::Nowhere,
    }
}

pub(crate) fn from_stop(cause: crate::peer::recovery::StopCause) -> Refusal {
    use crate::peer::recovery::StopCause;
    match cause {
        StopCause::NotTrusted(cause) => from_not_trusted(cause),
        StopCause::Nowhere => Refusal::Nowhere,
    }
}

pub(crate) fn from_inbox(error: crate::peer::inbox::InboxError) -> Refusal {
    use crate::peer::inbox::InboxError;
    match error {
        InboxError::Messages(error) => Refusal::from(*error),
        InboxError::Actions(error) => Refusal::from(*error),
        InboxError::Folders(error) => Refusal::from(*error),
        InboxError::Streams(error) => Refusal::from(*error),
        InboxError::WrongPeer {
            presented: Some(presented),
            address,
            ..
        } => Refusal::WrongKey {
            answered: address.into_iter().map(|at| (at, presented)).collect(),
        },
        InboxError::WrongPeer {
            presented: None, ..
        } => Refusal::NotAuthenticated,
    }
}

impl From<crate::peer::record::Untrusted> for Refusal {
    fn from(untrusted: crate::peer::record::Untrusted) -> Self {
        from_not_trusted(untrusted.into())
    }
}

/// The one split every layer error, a record error and startup trouble take: a layer decision when
/// a person can help (and the retry says whether waiting alone may also pass it), a fault of the
/// moment when a retry can help and no person can, and a failed fault when neither can.
pub(crate) fn split(retry: Retry, can_help: bool, detail: &impl std::fmt::Display) -> Refusal {
    let detail = detail.to_string();
    if can_help {
        Refusal::Layer { detail, retry }
    } else if retry == Retry::Never {
        Refusal::Failed { detail }
    } else {
        Refusal::Momentary { detail, retry }
    }
}

impl From<crate::peer::messages::MessageError> for Refusal {
    fn from(error: crate::peer::messages::MessageError) -> Self {
        use crate::peer::messages::MessageError;
        match error {
            MessageError::Refused(refusal) => refusal,
            MessageError::Record(error) => error.into(),
            MessageError::Rights(error) => error.into(),
            other => split(other.retry(), other.person_can_help(), &other),
        }
    }
}

impl From<crate::peer::actions::ActionError> for Refusal {
    fn from(error: crate::peer::actions::ActionError) -> Self {
        use crate::peer::actions::ActionError;
        match error {
            ActionError::Refused(refusal) => refusal,
            ActionError::Record(error) => error.into(),
            ActionError::Rights(error) => error.into(),
            other => split(other.retry(), other.person_can_help(), &other),
        }
    }
}

impl From<crate::peer::folder::FolderError> for Refusal {
    fn from(error: crate::peer::folder::FolderError) -> Self {
        use crate::peer::folder::FolderError;
        match error {
            FolderError::Refused(refusal) => refusal,
            FolderError::Record(error) => error.into(),
            FolderError::Rights(error) => error.into(),
            FolderError::RefusedByProduct => Self::Product,
            other => split(other.retry(), other.person_can_help(), &other),
        }
    }
}

impl From<crate::peer::streams::StreamError> for Refusal {
    fn from(error: crate::peer::streams::StreamError) -> Self {
        use crate::peer::streams::StreamError;
        match error {
            StreamError::Refused(refusal) => refusal,
            StreamError::Record(error) => error.into(),
            StreamError::Rights(error) => error.into(),
            StreamError::RefusedByProduct => Self::Product,
            other => split(other.retry(), other.person_can_help(), &other),
        }
    }
}

impl From<crate::peer::rights::RightsError> for Refusal {
    fn from(error: crate::peer::rights::RightsError) -> Self {
        use crate::peer::rights::RightsError;
        match error {
            RightsError::Refused(refusal) | RightsError::Paced(refusal) => refusal,
            RightsError::Record(error) => error.into(),
            RightsError::UnknownRight { right } => Self::UnknownRight { right },
            RightsError::NoSuchRight { right, .. } => Self::NoRight { right },
            // A grant error names a right while `Refusal::NotSupplied` names an operation, so
            // the generic split carries its own words instead of losing the right.
            other => split(other.retry(), other.person_can_help(), &other),
        }
    }
}

impl From<crate::peer::connect::RecordFault> for Refusal {
    fn from(fault: crate::peer::connect::RecordFault) -> Self {
        use crate::peer::connect::RecordFault;
        match fault {
            RecordFault::Deferred(failure) => from_connect(failure),
            RecordFault::Unusable(error) => error.into(),
        }
    }
}

impl From<&crate::peer::record::RecordError> for Refusal {
    fn from(error: &crate::peer::record::RecordError) -> Self {
        Self::from(&crate::peer::record::RecordTrouble::of(error))
    }
}

impl From<crate::peer::record::RecordError> for Refusal {
    fn from(error: crate::peer::record::RecordError) -> Self {
        Self::from(&error)
    }
}

/// A record fault becomes the refusal its classification names.
impl From<&crate::peer::record::RecordTrouble> for Refusal {
    fn from(trouble: &crate::peer::record::RecordTrouble) -> Self {
        record_trouble_refusal(
            trouble.kind,
            &trouble.detail,
            trouble.retry,
            trouble.person_can_help,
        )
    }
}

/// One record fault's refusal, whether it arrives as a `RecordError`, a `ConnectFailure` or a
/// `RecordTrouble`: its kind names a trust or not-paired fact or an unusable record, and any other
/// record fault takes the layer's split from its retry and person-can-help answers.
fn record_trouble_refusal(
    kind: crate::peer::record::RecordTroubleKind,
    detail: &str,
    retry: Retry,
    person_can_help: bool,
) -> Refusal {
    use crate::peer::record::RecordTroubleKind;
    match kind {
        RecordTroubleKind::TrustWithdrawn => Refusal::TrustWithdrawn,
        RecordTroubleKind::NotPaired => Refusal::NotPaired,
        RecordTroubleKind::Unusable => Refusal::RecordUnusable {
            detail: detail.to_owned(),
        },
        RecordTroubleKind::Other => split(retry, person_can_help, &detail),
    }
}

/// A beacon that could not be asked is the fact that says so, and one that answered that it has no
/// room is its own capacity fact. A peer the beacon holds no registration for or does not know, a
/// payload it did not hand over, a tunnel it already carries, and a payload it could not seal are
/// all retryable; the slow-down carries its wait.
impl From<crate::beacon::BeaconError> for Refusal {
    fn from(error: crate::beacon::BeaconError) -> Self {
        use crate::beacon::BeaconError;
        use crate::beacon::wire::Refusal as BeaconRefusal;
        match &error {
            BeaconError::Unavailable | BeaconError::Transport(_) => Self::BeaconUnreachable {
                cause: error.to_string(),
            },
            BeaconError::Full => Self::BeaconFull {
                cause: error.to_string(),
            },
            BeaconError::Refused(BeaconRefusal::TunnelNotAsked) => Self::Tunnel {
                reason: TunnelReason::NotAsked,
            },
            BeaconError::Refused(BeaconRefusal::TunnelFull) => Self::Tunnel {
                reason: TunnelReason::AtCapacity,
            },
            BeaconError::Refused(BeaconRefusal::TunnelCarried) => Self::Momentary {
                detail: crate::peer::recovery::CARRIED.to_owned(),
                retry: Retry::Now,
            },
            BeaconError::Refused(BeaconRefusal::Slow { retry_after }) => Self::Momentary {
                detail: error.to_string(),
                retry: Retry::After(*retry_after),
            },
            BeaconError::SealFailed => Self::Momentary {
                detail: error.to_string(),
                retry: Retry::Now,
            },
            BeaconError::Record(error) => Self::from(error),
            BeaconError::NoRegistration(_)
            | BeaconError::NotDelivered(_)
            | BeaconError::UnknownPeer(_) => Self::Momentary {
                detail: error.to_string(),
                retry: Retry::Later,
            },
            _ => Self::Failed {
                detail: error.to_string(),
            },
        }
    }
}
