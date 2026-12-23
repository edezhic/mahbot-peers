//! The one vocabulary for a pair that is not working: one spelling per fact, and
//! `Refusal::person_can_help` says for each whether a person's act can change it. The audit log's
//! numeric codes are a closed set, one per fact, and are not this type's rendering.

use std::fmt;
use std::net::SocketAddr;

use crate::identity::Fingerprint;
use crate::peer::access::Capability;
use crate::peer::binding::version_disagreement;
use crate::peer::record::Timestamp;

/// A refusal is a fact about this machine, about what a connection or an address answered, or about
/// the far product's decision, never a claim about the peer itself.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    NotAuthenticated,
    /// The version travels once per connection, before any frame, so nothing on it is read and the
    /// connection is not kept; a direct address that answered so is not a route and is forgotten.
    Version {
        spoken: u8,
        theirs: u8,
    },
    BeaconVersion {
        spoken: u8,
        theirs: u8,
    },
    NotPaired,
    TrustWithdrawn,
    Closed,
    /// It could not be read, its bytes are not one this build reads, or its access lets another
    /// account change it.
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
        capability: Capability,
    },
    /// The floor is one of the machine's supplies, so the host reconfigures it: this refusal is not
    /// a person's to mend.
    Floor {
        reason: String,
    },
    NotSupplied {
        capability: Capability,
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
    },
    /// A person repairs or clears it; it is not a statement about the peer.
    Layer {
        detail: String,
    },
    Failed {
        detail: String,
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

    /// The wire carries a step and not the refusal, so for the rights refusals — the ones the wire
    /// actually carries — this is the coarsest answer that holds for every one of them. A
    /// connection refusal reads as `Step::Authenticate`, and a product holding the refusal asks
    /// `Refusal::person_can_help` for the precise answer.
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
    /// Only a rights refusal is answered by `Step`; a connection reason reads as the authenticate
    /// step, because no pair was reached to ask a right about.
    #[must_use]
    pub(crate) const fn wire_step(&self) -> Step {
        match self {
            Self::NoRight { .. } | Self::RightWithdrawn { .. } | Self::RightEnded { .. } => {
                Step::Right
            }
            Self::Floor { .. } | Self::NotSupplied { .. } | Self::FloorBroken => Step::Floor,
            Self::UnknownFolder => Step::Folder,
            Self::Product => Step::Product,
            _ => Step::Authenticate,
        }
    }

    /// True for everything a person decides or repairs — a pairing, a trust, a right, a record this
    /// machine will not use, a layer decision, a beacon with no room — and false for the network, a
    /// beacon that cannot be reached, a moment, this machine's own supplies, a configuration the
    /// host passed and the host's floor.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        match self {
            Self::NotPaired
            | Self::TrustWithdrawn
            | Self::Closed
            | Self::RecordUnusable { .. }
            | Self::Version { .. }
            | Self::BeaconVersion { .. }
            | Self::BeaconFull { .. }
            | Self::RightWithdrawn { .. }
            | Self::RightEnded { .. }
            | Self::NoRight { .. }
            | Self::Layer { .. } => true,
            Self::Tunnel { reason } => reason.person_can_help(),
            Self::NotAuthenticated
            | Self::NoPath { .. }
            | Self::BeaconUnreachable { .. }
            | Self::Lost { .. }
            | Self::TunnelLost { .. }
            | Self::WrongKey { .. }
            | Self::Momentary { .. }
            | Self::Floor { .. }
            | Self::NotSupplied { .. }
            | Self::FloorBroken
            | Self::Failed { .. }
            | Self::Nowhere
            | Self::UnknownFolder
            | Self::Product => false,
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAuthenticated => f.write_str("the connection did not prove which peer it is"),
            Self::Version { spoken, theirs } => {
                f.write_str("a connection that answered with the peer's key speaks ")?;
                version_disagreement(f, *spoken, *theirs)
            }
            Self::BeaconVersion { spoken, theirs } => {
                f.write_str("the beacon speaks ")?;
                crate::beacon::version_disagreement(f, *spoken, *theirs)
            }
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
            Self::NoRight { capability } => write!(f, "the pair holds no right to {capability}"),
            Self::Floor { reason } => write!(f, "the floor refused: {reason}"),
            Self::NotSupplied { capability } => {
                write!(f, "this machine has no supply for {capability}")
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
            Self::Momentary { detail } => write!(f, "a fault of the moment: {detail}"),
            Self::Layer { detail } => write!(f, "a layer of this machine refused: {detail}"),
            Self::Failed { detail } => write!(f, "a fault no person's act changes: {detail}"),
            Self::Nowhere => f.write_str("no beacon is configured and no address is remembered"),
            Self::UnknownFolder => f.write_str("this machine exposes no folder by that name"),
            Self::Product => f.write_str("a product refused the request"),
        }
    }
}

impl std::error::Error for Refusal {}

pub(crate) fn from_not_trusted(cause: crate::peer::recovery::NotTrustedCause) -> Refusal {
    use crate::peer::recovery::NotTrustedCause;
    match cause {
        NotTrustedCause::NoRecord => Refusal::NotPaired,
        NotTrustedCause::Closed => Refusal::Closed,
        NotTrustedCause::Withdrawn => Refusal::TrustWithdrawn,
        NotTrustedCause::Unreadable { detail } => Refusal::RecordUnusable { detail },
    }
}

pub(crate) fn from_connect(failure: crate::peer::recovery::ConnectFailure) -> Refusal {
    use crate::peer::recovery::ConnectFailure;
    match failure {
        ConnectFailure::BeaconUnreachable { cause, .. } => Refusal::BeaconUnreachable { cause },
        ConnectFailure::BeaconFull { cause, .. } => Refusal::BeaconFull { cause },
        ConnectFailure::Version { spoken, theirs, .. } => Refusal::Version { spoken, theirs },
        ConnectFailure::BeaconVersion { spoken, theirs, .. } => {
            Refusal::BeaconVersion { spoken, theirs }
        }
        ConnectFailure::NoDirectPath {
            candidates, cause, ..
        } => Refusal::NoPath { candidates, cause },
        ConnectFailure::WrongPeer {
            presented, address, ..
        } => Refusal::WrongKey {
            answered: vec![(address, presented)],
        },
        ConnectFailure::NotTrusted { cause, .. } => from_not_trusted(cause),
        ConnectFailure::Deferred { detail, .. } => Refusal::Momentary { detail },
        ConnectFailure::Ended { address, cause, .. } => Refusal::Lost { address, cause },
        ConnectFailure::TunnelEnded { cause, .. } => Refusal::TunnelLost { cause },
        ConnectFailure::TunnelRefused { reason, .. } => Refusal::Tunnel { reason },
        // A status and not a refusal, in the one sentence every place that words it uses.
        ConnectFailure::Carried => Refusal::Momentary {
            detail: crate::peer::recovery::CARRIED.to_owned(),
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
        InboxError::Transfers(error) => Refusal::from(*error),
        InboxError::Folders(error) => Refusal::from(*error),
        InboxError::Streams(error) => Refusal::from(*error),
        InboxError::Rights(error) => Refusal::from(*error),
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
        use crate::peer::record::Untrusted;
        match untrusted {
            Untrusted::Withdrawn(_) => Self::TrustWithdrawn,
            Untrusted::Closed(_) => Self::Closed,
            Untrusted::NotPaired(_) => Self::NotPaired,
        }
    }
}

/// The one split every layer error takes: a refusal it already holds is answered as itself, and its
/// own error is a fault of the moment when the layer says a retry can mend it, or a layer decision
/// when it cannot.
fn split(deferrable: bool, can_help: bool, detail: &impl std::fmt::Display) -> Refusal {
    if deferrable {
        Refusal::Momentary {
            detail: detail.to_string(),
        }
    } else if can_help {
        Refusal::Layer {
            detail: detail.to_string(),
        }
    } else {
        Refusal::Failed {
            detail: detail.to_string(),
        }
    }
}

impl From<crate::peer::messages::MessageError> for Refusal {
    fn from(error: crate::peer::messages::MessageError) -> Self {
        use crate::peer::messages::MessageError;
        match error {
            MessageError::Refused(refusal) => refusal,
            MessageError::Record(error) => error.into(),
            MessageError::Rights(error) => error.into(),
            other => split(other.deferrable(), other.person_can_help(), &other),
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
            other => split(other.deferrable(), other.person_can_help(), &other),
        }
    }
}

impl From<crate::peer::transfer::TransferError> for Refusal {
    fn from(error: crate::peer::transfer::TransferError) -> Self {
        use crate::peer::transfer::TransferError;
        match error {
            TransferError::Refused(refusal) => refusal,
            TransferError::Record(error) => error.into(),
            TransferError::Rights(error) => error.into(),
            other => split(other.deferrable(), other.person_can_help(), &other),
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
            other => split(other.deferrable(), other.person_can_help(), &other),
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
            other => split(other.deferrable(), other.person_can_help(), &other),
        }
    }
}

impl From<crate::peer::rights::RightsError> for Refusal {
    fn from(error: crate::peer::rights::RightsError) -> Self {
        use crate::peer::rights::RightsError;
        match error {
            RightsError::Refused(refusal) => refusal,
            RightsError::Record(error) => error.into(),
            RightsError::NotSupplied { capability } => Self::NotSupplied { capability },
            other => split(other.deferrable(), other.person_can_help(), &other),
        }
    }
}

impl From<crate::peer::record::RecordError> for Refusal {
    fn from(error: crate::peer::record::RecordError) -> Self {
        use crate::peer::record::RecordError;
        if error.deferrable() {
            return Self::Momentary {
                detail: error.to_string(),
            };
        }
        if matches!(error, RecordError::TrustWithdrawn { .. }) {
            return Self::TrustWithdrawn;
        }
        if matches!(error, RecordError::Unpaired { .. }) {
            return Self::NotPaired;
        }
        let detail = error.to_string();
        if matches!(
            error,
            RecordError::Insecure { .. } | RecordError::Malformed { .. }
        ) && error.person_can_help()
        {
            return Self::RecordUnusable { detail };
        }
        if error.person_can_help() {
            Self::Layer { detail }
        } else {
            Self::Failed { detail }
        }
    }
}

/// A beacon that could not be asked is the fact that says so, one that answered that it has no room
/// is its own capacity fact, and one that speaks another version is that fact and not an
/// unreachable service. The status that it already carries the pair and an exchange that did not
/// finish in its bound are both `Momentary`.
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
            BeaconError::VersionMismatch { beacon, spoken } => Self::BeaconVersion {
                spoken: *spoken,
                theirs: *beacon,
            },
            BeaconError::Refused(reason) => match reason {
                BeaconRefusal::TunnelNotAsked => Self::Tunnel {
                    reason: TunnelReason::NotAsked,
                },
                BeaconRefusal::TunnelFull => Self::Tunnel {
                    reason: TunnelReason::AtCapacity,
                },
                BeaconRefusal::TunnelCarried => Self::Momentary {
                    detail: crate::peer::recovery::CARRIED.to_owned(),
                },
                BeaconRefusal::Slow => Self::Momentary {
                    detail: error.to_string(),
                },
                _ => Self::Failed {
                    detail: error.to_string(),
                },
            },
            _ => Self::Failed {
                detail: error.to_string(),
            },
        }
    }
}
