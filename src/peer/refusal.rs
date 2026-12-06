//! The one vocabulary for a pair that is not working.
//!
//! This module is the one set of reasons the seam shows, one spelling per fact, and
//! [`Refusal::person_can_help`] says for each whether a person's act can change it. The audit
//! log's numeric codes are a closed set, one per fact, and are not this type's rendering.

use std::fmt;
use std::net::SocketAddr;

use crate::identity::Fingerprint;
use crate::peer::access::Capability;
use crate::peer::record::Timestamp;

/// Why a pair is not working, in the one vocabulary the product is shown.
///
/// A refusal is a fact about this machine or about what an address answered, never a claim
/// about the peer itself. The two connection-manager shapes for "another machine's key
/// answered" are one variant here, carrying the addresses it answered from.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The transport did not attest the peer, so nothing about a pair applies.
    NotAuthenticated,
    /// This machine has no record of the peer, or its record does not say a person paired it.
    NotPaired,
    /// A person withdrew this machine's trust in the peer.
    TrustWithdrawn,
    /// Three failed comparisons closed the pair until a person clears the lock.
    Closed,
    /// This machine could not read the peer's record at this instant.
    Unreadable {
        /// The record's own words. A refusal read back from the audit log carries none: the log
        /// records the act, not the record's words.
        detail: String,
    },
    /// A person withdrew a right the pair held, at `at`.
    RightWithdrawn {
        /// When the right was withdrawn.
        at: Timestamp,
    },
    /// A right's term passed, at `at`.
    RightEnded {
        /// When the term ended.
        at: Timestamp,
    },
    /// The pair holds no right for this capability.
    NoRight {
        /// The capability that was asked for.
        capability: Capability,
    },
    /// The floor refused the capability: the host's policy.
    Floor {
        /// The reason, in the words of the policy that refused.
        reason: String,
    },
    /// This machine has no supply for the capability: nowhere to put a message, nowhere to put a
    /// file, or no capture for its screen.
    ///
    /// It is the floor step's answer and not the right step's, because it is this machine's own
    /// fact about itself rather than anything about the pair: the right may well be on file, and
    /// a row granted on a machine that had the supply then stays there. No person's act can change
    /// it — a person cannot give a machine somewhere to put what it has nowhere to put.
    NotSupplied {
        /// The capability this machine cannot carry out.
        capability: Capability,
    },
    /// The floor panicked while it was asked, so this machine has no answer from it.
    ///
    /// The pair's service survives: the caller gets this refusal, the lock the floor was asked
    /// without is not poisoned, and the machine keeps running. No person can mend a floor that
    /// panics, so this is not one to act on.
    FloorBroken,
    /// An address answered with a key that is not the peer's.
    ///
    /// The recovery policy goes on dialling the rest of the list and the next episode, because a
    /// different machine at that address can go away as quickly as it arrived; the address is
    /// dropped from the record so the next dial does not meet it again. No person is asked to act
    /// on this one.
    WrongKey {
        /// The keys that answered, one per address, in the order they answered.
        answered: Vec<(SocketAddr, Fingerprint)>,
    },
    /// No address this machine tried reached the peer.
    NoPath {
        /// Every address the dial failed at, in the order it tried them.
        candidates: Vec<SocketAddr>,
        /// What this machine has not ruled out, in the transport's own words.
        cause: String,
    },
    /// The beacon could not be asked.
    BeaconUnreachable {
        /// The beacon's or the transport's own words.
        cause: String,
    },
    /// A connection the pair held ended before the pair used it.
    Lost {
        /// The address the connection was at.
        address: SocketAddr,
        /// What ended it.
        cause: String,
    },
    /// A connection the pair held through the beacon ended: the beacon went away, its byte limit
    /// was reached, or the pair's own side ended it.
    ///
    /// It names no address: a tunnel has no address a product may act on, and the one it
    /// would show is a placeholder the next attempt never dials.
    TunnelLost {
        /// What ended it, in the beacon's or the transport's own words.
        cause: String,
    },
    /// The beacon would not carry the pair.
    Tunnel {
        /// Why it would not, or why it stopped.
        reason: TunnelReason,
    },
    /// A fault of the moment: a lock another writer holds, a directory that is not there, an
    /// operating-system refusal that may pass. It is retried inside the runner and is not a
    /// decision about the peer.
    Momentary {
        /// The fault, in the layer's own words.
        detail: String,
    },
    /// A layer's own decision that is not about the pair: a queue or memory this build cannot
    /// read, a full queue, a body past its cap, a frame this build does not write. A person
    /// repairs or clears it; it is not a statement about the peer. A fault a retry can mend is
    /// [`Refusal::Momentary`], and this is not one.
    Layer {
        /// The layer's own words.
        detail: String,
    },
    /// There is no beacon configured and the record remembers no address: configuration,
    /// not a network state that can pass.
    Nowhere,
}

/// Why the beacon would not carry a pair, or would not go on carrying it.
///
/// It is the tunnel's own vocabulary: every variant is a fact about the beacon or about
/// the peer's own asking, never about the peer's identity or trust — those are decided by
/// the pair's own handshake, which a tunnel does not change.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelReason {
    /// The peer was not asking for this machine at the same moment. The tunnel needs both
    /// machines, so a peer whose runner is not dialling cannot be reached this way.
    NotAsked,
    /// The beacon was carrying as many pairs as it allows, or holding as many requests as it
    /// allows — in all, or, for its waiting requests, from this machine alone.
    AtCapacity,
    /// The beacon already carries a tunnel for this pair, so a second request for it had nothing
    /// to pair with. It is not a shortage of places: the pair's own tunnel is live.
    Carried,
    /// The beacon would not accept this machine's consent for the pair.
    Refused,
    /// The beacon paired this machine with another machine: the tunnel's own handshake proved
    /// a key that is not the peer's, exactly as a direct address that answered with another
    /// key does. It is a fact about the beacon, which is why no address is named.
    WrongPeer,
}

impl fmt::Display for TunnelReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAsked => f.write_str("the peer was not asking for this machine"),
            Self::AtCapacity => f.write_str(
                "the beacon has no room: as many tunnels carried, or as many requests held — in \
                 all, or from this machine alone — as it allows",
            ),
            Self::Carried => f.write_str("the beacon already carries this pair"),
            Self::Refused => f.write_str("the beacon refused this machine's consent"),
            Self::WrongPeer => f.write_str("the beacon paired this machine with another machine"),
        }
    }
}

/// One step of the plan's order.
///
/// A future step is added without breaking a consumer's match.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The connection proved no key, or not this pair's machine.
    Authenticate,
    /// The pair holds no right the question could use.
    Right,
    /// The floor: the host's policy, or this machine's own answer at the floor — no supply for the
    /// capability, or a floor that panicked while it was asked.
    Floor,
}

impl Step {
    /// The byte a frame writes for this step, and the log's step byte.
    pub(crate) const fn as_byte(self) -> u8 {
        match self {
            Self::Authenticate => 1,
            Self::Right => 2,
            Self::Floor => 3,
        }
    }

    /// The step a byte names, when it is one this build knows.
    pub(crate) const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Authenticate),
            2 => Some(Self::Right),
            3 => Some(Self::Floor),
            _ => None,
        }
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Authenticate => f.write_str("authenticate"),
            Self::Right => f.write_str("right"),
            Self::Floor => f.write_str("the floor"),
        }
    }
}

impl Refusal {
    /// The step a rights decision refused at.
    ///
    /// Only a rights refusal is answered by [`Step`]; a connection reason reads as the
    /// authenticate step, because no pair was reached to ask a right about.
    #[must_use]
    pub const fn step(&self) -> Step {
        match self {
            Self::NoRight { .. } | Self::RightWithdrawn { .. } | Self::RightEnded { .. } => {
                Step::Right
            }
            Self::Floor { .. } | Self::NotSupplied { .. } | Self::FloorBroken => Step::Floor,
            _ => Step::Authenticate,
        }
    }

    /// Whether a person's act can change this answer.
    ///
    /// True for everything a person decides or repairs — a pairing, a trust, a right, the
    /// floor, an unreadable record, a copied root — and false for everything the
    /// network, the beacon, a moment or this machine's own supplies decide.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        match self {
            Self::NotPaired
            | Self::TrustWithdrawn
            | Self::Closed
            | Self::Unreadable { .. }
            | Self::RightWithdrawn { .. }
            | Self::RightEnded { .. }
            | Self::NoRight { .. }
            | Self::Floor { .. }
            | Self::Layer { .. }
            | Self::Nowhere => true,
            Self::NotAuthenticated
            | Self::NoPath { .. }
            | Self::BeaconUnreachable { .. }
            | Self::Lost { .. }
            | Self::TunnelLost { .. }
            | Self::Tunnel { .. }
            | Self::WrongKey { .. }
            | Self::Momentary { .. }
            | Self::NotSupplied { .. }
            | Self::FloorBroken => false,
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
            Self::Unreadable { detail } if detail.is_empty() => {
                f.write_str("the peer's record cannot be read")
            }
            Self::Unreadable { detail } => write!(f, "the peer's record cannot be read: {detail}"),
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
            Self::Nowhere => f.write_str("no beacon is configured and no address is remembered"),
        }
    }
}

impl std::error::Error for Refusal {}

/// The one vocabulary's reading of a record that does not vouch for a pair.
pub(crate) fn from_not_trusted(cause: crate::peer::recovery::NotTrustedCause) -> Refusal {
    use crate::peer::recovery::NotTrustedCause;
    match cause {
        NotTrustedCause::NoRecord => Refusal::NotPaired,
        NotTrustedCause::Closed => Refusal::Closed,
        NotTrustedCause::Withdrawn => Refusal::TrustWithdrawn,
        NotTrustedCause::Unreadable { detail } => Refusal::Unreadable { detail },
    }
}

/// The one vocabulary's reading of a dial's own failure.
pub(crate) fn from_connect(failure: crate::peer::recovery::ConnectFailure) -> Refusal {
    use crate::peer::recovery::ConnectFailure;
    match failure {
        ConnectFailure::BeaconUnreachable { cause, .. } => Refusal::BeaconUnreachable { cause },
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
        ConnectFailure::Nowhere { .. } => Refusal::Nowhere,
    }
}

/// The one vocabulary's reading of a reason a keeper stopped.
pub(crate) fn from_stop(cause: crate::peer::recovery::StopCause) -> Refusal {
    use crate::peer::recovery::StopCause;
    match cause {
        StopCause::NotTrusted(cause) => from_not_trusted(cause),
        StopCause::Nowhere => Refusal::Nowhere,
    }
}

/// The one vocabulary's reading of a reading service that ended.
pub(crate) fn from_inbox(error: crate::peer::inbox::InboxError) -> Refusal {
    use crate::peer::inbox::InboxError;
    match error {
        InboxError::Messages(error) => Refusal::from(*error),
        InboxError::Actions(error) => Refusal::from(*error),
        InboxError::Transfers(error) => Refusal::from(*error),
        // A fault from a layer whose only decision is the rights question is split by the one
        // deferrable rule like every other layer's: a deferrable fault becomes a moment's, a
        // non-deferrable one a layer's, and a record this machine cannot read becomes
        // `Refusal::Unreadable`. A view's or a listing's own answers are answers on its stream,
        // not errors.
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

/// The record's own classifier, read into the one vocabulary: the same record answers the same
/// reason here and in the keeper, because both ask [`crate::peer::record::PeerRecord::untrusted`].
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

/// The one split every layer error takes: a refusal it already holds is answered as itself, and
/// its own error is a fault of the moment when the layer says a retry can mend it, or a layer
/// decision when it cannot.
fn split(deferrable: bool, detail: &impl std::fmt::Display) -> Refusal {
    if deferrable {
        Refusal::Momentary {
            detail: detail.to_string(),
        }
    } else {
        Refusal::Layer {
            detail: detail.to_string(),
        }
    }
}

/// The message layer's error, split by the one deferrable rule:
/// [`crate::peer::messages::MessageError::deferrable`], which is
/// [`crate::peer::record::RecordError::deferrable`]'s.
impl From<crate::peer::messages::MessageError> for Refusal {
    fn from(error: crate::peer::messages::MessageError) -> Self {
        use crate::peer::messages::MessageError;
        match error {
            MessageError::Refused(refusal) => refusal,
            MessageError::Record(error) => error.into(),
            other => split(other.deferrable(), &other),
        }
    }
}

/// The action layer's error, split by the one deferrable rule:
/// [`crate::peer::actions::ActionError::deferrable`], which is
/// [`crate::peer::record::RecordError::deferrable`]'s.
impl From<crate::peer::actions::ActionError> for Refusal {
    fn from(error: crate::peer::actions::ActionError) -> Self {
        use crate::peer::actions::ActionError;
        match error {
            ActionError::Refused(refusal) => refusal,
            ActionError::Record(error) => error.into(),
            other => split(other.deferrable(), &other),
        }
    }
}

/// The transfer layer's error, split by the one deferrable rule:
/// [`crate::peer::transfer::TransferError::deferrable`], which is
/// [`crate::peer::record::RecordError::deferrable`]'s.
impl From<crate::peer::transfer::TransferError> for Refusal {
    fn from(error: crate::peer::transfer::TransferError) -> Self {
        use crate::peer::transfer::TransferError;
        match error {
            TransferError::Refused(refusal) => refusal,
            TransferError::Record(error) => error.into(),
            other => split(other.deferrable(), &other),
        }
    }
}

/// The rights layer's error, split by the one deferrable rule:
/// [`crate::peer::rights::RightsError::deferrable`], which is
/// [`crate::peer::record::RecordError::deferrable`]'s.
impl From<crate::peer::rights::RightsError> for Refusal {
    fn from(error: crate::peer::rights::RightsError) -> Self {
        use crate::peer::rights::RightsError;
        match error {
            RightsError::Refused(refusal) => refusal,
            RightsError::Record(error) => error.into(),
            other => split(other.deferrable(), &other),
        }
    }
}

/// The record's error, split by the one deferrable rule:
/// [`crate::peer::record::RecordError::deferrable`]. A record this machine cannot read is
/// [`Refusal::Unreadable`], not a layer's decision.
impl From<crate::peer::record::RecordError> for Refusal {
    fn from(error: crate::peer::record::RecordError) -> Self {
        if error.deferrable() {
            Self::Momentary {
                detail: error.to_string(),
            }
        } else {
            Self::Unreadable {
                detail: error.to_string(),
            }
        }
    }
}
