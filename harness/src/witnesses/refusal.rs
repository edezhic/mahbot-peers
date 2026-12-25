//! One case: every failure a host can hold answers the one question as the refusal it converts to.
use std::io;
use std::path::PathBuf;
use std::time::Duration;

use mahbot_peers::identity::{Fingerprint, PeerId};
use mahbot_peers::internals::beacon::{BeaconError, Refusal as BeaconRefusal};
use mahbot_peers::internals::identity::access::{symbolic_link, unreadable_access};
use mahbot_peers::internals::peer::ConnectFailure;
use mahbot_peers::peer::{
    ActionError, ActionMalformed, AuditError, Capability, FactError, FolderError, FramingFault,
    Label, LabelError, MAX_LIVE_STREAMS, MessageError, MessageMalformed, Pair, RecordError,
    RecordMalformed, Refusal, RefusedReason, RightsError, SinkError, Step, StreamError, Timestamp,
    ToolNameError, TransferError, TransferFailure, TransferNameError, ViewOutcome, ViewRefusal,
};

use super::support::StrErr;

const NOW: Timestamp = Timestamp::from_unix_seconds(1_700_000_000);

/// Every converting variant is listed, so a new variant's answer is a line somebody writes.
pub(crate) fn a_failure_answers_as_the_refusal_it_converts_to() -> Result<(), String> {
    let peer = Fingerprint::from_hex(&"0".repeat(64)).ok_or("a fingerprint is 64 hex digits")?;
    let id = PeerId::from_hex(&"0".repeat(64)).ok_or("a peer id is 64 hex digits")?;
    let pair = Pair::new(peer, &Label::new("assistant").str_err()?);
    let path = || PathBuf::from("/root/peers");
    let refused = || Refusal::NotPaired;
    let privacy = symbolic_link();
    let unjudged = || unreadable_access(io::Error::other("the access list could not be read"));
    let io_error = || io::Error::other("the operating system refused");

    let record = || RecordError::RootMissing { path: path() };
    let audit = || AuditError::RootMissing { path: path() };
    let rights = || RightsError::NotSupplied {
        capability: Capability::WORK,
    };

    agrees(
        "RecordError",
        vec![
            RecordError::RootMissing { path: path() },
            RecordError::Unreadable {
                path: path(),
                source: io_error(),
            },
            RecordError::Gone { path: path() },
            RecordError::Busy { peer: id },
            RecordError::Insecure {
                path: path(),
                reason: privacy.clone(),
            },
            RecordError::Insecure {
                path: path(),
                reason: unjudged(),
            },
            RecordError::Malformed {
                path: path(),
                reason: RecordMalformed::Magic,
            },
            RecordError::Io {
                path: path(),
                source: io_error(),
            },
            RecordError::TooLarge {
                path: path(),
                bytes: 1 << 30,
            },
            RecordError::AttemptInProgress {
                peer: id,
                expires_at: NOW,
            },
            RecordError::Closed { peer: id },
            RecordError::Claim {
                peer: id,
                reason: FactError::Magic,
            },
            RecordError::Binding {
                detail: "not a binding".to_owned(),
            },
            RecordError::TrustWithdrawn { peer: id },
            RecordError::Unpaired {
                peer: id,
                fact: "right",
            },
        ],
        RecordError::person_can_help,
    )?;
    agrees(
        "MessageError",
        vec![
            MessageError::RootMissing { path: path() },
            MessageError::Io {
                path: path(),
                source: io_error(),
            },
            MessageError::Insecure {
                path: path(),
                reason: privacy.clone(),
            },
            MessageError::Insecure {
                path: path(),
                reason: unjudged(),
            },
            MessageError::Malformed {
                path: path(),
                reason: MessageMalformed::Framing(FramingFault::Magic),
            },
            MessageError::Malformed {
                path: path(),
                reason: MessageMalformed::Empty,
            },
            MessageError::TooLarge {
                path: path(),
                bytes: 1 << 30,
            },
            MessageError::Full { peer, limit: 64 },
            MessageError::Refused(refused()),
            MessageError::Body {
                bytes: 5_000,
                limit: 4_096,
            },
            MessageError::Missing {
                journal: path(),
                lock: path(),
            },
            MessageError::Busy { peer },
            MessageError::Delivery { peer },
            MessageError::Record(record()),
            MessageError::Audit(audit()),
            MessageError::Rights(rights()),
            MessageError::Frame {
                reason: FramingFault::Truncated,
            },
            MessageError::Random,
        ],
        MessageError::person_can_help,
    )?;
    agrees(
        "ActionError",
        vec![
            ActionError::RootMissing { path: path() },
            ActionError::Io {
                path: path(),
                source: io_error(),
            },
            ActionError::Insecure {
                path: path(),
                reason: privacy.clone(),
            },
            ActionError::Insecure {
                path: path(),
                reason: unjudged(),
            },
            ActionError::Malformed {
                path: path(),
                reason: ActionMalformed::Framing(FramingFault::Magic),
            },
            ActionError::Malformed {
                path: path(),
                reason: ActionMalformed::Empty,
            },
            ActionError::Malformed {
                path: path(),
                reason: ActionMalformed::TooLarge { bytes: 1 << 30 },
            },
            ActionError::Malformed {
                path: path(),
                reason: ActionMalformed::TooMany {
                    entries: 65_537,
                    limit: 65_536,
                },
            },
            ActionError::Missing {
                journal: path(),
                lock: path(),
            },
            ActionError::Refused(refused()),
            ActionError::Body {
                bytes: 5_000,
                limit: 4_096,
            },
            ActionError::ToolName(ToolNameError::Empty),
            ActionError::NotSent { peer },
            ActionError::Unprepared { peer },
            ActionError::Busy { peer },
            ActionError::Untraced {
                peer,
                source: Box::new(ActionError::RootMissing { path: path() }),
            },
            ActionError::Execution { peer },
            ActionError::Record(record()),
            ActionError::Audit(audit()),
            ActionError::Rights(rights()),
            ActionError::Frame {
                reason: FramingFault::Magic,
            },
        ],
        ActionError::person_can_help,
    )?;
    agrees(
        "TransferError",
        vec![
            TransferError::Refused(refused()),
            TransferError::Limit { peer },
            TransferError::Empty,
            TransferError::TooLarge,
            TransferError::NoSource,
            TransferError::Record(record()),
            TransferError::Audit(audit()),
            TransferError::Rights(rights()),
        ],
        TransferError::person_can_help,
    )?;
    agrees(
        "FolderError",
        vec![
            FolderError::Refused(refused()),
            FolderError::Record(record()),
            FolderError::Audit(audit()),
            FolderError::Rights(rights()),
            FolderError::RefusedByPeer { step: Step::Right },
            FolderError::RefusedByProduct,
            FolderError::NotReached,
            FolderError::NoFetchSink,
            FolderError::UnknownFolder,
            FolderError::UnknownDestination,
            FolderError::NotFound,
            FolderError::Conflict,
            FolderError::EmptyRead,
            FolderError::TooLarge {
                bytes: Some(1 << 30),
                limit: 1 << 30,
            },
            FolderError::TooLarge {
                bytes: None,
                limit: 1 << 30,
            },
            FolderError::TooManyEntries { limit: 4096 },
            FolderError::DigestMismatch,
            FolderError::StoreFailed,
            FolderError::Stale,
            FolderError::SinkTaken,
            FolderError::SinkFull,
            FolderError::Malformed,
            FolderError::Lost,
            FolderError::Ended,
            FolderError::Busy,
            FolderError::RightWithdrawn { at: NOW },
            FolderError::RightEnded { at: NOW },
            FolderError::Rebound,
            FolderError::PairGone,
            FolderError::Lagged,
            FolderError::Limit {
                retry_after: Some(Duration::from_secs(1)),
            },
            FolderError::Limit { retry_after: None },
            FolderError::Unauthorised,
        ],
        FolderError::person_can_help,
    )?;
    agrees(
        "StreamError",
        vec![
            StreamError::Refused(refused()),
            StreamError::RefusedByPeer { step: Step::Right },
            StreamError::RefusedByProduct,
            StreamError::NotReached,
            StreamError::Lost,
            StreamError::Stopped,
            StreamError::RightWithdrawn { at: NOW },
            StreamError::RightEnded { at: NOW },
            StreamError::Rebound,
            StreamError::PairGone,
            StreamError::Closed,
            StreamError::Busy,
            StreamError::TooManyStarts {
                retry_after: Duration::from_secs(1),
            },
            StreamError::TooManyStreams {
                limit: MAX_LIVE_STREAMS,
            },
            StreamError::Unauthorised,
            StreamError::Malformed,
            StreamError::Record(record()),
            StreamError::Audit(audit()),
            StreamError::Rights(rights()),
        ],
        StreamError::person_can_help,
    )?;
    agrees(
        "RightsError",
        vec![
            RightsError::Record(record()),
            RightsError::Audit(audit()),
            RightsError::Refused(refused()),
            RightsError::NotWithdrawn { peer },
            RightsError::NoSuchRight {
                pair,
                capability: Capability::WRITE,
            },
            RightsError::NotSupplied {
                capability: Capability::WORK,
            },
        ],
        RightsError::person_can_help,
    )?;

    for refusal in [
        Refusal::from(MessageError::Missing {
            journal: path(),
            lock: path(),
        }),
        Refusal::from(ActionError::Missing {
            journal: path(),
            lock: path(),
        }),
    ] {
        if !matches!(refusal, Refusal::Layer { .. }) {
            return Err(format!(
                "a missing journal is answered as `{refusal}`, not as a layer fault"
            ));
        }
    }

    for (what, answer) in [
        ("a missing storage root", record().person_can_help()),
        ("a missing storage root's log", audit().person_can_help()),
        (
            "a body past the cap",
            MessageError::Body {
                bytes: 5 * 1024 * 1024,
                limit: 4 * 1024 * 1024,
            }
            .person_can_help(),
        ),
        (
            "a peer's full queue",
            MessageError::Full { peer, limit: 64 }.person_can_help(),
        ),
        (
            "a tool name the host declared",
            ActionError::ToolName(ToolNameError::Empty).person_can_help(),
        ),
        (
            "an access list the platform would not read",
            unjudged().person_can_help(),
        ),
        (
            "a destination whose access could not be judged",
            SinkError::Insecure {
                path: path(),
                reason: unjudged(),
            }
            .person_can_help(),
        ),
        (
            "a transfer name the host passed that reads as a path",
            TransferNameError::NotOneComponent.person_can_help(),
        ),
        (
            "a transfer name the host passed that no person can be shown",
            TransferNameError::Label(LabelError::Empty).person_can_help(),
        ),
        (
            "a label the host passed that no person can be shown",
            LabelError::Empty.person_can_help(),
        ),
        (
            "a message the receiver refused",
            RefusedReason::Rights.person_can_help(),
        ),
        ("a product's refusal", Refusal::Product.person_can_help()),
        ("the product step", Step::Product.person_can_help()),
        (
            "a product's message refusal",
            RefusedReason::Product.person_can_help(),
        ),
        (
            "a product-refused folder operation",
            FolderError::RefusedByProduct.person_can_help(),
        ),
        (
            "a product-refused stream",
            StreamError::RefusedByProduct.person_can_help(),
        ),
        (
            "a product-refused transfer",
            TransferFailure::RefusedByProduct.person_can_help(),
        ),
        (
            "a product-refused view",
            ViewRefusal::RefusedByProduct.person_can_help(),
        ),
    ] {
        if answer {
            return Err(format!("{what} is answered as a person's to repair"));
        }
    }
    // The two names the host can pass print one sentence: the same fact, a different broken rule.
    let as_path = TransferNameError::NotOneComponent.to_string();
    let as_label = TransferNameError::Label(LabelError::Empty).to_string();
    const NAME: &str = "a transfer's name cannot be used: ";
    if !as_path.starts_with(NAME) || !as_label.starts_with(NAME) {
        return Err(format!(
            "a name the host passed prints `{as_path}` or `{as_label}`, not one sentence for the \
             fact"
        ));
    }
    // A rule the platform would not let look is a moment, not a fault nobody can change.
    if !matches!(
        Refusal::from(record_with(unjudged())),
        Refusal::Momentary { .. }
    ) {
        return Err(
            "a record whose access list could not be read is not answered as a fault of the moment"
                .to_owned(),
        );
    }
    if !matches!(
        Refusal::from(BeaconError::Refused(BeaconRefusal::Slow)),
        Refusal::Momentary { .. }
    ) {
        return Err("a beacon's slow exchange is not answered as a fault of the moment".to_owned());
    }
    // A right whose term passed is the same fact in the state answer and in the refusal.
    let ended = ViewOutcome::RightEnded { at: NOW };
    if ended.person_can_help() != (Refusal::RightEnded { at: NOW }).person_can_help() {
        return Err(
            "a view ended by a right's term answers otherwise than the refusal that names it"
                .to_owned(),
        );
    }
    Ok(())
}

/// A beacon with no room is a capacity fact of its own, not an unreachable service.
pub(crate) fn a_full_beacon_is_a_capacity_fact() -> Result<(), String> {
    let peer = Fingerprint::from_hex(&"0".repeat(64)).ok_or("a fingerprint is 64 hex digits")?;
    let refused = [
        Refusal::from(BeaconError::Full),
        mahbot_peers::internals::peer::refusal::from_connect(ConnectFailure::BeaconFull {
            peer,
            cause: "no room".to_owned(),
        }),
    ];
    for refusal in &refused {
        if !matches!(refusal, Refusal::BeaconFull { .. }) {
            return Err(format!(
                "a beacon with no room was read as `{refusal}`, not as the beacon being full"
            ));
        }
        if !refusal.person_can_help() {
            return Err(format!(
                "a beacon with no room answers `{refusal}` as nobody's to mend, and a person can \
                 give it a machine with more memory"
            ));
        }
    }
    Ok(())
}

fn record_with(reason: mahbot_peers::identity::Insecurity) -> RecordError {
    RecordError::Insecure {
        path: PathBuf::from("/root/peers"),
        reason,
    }
}

fn agrees<T: Into<Refusal> + std::fmt::Display>(
    what: &str,
    failures: Vec<T>,
    answer: fn(&T) -> bool,
) -> Result<(), String> {
    for failure in failures {
        let direct = answer(&failure);
        let shown = failure.to_string();
        let converted = failure.into().person_can_help();
        if direct != converted {
            return Err(format!(
                "{what} `{shown}` answers {direct}, and the refusal it converts to answers \
                 {converted}"
            ));
        }
    }
    Ok(())
}
