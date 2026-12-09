//! One case about the failure vocabulary: every failure a host can hold answers the one question
//! exactly as the refusal it converts to answers it.
//!
//! It reaches `internals` for the one payload a consumer cannot build — an access list the
//! platform refused to read — and for the beacon's own error, which is not a product surface.
use std::io;
use std::path::PathBuf;

use mahbot_peers::identity::{Fingerprint, PeerId};
use mahbot_peers::internals::beacon::{BeaconError, Refusal as BeaconRefusal};
use mahbot_peers::internals::identity::access::{symbolic_link, unreadable_access};
use mahbot_peers::internals::peer::ConnectFailure;
use mahbot_peers::peer::{
    ActionError, ActionMalformed, AuditError, Capability, FactError, FramingFault, Label,
    LabelError, MessageError, MessageMalformed, Pair, RecordError, RecordMalformed, Refusal,
    RefusedReason, RightsError, SinkError, Timestamp, ToolNameError, TransferError,
    TransferNameError, ViewOutcome,
};

/// The moment the errors this case builds are dated at.
const NOW: Timestamp = Timestamp::from_unix_seconds(1_700_000_000);

/// Every failure a host can hold answers the one question exactly as the refusal it converts to
/// answers it.
///
/// The conversion is the crate's own reading of a layer's error, so a variant answered one way and
/// converted another is one rule stated twice and drifted. Every variant of every error type that
/// converts is listed, and the inventory's completeness check reads this file's text against the
/// declarations, so a variant added without a case here fails the suite. Beside it, the facts this
/// crate decides are asserted in the class the rule gives them: an argument the host passed — a
/// body past its cap, a tool's or a transfer's name, a label, a destination whose access could not
/// be judged, the storage root — a full queue of this machine's own, and another machine's answer
/// are no person's act, while an access list the platform would not read is a moment rather than a
/// fault nobody can change. The two names a host can pass and this machine cannot use print one
/// sentence, the beacon's slow exchange and an unreadable access list reach the product as the same
/// moment, and a right whose term passed answers the same in the state it leaves and in the refusal
/// that names it.
pub(crate) fn a_failure_answers_as_the_refusal_it_converts_to() -> Result<(), String> {
    let peer = Fingerprint::from_hex(&"0".repeat(64)).ok_or("a fingerprint is 64 hex digits")?;
    let id = PeerId::from_hex(&"0".repeat(64)).ok_or("a peer id is 64 hex digits")?;
    let pair = Pair::new(
        peer,
        &Label::new("assistant").map_err(|error| error.to_string())?,
    );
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
            ActionError::TooLarge {
                path: path(),
                bytes: 1 << 30,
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

    // The facts this crate decides, in the class the rule gives them.
    for (what, answer) in [
        ("a missing storage root", record().person_can_help()),
        ("a missing storage root's log", audit().person_can_help()),
        (
            "a body past the cap",
            MessageError::Body {
                bytes: 5_000,
                limit: 4_096,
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
    ] {
        if answer {
            return Err(format!("{what} is answered as a person's to repair"));
        }
    }
    // The two names the host can pass and this machine cannot use print one sentence: the fact is
    // the same, and only the rule the name broke follows it.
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

/// The beacon's answer that it has no room reaches the product as a capacity fact of its own, not
/// as an unreachable service.
///
/// A beacon error and a dial that met one are the same fact, and neither is answered as the beacon
/// being gone: a person's act is a beacon on a machine with more memory, and a retry may find a
/// place free, so the fact names capacity and not the network.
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

/// The record's refusal about a file whose access rule answered `reason`.
fn record_with(reason: mahbot_peers::identity::Insecurity) -> RecordError {
    RecordError::Insecure {
        path: PathBuf::from("/root/peers"),
        reason,
    }
}

/// Check every failure of one type against the refusal it converts to.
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
