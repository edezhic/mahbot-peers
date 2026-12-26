//! One case: every failure a host can hold answers the two questions as the refusal it converts to.
use std::io;
use std::path::PathBuf;
use std::time::Duration;

use mahbot_peers::identity::{Fingerprint, KeyFileError, PeerId};
use mahbot_peers::internals::beacon::{BeaconError, Refusal as BeaconRefusal};
use mahbot_peers::internals::identity::access::{symbolic_link, unreadable_access};
use mahbot_peers::internals::peer::ConnectFailure;
use mahbot_peers::peer::{
    ActionAnswer, ActionError, ActionMalformed, AuditError, Capability, DropReason, FactError,
    FolderError, FramingFault, Label, LabelError, Listing, MAX_FOLDER_ENTRIES, MAX_LIVE_STREAMS,
    MessageError, MessageMalformed, Pair, PairError, RecordError, RecordMalformed, Refusal,
    RefusedReason, Retry, RightsError, SinkError, Step, StreamError, TempDirError, Timestamp,
    ToolNameError, TransferError, TransferFailure, TransferLimit, TransferNameError,
    TransportError, TunnelReason, ViewOutcome, ViewRefusal,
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
                retry_after: Duration::from_secs(60),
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
        RecordError::retry,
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
        MessageError::retry,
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
            ActionError::Refused(Refusal::Momentary {
                detail: "a moment another attempt may pass".to_owned(),
                retry: Retry::After(Duration::from_secs(2)),
            }),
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
        ActionError::retry,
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
        TransferError::retry,
    )?;
    agrees(
        "FolderError",
        vec![
            FolderError::Refused(refused()),
            FolderError::Record(record()),
            FolderError::Audit(audit()),
            FolderError::Rights(rights()),
            FolderError::RefusedByPeer {
                step: Step::Right,
                retry: Retry::After(Duration::from_secs(3)),
            },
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
            FolderError::TooManyEntries {
                limit: MAX_FOLDER_ENTRIES,
            },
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
            FolderError::Unauthorised {
                retry: Retry::Later,
            },
        ],
        FolderError::person_can_help,
        FolderError::retry,
    )?;
    agrees(
        "StreamError",
        vec![
            StreamError::Refused(refused()),
            StreamError::RefusedByPeer {
                step: Step::Right,
                retry: Retry::After(Duration::from_secs(3)),
            },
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
            StreamError::Unauthorised {
                retry: Retry::Later,
            },
            StreamError::Malformed,
            StreamError::Record(record()),
            StreamError::Audit(audit()),
            StreamError::Rights(rights()),
        ],
        StreamError::person_can_help,
        StreamError::retry,
    )?;
    agrees(
        "RightsError",
        vec![
            RightsError::Record(record()),
            RightsError::Audit(audit()),
            RightsError::Refused(refused()),
            RightsError::Paced(Refusal::Momentary {
                detail: "a paced record read".to_owned(),
                retry: Retry::Now,
            }),
            RightsError::NotWithdrawn { peer },
            RightsError::NoSuchRight {
                pair,
                capability: Capability::WRITE,
            },
            RightsError::NotSupplied {
                capability: Capability::WORK,
            },
            RightsError::TermTooLong {
                term: Duration::from_secs(60),
            },
        ],
        RightsError::person_can_help,
        RightsError::retry,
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
    // A queue a person can clear is both a person's to change and worth trying again.
    let full = MessageError::Full { peer, limit: 64 };
    if !full.person_can_help() {
        return Err("a peer's full queue is not answered as a person's to clear".to_owned());
    }
    if full.retry() != Retry::Later {
        return Err(format!(
            "a peer's full queue answers retry {:?}, not later",
            full.retry()
        ));
    }
    let full_refusal = Refusal::from(MessageError::Full { peer, limit: 64 });
    if !full_refusal.person_can_help() || full_refusal.retry() != Retry::Later {
        return Err(format!(
            "a peer's full queue converts to `{full_refusal}`, which answers person {} and retry \
             {:?}",
            full_refusal.person_can_help(),
            full_refusal.retry()
        ));
    }
    // A busy file is both a person's to clear and worth trying again now.
    answers(
        "a busy record",
        RecordError::Busy { peer: id },
        RecordError::retry,
        RecordError::person_can_help,
        Retry::Now,
        Some(true),
    )?;
    answers(
        "a busy action file",
        ActionError::Busy { peer },
        ActionError::retry,
        ActionError::person_can_help,
        Retry::Now,
        Some(true),
    )?;
    answers(
        "a busy message queue",
        MessageError::Busy { peer },
        MessageError::retry,
        MessageError::person_can_help,
        Retry::Now,
        Some(true),
    )?;
    // A pair with nowhere to dial is a person's configuration, and no retry changes it.
    if !Refusal::Nowhere.person_can_help() || Refusal::Nowhere.retry() != Retry::Never {
        return Err(format!(
            "a pair with nowhere to dial answers person {} and retry {:?}",
            Refusal::Nowhere.person_can_help(),
            Refusal::Nowhere.retry()
        ));
    }
    if !PairError::NoBeacon.person_can_help() || PairError::NoBeacon.retry() != Retry::Never {
        return Err(format!(
            "a machine with no beacon answers person {} and retry {:?}",
            PairError::NoBeacon.person_can_help(),
            PairError::NoBeacon.retry()
        ));
    }
    let unregistered = PairError::Beacon(Refusal::from(BeaconError::NoRegistration(id)));
    if !unregistered.retry().possible() || unregistered.retry() != Retry::Later {
        return Err(format!(
            "a peer not registered yet answers retry {:?}, not later",
            unregistered.retry()
        ));
    }
    if unregistered.person_can_help() {
        return Err(
            "pairing against a peer not registered yet is answered as a person's to repair"
                .to_owned(),
        );
    }
    // A limit with a named wait is not a person's; one without a wait a person can clear.
    let limited = FolderError::Limit {
        retry_after: Some(Duration::from_secs(3)),
    };
    if limited.retry() != Retry::After(Duration::from_secs(3)) || limited.person_can_help() {
        return Err(format!(
            "a folder limit with a wait answers person {} and retry {:?}",
            limited.person_can_help(),
            limited.retry()
        ));
    }
    let limited_refusal = Refusal::from(FolderError::Limit {
        retry_after: Some(Duration::from_secs(3)),
    });
    if limited_refusal.retry() != Retry::After(Duration::from_secs(3))
        || limited_refusal.person_can_help()
    {
        return Err(format!(
            "a folder limit with a wait converts to `{limited_refusal}`, which answers person {} \
             and retry {:?}",
            limited_refusal.person_can_help(),
            limited_refusal.retry()
        ));
    }
    answers(
        "a folder limit without a wait",
        FolderError::Limit { retry_after: None },
        FolderError::retry,
        FolderError::person_can_help,
        Retry::Never,
        Some(true),
    )?;
    answers(
        "a folder sink at the unfinished cap",
        FolderError::SinkFull,
        FolderError::retry,
        FolderError::person_can_help,
        Retry::Never,
        Some(true),
    )?;
    answers(
        "a folder store failure",
        FolderError::StoreFailed,
        FolderError::retry,
        FolderError::person_can_help,
        Retry::Never,
        Some(true),
    )?;
    answers(
        "a transfer store failure",
        TransferFailure::StoreFailed,
        TransferFailure::retry,
        TransferFailure::person_can_help,
        Retry::Never,
        Some(true),
    )?;
    for (what, failure, want_retry, want_person) in [
        (
            "an offer the receiver did not understand",
            TransferFailure::NotUnderstood,
            Retry::Never,
            false,
        ),
        (
            "a malformed transfer offer",
            TransferFailure::Malformed,
            Retry::Never,
            false,
        ),
        (
            "a product-refused transfer",
            TransferFailure::RefusedByProduct,
            Retry::Never,
            false,
        ),
        (
            "a conflicting transfer name",
            TransferFailure::Conflict,
            Retry::Never,
            true,
        ),
        (
            "a transfer larger than the cap",
            TransferFailure::TooLarge,
            Retry::Never,
            true,
        ),
        (
            "a transfer whose digest does not match",
            TransferFailure::DigestMismatch,
            Retry::Never,
            false,
        ),
        (
            "a transfer stopped by the receiver's person",
            TransferFailure::StoppedByReceiver,
            Retry::Never,
            true,
        ),
        (
            "a transfer that stopped moving bytes",
            TransferFailure::NoProgress,
            Retry::Later,
            false,
        ),
        (
            "a transfer whose pair never answered",
            TransferFailure::NoPair,
            Retry::Now,
            false,
        ),
        (
            "a transfer whose source could not be read",
            TransferFailure::SourceUnreadable,
            Retry::Now,
            true,
        ),
        (
            "a transfer whose trust was withdrawn",
            TransferFailure::TrustWithdrawn,
            Retry::Never,
            true,
        ),
    ] {
        answers(
            what,
            failure,
            TransferFailure::retry,
            TransferFailure::person_can_help,
            want_retry,
            Some(want_person),
        )?;
    }
    answers(
        "a folder digest mismatch",
        FolderError::DigestMismatch,
        FolderError::retry,
        FolderError::person_can_help,
        Retry::Never,
        Some(false),
    )?;
    answers(
        "a panicked delivery",
        MessageError::Delivery { peer },
        MessageError::retry,
        MessageError::person_can_help,
        Retry::Later,
        Some(false),
    )?;
    answers(
        "a stream start window",
        StreamError::TooManyStarts {
            retry_after: Duration::from_secs(2),
        },
        StreamError::retry,
        StreamError::person_can_help,
        Retry::After(Duration::from_secs(2)),
        Some(false),
    )?;
    answers(
        "an action not sent",
        ActionError::NotSent { peer },
        ActionError::retry,
        ActionError::person_can_help,
        Retry::Now,
        None,
    )?;
    if !(ActionError::NotSent { peer }).retry().possible() {
        return Err("an action not sent is answered as not retryable".to_owned());
    }
    answers(
        "an unprepared action",
        ActionError::Unprepared { peer },
        ActionError::retry,
        ActionError::person_can_help,
        Retry::Now,
        None,
    )?;
    if !(ActionError::Unprepared { peer }).retry().possible() {
        return Err("an unprepared action is answered as not retryable".to_owned());
    }
    answers(
        "too many transfers",
        TransferError::Limit { peer },
        TransferError::retry,
        TransferError::person_can_help,
        Retry::Later,
        Some(false),
    )?;
    answers(
        "a transfer start limit",
        TransferFailure::Limit {
            which: TransferLimit::Starts,
            retry_after: Some(Duration::from_secs(2)),
        },
        TransferFailure::retry,
        TransferFailure::person_can_help,
        Retry::After(Duration::from_secs(2)),
        Some(false),
    )?;
    answers(
        "a full unfinished place",
        TransferFailure::Limit {
            which: TransferLimit::Unfinished,
            retry_after: None,
        },
        TransferFailure::retry,
        TransferFailure::person_can_help,
        Retry::Never,
        Some(true),
    )?;
    if TransferLimit::Unfinished.retry() != Retry::Never {
        return Err(format!(
            "a full unfinished place answers retry {:?}, not never",
            TransferLimit::Unfinished.retry()
        ));
    }
    for (what, which) in [
        ("running transfers", TransferLimit::Transfers),
        ("transfer starts", TransferLimit::Starts),
        ("transfer resumes", TransferLimit::Resumes),
    ] {
        if which.retry() != Retry::Later {
            return Err(format!(
                "the {what} limit answers retry {:?}, not later",
                which.retry()
            ));
        }
    }
    answers(
        "a view refused at the right",
        ViewRefusal::Refused {
            step: Step::Right,
            retry: Retry::After(Duration::from_secs(2)),
        },
        ViewRefusal::retry,
        ViewRefusal::person_can_help,
        Retry::After(Duration::from_secs(2)),
        Some(true),
    )?;
    answers(
        "a view start window",
        ViewRefusal::TooManyStarts {
            retry_after: Duration::from_secs(2),
        },
        ViewRefusal::retry,
        ViewRefusal::person_can_help,
        Retry::After(Duration::from_secs(2)),
        Some(false),
    )?;
    answers(
        "a silent view",
        ViewRefusal::Silent,
        ViewRefusal::retry,
        ViewRefusal::person_can_help,
        Retry::Now,
        Some(false),
    )?;
    answers(
        "a view ended by a right's term",
        ViewOutcome::RightEnded { at: NOW },
        ViewOutcome::retry,
        ViewOutcome::person_can_help,
        Retry::Never,
        Some(true),
    )?;
    answers(
        "a dropped view",
        ViewOutcome::Dropped,
        ViewOutcome::retry,
        ViewOutcome::person_can_help,
        Retry::Now,
        Some(false),
    )?;
    answers(
        "a view whose screen went away",
        ViewOutcome::ScreenGone,
        ViewOutcome::retry,
        ViewOutcome::person_can_help,
        Retry::Never,
        Some(false),
    )?;
    answers(
        "a view ended without a named cause",
        ViewOutcome::Unknown,
        ViewOutcome::retry,
        ViewOutcome::person_can_help,
        Retry::Later,
        Some(false),
    )?;
    for (what, answer, want_retry, want_person) in [
        (
            "an answer refused at the right",
            ActionAnswer::Refused {
                step: Step::Right,
                retry: Retry::After(Duration::from_secs(2)),
            },
            Retry::After(Duration::from_secs(2)),
            Some(true),
        ),
        (
            "a slow-down answer",
            ActionAnswer::SlowDown {
                retry_after: Duration::from_secs(2),
            },
            Retry::After(Duration::from_secs(2)),
            None,
        ),
        (
            "a not-ready answer",
            ActionAnswer::NotReady,
            Retry::Later,
            None,
        ),
        (
            "an unreadable action frame",
            ActionAnswer::Unreadable,
            Retry::Never,
            Some(false),
        ),
    ] {
        if answer.retry() != Some(want_retry) {
            return Err(format!(
                "{what} answers retry {:?}, not {want_retry:?}",
                answer.retry()
            ));
        }
        if let Some(want) = want_person
            && answer.person_can_help() != Some(want)
        {
            return Err(format!(
                "{what} answers person {:?}, not {want}",
                answer.person_can_help()
            ));
        }
    }
    for (what, listing, want_retry) in [
        (
            "a listing refused at the right",
            Listing::Refused {
                step: Step::Right,
                retry: Retry::After(Duration::from_secs(2)),
            },
            Retry::After(Duration::from_secs(2)),
        ),
        (
            "a listing slow-down",
            Listing::SlowDown {
                retry_after: Duration::from_secs(2),
            },
            Retry::After(Duration::from_secs(2)),
        ),
        ("a listing not ready", Listing::NotReady, Retry::Later),
    ] {
        if listing.retry() != Some(want_retry) {
            return Err(format!(
                "{what} answers retry {:?}, not {want_retry:?}",
                listing.retry()
            ));
        }
    }
    answers(
        "an unreadable listing answer",
        Listing::Unreadable,
        |listing| listing.retry().unwrap_or(Retry::Never),
        |listing| listing.person_can_help().unwrap_or(false),
        Retry::Never,
        Some(false),
    )?;
    answers(
        "a transfer refused at the right",
        TransferFailure::Refused {
            step: Step::Right,
            retry: Retry::Now,
        },
        TransferFailure::retry,
        TransferFailure::person_can_help,
        Retry::Now,
        None,
    )?;
    answers(
        "a full action memory",
        ActionAnswer::MemoryFull,
        |answer| answer.retry().unwrap_or(Retry::Never),
        |answer| answer.person_can_help().unwrap_or(false),
        Retry::Later,
        Some(true),
    )?;
    answers(
        "an unrecorded action",
        ActionAnswer::NotRecorded {
            retry: Retry::After(Duration::from_secs(2)),
        },
        |answer| answer.retry().unwrap_or(Retry::Never),
        |answer| answer.person_can_help().unwrap_or(false),
        Retry::After(Duration::from_secs(2)),
        Some(true),
    )?;
    answers(
        "an unauthorised listing",
        Listing::Unauthorised {
            retry: Retry::After(Duration::from_secs(2)),
        },
        |listing| listing.retry().unwrap_or(Retry::Never),
        |listing| listing.person_can_help().unwrap_or(false),
        Retry::After(Duration::from_secs(2)),
        Some(true),
    )?;
    answers(
        "a duplicate view id",
        ViewRefusal::DuplicateId,
        ViewRefusal::retry,
        ViewRefusal::person_can_help,
        Retry::Later,
        Some(false),
    )?;
    answers(
        "an unauthorised view",
        ViewRefusal::Unauthorised {
            retry: Retry::After(Duration::from_secs(2)),
        },
        ViewRefusal::retry,
        ViewRefusal::person_can_help,
        Retry::After(Duration::from_secs(2)),
        Some(true),
    )?;
    answers(
        "an unauthorised view outcome",
        ViewOutcome::Unauthorised {
            retry: Retry::After(Duration::from_secs(2)),
        },
        ViewOutcome::retry,
        ViewOutcome::person_can_help,
        Retry::After(Duration::from_secs(2)),
        Some(true),
    )?;
    answers(
        "an unrecorded transfer",
        TransferFailure::NotRecorded {
            retry: Retry::After(Duration::from_secs(2)),
        },
        TransferFailure::retry,
        TransferFailure::person_can_help,
        Retry::After(Duration::from_secs(2)),
        Some(true),
    )?;
    answers(
        "an unauthorised folder operation",
        FolderError::Unauthorised {
            retry: Retry::After(Duration::from_secs(2)),
        },
        FolderError::retry,
        FolderError::person_can_help,
        Retry::After(Duration::from_secs(2)),
        Some(true),
    )?;
    answers(
        "an unauthorised stream",
        StreamError::Unauthorised {
            retry: Retry::After(Duration::from_secs(2)),
        },
        StreamError::retry,
        StreamError::person_can_help,
        Retry::After(Duration::from_secs(2)),
        Some(true),
    )?;
    answers(
        "an out-of-order pairing flight",
        PairError::OutOfOrder,
        PairError::retry,
        PairError::person_can_help,
        Retry::Now,
        Some(false),
    )?;
    answers(
        "missing system randomness",
        MessageError::Random,
        MessageError::retry,
        MessageError::person_can_help,
        Retry::Now,
        Some(false),
    )?;
    for (what, reason, want) in [
        ("a right refusal", RefusedReason::Rights, Retry::Never),
        ("a product refusal", RefusedReason::Product, Retry::Never),
        (
            "an unreadable message",
            RefusedReason::Unreadable,
            Retry::Never,
        ),
    ] {
        if reason.retry() != want {
            return Err(format!(
                "{what} answers retry {:?}, not {want:?}",
                reason.retry()
            ));
        }
    }
    for (what, reason, want) in [
        ("an expired message", DropReason::Expired, Retry::Never),
        (
            "a withdrawn trust",
            DropReason::TrustWithdrawn,
            Retry::Never,
        ),
    ] {
        if reason.retry() != want {
            return Err(format!(
                "{what} answers retry {:?}, not {want:?}",
                reason.retry()
            ));
        }
    }
    for (what, reason, want) in [
        (
            "a tunnel at capacity",
            TunnelReason::AtCapacity,
            Retry::Later,
        ),
        ("a tunnel not asked", TunnelReason::NotAsked, Retry::Now),
        (
            "a tunnel paired with another machine",
            TunnelReason::WrongPeer,
            Retry::Now,
        ),
    ] {
        if reason.retry() != want {
            return Err(format!(
                "{what} answers retry {:?}, not {want:?}",
                reason.retry()
            ));
        }
    }
    if privacy.retry() != Retry::Never {
        return Err(format!(
            "a symbolic link answers retry {:?}, not never",
            privacy.retry()
        ));
    }
    if unjudged().retry() != Retry::Now {
        return Err(format!(
            "an access list the platform would not read answers retry {:?}, not now",
            unjudged().retry()
        ));
    }
    for kind in [
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::ReadOnlyFilesystem,
        io::ErrorKind::StorageFull,
    ] {
        let io_of = || io::Error::new(kind, "the operating system refused");
        answers(
            "a record the OS would not read",
            RecordError::Unreadable {
                path: path(),
                source: io_of(),
            },
            RecordError::retry,
            RecordError::person_can_help,
            Retry::Never,
            Some(true),
        )?;
        answers(
            "a record write the OS refused",
            RecordError::Io {
                path: path(),
                source: io_of(),
            },
            RecordError::retry,
            RecordError::person_can_help,
            Retry::Never,
            Some(true),
        )?;
        answers(
            "a message write the OS refused",
            MessageError::Io {
                path: path(),
                source: io_of(),
            },
            MessageError::retry,
            MessageError::person_can_help,
            Retry::Never,
            Some(true),
        )?;
        answers(
            "an action write the OS refused",
            ActionError::Io {
                path: path(),
                source: io_of(),
            },
            ActionError::retry,
            ActionError::person_can_help,
            Retry::Never,
            Some(true),
        )?;
        answers(
            "an audit write the OS refused",
            AuditError::Io {
                path: path(),
                source: io_of(),
            },
            AuditError::retry,
            AuditError::person_can_help,
            Retry::Never,
            Some(true),
        )?;
        answers(
            "a sink write the OS refused",
            SinkError::Io {
                path: path(),
                source: io_of(),
            },
            SinkError::retry,
            SinkError::person_can_help,
            Retry::Never,
            Some(true),
        )?;
        answers(
            "a key file write the OS refused",
            KeyFileError::Io {
                path: path(),
                source: io_of(),
            },
            KeyFileError::retry,
            KeyFileError::person_can_help,
            Retry::Never,
            Some(true),
        )?;
        answers(
            "a temporary directory the OS would not read",
            TempDirError::Io {
                path: path(),
                source: io_of(),
            },
            TempDirError::retry,
            TempDirError::person_can_help,
            Retry::Never,
            Some(true),
        )?;
        answers(
            "a transport socket failure",
            TransportError::Io(io_of()),
            TransportError::retry,
            TransportError::person_can_help,
            Retry::Never,
            Some(true),
        )?;
    }
    for kind in [
        io::ErrorKind::WouldBlock,
        io::ErrorKind::ResourceBusy,
        io::ErrorKind::TimedOut,
        io::ErrorKind::Interrupted,
    ] {
        let io_of = || io::Error::new(kind, "the operating system is busy");
        answers(
            "a record write that was busy",
            RecordError::Io {
                path: path(),
                source: io_of(),
            },
            RecordError::retry,
            RecordError::person_can_help,
            Retry::Now,
            Some(false),
        )?;
        answers(
            "a record read that was busy",
            RecordError::Unreadable {
                path: path(),
                source: io_of(),
            },
            RecordError::retry,
            RecordError::person_can_help,
            Retry::Now,
            Some(true),
        )?;
        answers(
            "a busy transport socket",
            TransportError::Io(io_of()),
            TransportError::retry,
            TransportError::person_can_help,
            Retry::Now,
            Some(false),
        )?;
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
    let slow = Refusal::from(BeaconError::Refused(BeaconRefusal::Slow {
        retry_after: Duration::from_secs(1),
    }));
    if !matches!(slow, Refusal::Momentary { .. }) {
        return Err("a beacon's slow exchange is not answered as a fault of the moment".to_owned());
    }
    if slow.retry() != Retry::After(Duration::from_secs(1)) || slow.person_can_help() {
        return Err(format!(
            "a beacon's slow exchange answers person {} and retry {:?}, not false and one second",
            slow.person_can_help(),
            slow.retry()
        ));
    }
    let seal = Refusal::from(BeaconError::SealFailed);
    if seal.retry() != Retry::Now || seal.person_can_help() {
        return Err(format!(
            "a blob this machine could not seal answers person {} and retry {:?}, not false and \
             now",
            seal.person_can_help(),
            seal.retry()
        ));
    }
    for (what, reason, want_retry, want_person) in [
        (
            "a moment with a named wait",
            Refusal::Momentary {
                detail: "a full queue".to_owned(),
                retry: Retry::After(Duration::from_secs(4)),
            },
            Retry::After(Duration::from_secs(4)),
            false,
        ),
        (
            "a layer decision retryable now",
            Refusal::Layer {
                detail: "a lock another writer holds".to_owned(),
                retry: Retry::Now,
            },
            Retry::Now,
            true,
        ),
        (
            "a failed fault",
            Refusal::Failed {
                detail: "a queue this build cannot read".to_owned(),
            },
            Retry::Never,
            false,
        ),
        (
            "a full beacon",
            Refusal::BeaconFull {
                cause: "no room".to_owned(),
            },
            Retry::Later,
            true,
        ),
        (
            "a tunnel at capacity",
            Refusal::Tunnel {
                reason: TunnelReason::AtCapacity,
            },
            Retry::Later,
            true,
        ),
        (
            "an unauthenticated connection",
            Refusal::NotAuthenticated,
            Retry::Now,
            false,
        ),
        (
            "a version mismatch",
            Refusal::Version {
                spoken: 1,
                theirs: 2,
            },
            Retry::Never,
            true,
        ),
        ("an unpaired peer", Refusal::NotPaired, Retry::Never, true),
    ] {
        if reason.retry() != want_retry {
            return Err(format!(
                "{what} answers retry {:?}, not {want_retry:?}",
                reason.retry()
            ));
        }
        if reason.person_can_help() != want_person {
            return Err(format!(
                "{what} answers person {}, not {want_person}",
                reason.person_can_help()
            ));
        }
    }
    if Retry::Never.possible() {
        return Err("a retry that never helps is answered as possible".to_owned());
    }
    if Retry::Never.wait().is_some() {
        return Err("a retry that never helps names a wait".to_owned());
    }
    if Retry::Now.wait() != Some(Duration::ZERO) {
        return Err(format!(
            "a retry now names the wait {:?}, not zero",
            Retry::Now.wait()
        ));
    }
    if Retry::After(Duration::from_secs(7)).wait() != Some(Duration::from_secs(7)) {
        return Err(format!(
            "a retry after seven seconds names the wait {:?}",
            Retry::After(Duration::from_secs(7)).wait()
        ));
    }
    if Retry::Later.wait().is_some() || !Retry::Later.possible() {
        return Err("a retry later names a wait or is answered as impossible".to_owned());
    }
    // A right whose term passed is the same fact in the state answer and in the refusal.
    let ended = ViewOutcome::RightEnded { at: NOW };
    if ended.person_can_help() != (Refusal::RightEnded { at: NOW }).person_can_help()
        || ended.retry() != (Refusal::RightEnded { at: NOW }).retry()
    {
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
        if refusal.retry() != Retry::Later {
            return Err(format!(
                "a beacon with no room answers retry {:?}, not later",
                refusal.retry()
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
    retry: fn(&T) -> Retry,
) -> Result<(), String> {
    for failure in failures {
        let direct = answer(&failure);
        let direct_retry = retry(&failure);
        let shown = failure.to_string();
        let converted = failure.into();
        let converted_person = converted.person_can_help();
        let converted_retry = converted.retry();
        if direct != converted_person {
            return Err(format!(
                "{what} `{shown}` answers {direct}, and the refusal it converts to answers \
                 {converted_person}"
            ));
        }
        if direct_retry != converted_retry {
            return Err(format!(
                "{what} `{shown}` answers retry {direct_retry:?}, and the refusal it converts to \
                 answers {converted_retry:?}"
            ));
        }
    }
    Ok(())
}

fn answers<T>(
    what: &str,
    failure: T,
    retry: fn(&T) -> Retry,
    person: fn(&T) -> bool,
    want_retry: Retry,
    want_person: Option<bool>,
) -> Result<(), String> {
    let got_retry = retry(&failure);
    if got_retry != want_retry {
        return Err(format!(
            "{what} answers retry {got_retry:?}, not {want_retry:?}"
        ));
    }
    if let Some(want) = want_person {
        let got_person = person(&failure);
        if got_person != want {
            return Err(format!(
                "{what} answers person_can_help {got_person}, not {want}"
            ));
        }
    }
    Ok(())
}
