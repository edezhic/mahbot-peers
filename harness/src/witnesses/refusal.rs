//! One case: every failure a host can hold answers the two questions as the refusal it converts to.
use std::io;
use std::path::PathBuf;
use std::time::Duration;

use mahbot_peers::identity::{Fingerprint, KeyFileError, KeyFileMalformed, PeerId};
use mahbot_peers::internals::beacon::{BeaconError, Refusal as BeaconRefusal};
use mahbot_peers::internals::identity::access::{symbolic_link, unreadable_access};
use mahbot_peers::internals::peer::ConnectFailure;
use mahbot_peers::peer::{
    ActionAnswer, ActionError, ActionMalformed, AttachmentError, DirectoryError, EnvelopeId,
    ExtraFieldsError, FactError, FolderError, FramingFault, Label, LabelError, MAX_FOLDER_ENTRIES,
    MAX_LIVE_STREAMS, MessageError, MessageIdError, MessageMalformed, Pair, PairError, RecordError,
    RecordMalformed, Refusal, Retry, RightName, RightsError, Step, StorageError, StreamError,
    Timestamp, TransportError, TunnelReason,
};

use super::support::StrErr;

const NOW: Timestamp = Timestamp::from_unix_seconds(1_700_000_000);

/// Every converting variant is listed, so a new variant's answer is a line somebody writes.
pub(crate) fn a_failure_answers_as_the_refusal_it_converts_to() -> Result<(), String> {
    let peer = Fingerprint::from_hex(&"0".repeat(64)).ok_or("a fingerprint is 64 hex digits")?;
    let id = PeerId::from_hex(&"0".repeat(64)).ok_or("a peer id is 64 hex digits")?;
    let pair = Pair::new(peer, &Label::new("label").str_err()?);
    let path = || PathBuf::from("/root/peers");
    let envelope_id = EnvelopeId::parse_uuid("00000000-0000-4000-8000-000000000001")
        .expect("a UUID in hyphenated text form");
    let refused = || Refusal::NotPaired;
    let privacy = symbolic_link();
    let unjudged = || unreadable_access(io::Error::other("the access list could not be read"));

    let key = || "peer/record".to_owned();
    let store_error = || StorageError::new("the storage refused");

    let record = || RecordError::Store {
        key: key(),
        source: store_error(),
    };
    let rights = || RightsError::NotSupplied {
        right: RightName::new("work on me").expect("a valid right name"),
    };

    agrees(
        "RecordError",
        vec![
            RecordError::Store {
                key: key(),
                source: store_error(),
            },
            RecordError::Listing {
                source: store_error(),
            },
            RecordError::Busy { peer: id },
            RecordError::Malformed {
                key: key(),
                reason: RecordMalformed::Magic,
            },
            RecordError::TooLarge {
                key: key(),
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
            MessageError::Store {
                key: key(),
                source: store_error(),
            },
            MessageError::Malformed {
                key: key(),
                reason: MessageMalformed::Framing(FramingFault::Magic),
            },
            MessageError::Malformed {
                key: key(),
                reason: MessageMalformed::Empty,
            },
            MessageError::Malformed {
                key: key(),
                reason: MessageMalformed::TooLarge { bytes: 1 << 30 },
            },
            MessageError::Malformed {
                key: key(),
                reason: MessageMalformed::Document {
                    detail: "the record body is not a message document".to_owned(),
                },
            },
            MessageError::Full { peer, limit: 64 },
            MessageError::Refused(refused()),
            MessageError::Body {
                bytes: 5_000,
                limit: 4_096,
            },
            MessageError::Delivery { peer },
            MessageError::Record(record()),
            MessageError::Rights(rights()),
            MessageError::Frame {
                reason: FramingFault::Truncated,
            },
            MessageError::Id {
                reason: MessageIdError::NotUuid,
            },
            MessageError::DuplicateId { id: envelope_id },
            MessageError::Extra {
                reason: ExtraFieldsError::NotJson,
            },
            MessageError::Extra {
                reason: ExtraFieldsError::NotObject,
            },
            MessageError::Extra {
                reason: ExtraFieldsError::ReservedKey {
                    key: "id".to_owned(),
                },
            },
            MessageError::Attachment {
                reason: AttachmentError::Relative { path: path() },
            },
            MessageError::Attachment {
                reason: AttachmentError::Missing { path: path() },
            },
            MessageError::Attachment {
                reason: AttachmentError::Unreadable { path: path() },
            },
            MessageError::Attachment {
                reason: AttachmentError::NotFile { path: path() },
            },
            MessageError::Attachment {
                reason: AttachmentError::NotUtf8 { path: path() },
            },
            MessageError::Attachment {
                reason: AttachmentError::InvalidName { path: path() },
            },
            MessageError::Attachment {
                reason: AttachmentError::TotalTooLarge {
                    bytes: 2 << 30,
                    limit: 1 << 30,
                },
            },
            MessageError::Attachment {
                reason: AttachmentError::MetadataTooLarge {
                    bytes: 2 << 20,
                    limit: 1 << 20,
                },
            },
            MessageError::Document {
                detail: "the document is not JSON".to_owned(),
            },
        ],
        MessageError::person_can_help,
        MessageError::retry,
    )?;
    agrees(
        "ActionError",
        vec![
            ActionError::Store {
                key: key(),
                source: store_error(),
            },
            ActionError::Malformed {
                key: key(),
                reason: ActionMalformed::Framing(FramingFault::Magic),
            },
            ActionError::Malformed {
                key: key(),
                reason: ActionMalformed::Empty,
            },
            ActionError::Malformed {
                key: key(),
                reason: ActionMalformed::TooLarge { bytes: 1 << 30 },
            },
            ActionError::Malformed {
                key: key(),
                reason: ActionMalformed::TooMany {
                    entries: 65_537,
                    limit: 65_536,
                },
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
            ActionError::NotSent { peer },
            ActionError::Unprepared { peer },
            ActionError::Untraced {
                peer,
                source: Box::new(ActionError::Store {
                    key: key(),
                    source: store_error(),
                }),
            },
            ActionError::Execution { peer },
            ActionError::Record(record()),
            ActionError::Rights(rights()),
            ActionError::Frame {
                reason: FramingFault::Magic,
            },
        ],
        ActionError::person_can_help,
        ActionError::retry,
    )?;
    agrees(
        "FolderError",
        vec![
            FolderError::Refused(refused()),
            FolderError::Record(record()),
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
            StreamError::Rights(rights()),
        ],
        StreamError::person_can_help,
        StreamError::retry,
    )?;
    agrees(
        "RightsError",
        vec![
            RightsError::Record(record()),
            RightsError::Refused(refused()),
            RightsError::Paced(Refusal::Momentary {
                detail: "a paced record read".to_owned(),
                retry: Retry::Now,
            }),
            RightsError::NotWithdrawn { peer },
            RightsError::NoSuchRight {
                pair,
                right: RightName::new("write to me").expect("a valid right name"),
            },
            RightsError::UnknownRight {
                right: RightName::new("x").expect("a valid right name"),
            },
            RightsError::NotSupplied {
                right: RightName::new("work on me").expect("a valid right name"),
            },
            RightsError::TermTooLong {
                term: Duration::from_secs(60),
            },
        ],
        RightsError::person_can_help,
        RightsError::retry,
    )?;

    for refusal in [
        Refusal::from(MessageError::Store {
            key: key(),
            source: store_error(),
        }),
        Refusal::from(ActionError::Store {
            key: key(),
            source: store_error(),
        }),
    ] {
        if !matches!(refusal, Refusal::Momentary { .. }) {
            return Err(format!(
                "a queue store failure is answered as `{refusal}`, not as a fault of the moment"
            ));
        }
    }
    let damaged = Refusal::from(RecordError::Malformed {
        key: key(),
        reason: RecordMalformed::Magic,
    });
    match &damaged {
        Refusal::RecordUnusable { detail }
            if detail.contains(&key()) && detail.contains("deleting the record") => {}
        other => {
            return Err(format!(
                "a damaged record is answered as `{other}`, not as an unusable record naming its \
                 key and the deletion repair"
            ));
        }
    }
    if damaged.retry() != Retry::Never || !damaged.person_can_help() {
        return Err(format!(
            "a damaged record answers person {} and retry {:?}, not true and never",
            damaged.person_can_help(),
            damaged.retry()
        ));
    }

    for (what, answer) in [
        ("a record store failure", record().person_can_help()),
        (
            "a body past the cap",
            MessageError::Body {
                bytes: 5 * 1024 * 1024,
                limit: 4 * 1024 * 1024,
            }
            .person_can_help(),
        ),
        (
            "an access list the platform would not read",
            unjudged().person_can_help(),
        ),
        (
            "a label the host passed that no person can be shown",
            LabelError::Empty.person_can_help(),
        ),
        ("a product's refusal", Refusal::Product.person_can_help()),
        ("the product step", Step::Product.person_can_help()),
        (
            "a product-refused folder operation",
            FolderError::RefusedByProduct.person_can_help(),
        ),
        (
            "a product-refused stream",
            StreamError::RefusedByProduct.person_can_help(),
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
    // A busy record lock is both a person's to clear and worth trying again now.
    answers(
        "a busy record",
        RecordError::Busy { peer: id },
        RecordError::retry,
        RecordError::person_can_help,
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
    answers(
        "a full action memory",
        ActionAnswer::MemoryFull,
        |answer| answer.retry().unwrap_or(Retry::Never),
        |answer| answer.person_can_help().unwrap_or(false),
        Retry::Later,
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
        "a non-UUID message identifier",
        MessageIdError::NotUuid,
        MessageIdError::retry,
        MessageIdError::person_can_help,
        Retry::Never,
        Some(false),
    )?;
    for (what, reason) in [
        ("non-JSON extra fields", ExtraFieldsError::NotJson),
        ("non-object extra fields", ExtraFieldsError::NotObject),
        (
            "extra fields using a reserved key",
            ExtraFieldsError::ReservedKey {
                key: "id".to_owned(),
            },
        ),
    ] {
        answers(
            what,
            reason,
            ExtraFieldsError::retry,
            ExtraFieldsError::person_can_help,
            Retry::Never,
            Some(false),
        )?;
    }
    for (what, reason) in [
        (
            "a relative attachment path",
            AttachmentError::Relative { path: path() },
        ),
        (
            "a missing attachment",
            AttachmentError::Missing { path: path() },
        ),
        (
            "an unreadable attachment",
            AttachmentError::Unreadable { path: path() },
        ),
        (
            "an attachment that is not a file",
            AttachmentError::NotFile { path: path() },
        ),
        (
            "an attachment path that is not UTF-8",
            AttachmentError::NotUtf8 { path: path() },
        ),
        (
            "an attachment without an ordinary file name",
            AttachmentError::InvalidName { path: path() },
        ),
        (
            "attachments over the total cap",
            AttachmentError::TotalTooLarge {
                bytes: 2 << 30,
                limit: 1 << 30,
            },
        ),
        (
            "attachment metadata over its cap",
            AttachmentError::MetadataTooLarge {
                bytes: 2 << 20,
                limit: 1 << 20,
            },
        ),
    ] {
        answers(
            what,
            reason,
            AttachmentError::retry,
            AttachmentError::person_can_help,
            Retry::Never,
            Some(false),
        )?;
    }
    answers(
        "a missing attachments directory",
        DirectoryError::Missing { path: path() },
        DirectoryError::retry,
        DirectoryError::person_can_help,
        Retry::Never,
        Some(false),
    )?;
    answers(
        "an attachments directory the OS would not read",
        DirectoryError::Io {
            path: path(),
            source: io::Error::new(io::ErrorKind::PermissionDenied, "the OS refused"),
        },
        DirectoryError::retry,
        DirectoryError::person_can_help,
        Retry::Never,
        Some(true),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().map_err(|error| error.to_string())?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777))
            .map_err(|error| error.to_string())?;
        let refusal = mahbot_peers::internals::identity::access::attachments_refusal(dir.path())
            .ok_or("an attachments directory other accounts can write in was not refused")?;
        answers(
            "an attachments directory other accounts can write in",
            DirectoryError::Refused(refusal),
            DirectoryError::retry,
            DirectoryError::person_can_help,
            Retry::Never,
            Some(true),
        )?;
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
            "a record store failure",
            RecordError::Store {
                key: key(),
                source: StorageError::new(io_of().to_string()),
            },
            RecordError::retry,
            RecordError::person_can_help,
            Retry::Now,
            Some(false),
        )?;
        answers(
            "a message record store failure",
            MessageError::Store {
                key: key(),
                source: StorageError::new(io_of().to_string()),
            },
            MessageError::retry,
            MessageError::person_can_help,
            Retry::Now,
            Some(false),
        )?;
        answers(
            "an action record store failure",
            ActionError::Store {
                key: key(),
                source: StorageError::new(io_of().to_string()),
            },
            ActionError::retry,
            ActionError::person_can_help,
            Retry::Now,
            Some(false),
        )?;
        answers(
            "an identity record store failure",
            KeyFileError::Store {
                key: key(),
                source: StorageError::new(io_of().to_string()),
            },
            KeyFileError::retry,
            KeyFileError::person_can_help,
            Retry::Now,
            Some(false),
        )?;
        answers(
            "an identity state listing store failure",
            KeyFileError::Listing {
                source: StorageError::new(io_of().to_string()),
            },
            KeyFileError::retry,
            KeyFileError::person_can_help,
            Retry::Now,
            Some(false),
        )?;
        answers(
            "a temporary directory the OS would not read",
            DirectoryError::Io {
                path: path(),
                source: io_of(),
            },
            DirectoryError::retry,
            DirectoryError::person_can_help,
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
            "a record store failure that was busy",
            RecordError::Store {
                key: key(),
                source: StorageError::new(io_of().to_string()),
            },
            RecordError::retry,
            RecordError::person_can_help,
            Retry::Now,
            Some(false),
        )?;
        answers(
            "a message record store failure that was busy",
            MessageError::Store {
                key: key(),
                source: StorageError::new(io_of().to_string()),
            },
            MessageError::retry,
            MessageError::person_can_help,
            Retry::Now,
            Some(false),
        )?;
        answers(
            "an action record store failure that was busy",
            ActionError::Store {
                key: key(),
                source: StorageError::new(io_of().to_string()),
            },
            ActionError::retry,
            ActionError::person_can_help,
            Retry::Now,
            Some(false),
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
    // A store failure is a moment a retry may pass, not a person's repair.
    let store = Refusal::from(RecordError::Store {
        key: key(),
        source: store_error(),
    });
    if !matches!(store, Refusal::Momentary { .. }) {
        return Err("a record store failure is not answered as a fault of the moment".to_owned());
    }
    if store.retry() != Retry::Now || store.person_can_help() {
        return Err(format!(
            "a record store failure answers person {} and retry {:?}, not false and now",
            store.person_can_help(),
            store.retry()
        ));
    }
    answers(
        "a damaged identity record",
        KeyFileError::Malformed {
            key: key(),
            reason: KeyFileMalformed::Empty,
        },
        KeyFileError::retry,
        KeyFileError::person_can_help,
        Retry::Never,
        Some(true),
    )?;
    answers(
        "a missing identity record over existing state",
        KeyFileError::StateWithoutKey { found: vec![key()] },
        KeyFileError::retry,
        KeyFileError::person_can_help,
        Retry::Never,
        Some(true),
    )?;
    answers(
        "an identity the system could not mint",
        KeyFileError::Mint,
        KeyFileError::retry,
        KeyFileError::person_can_help,
        Retry::Now,
        Some(false),
    )?;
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

/// A combined refusal is canonical: exact equal sightings collapse to one, distinct failures that
/// share prose stay distinct each in its own spelling, the order is independent of input order,
/// and the combined retry and person-can-help answer is the conservative merge.
pub(crate) fn a_combined_refusal_lists_each_failure_once() -> Result<(), String> {
    if Refusal::combine(&[]).is_some() {
        return Err("combining no failures produced a refusal".to_owned());
    }
    let single = Refusal::NotPaired;
    if Refusal::combine(std::slice::from_ref(&single)) != Some(single.clone()) {
        return Err("combining one failure did not answer that failure itself".to_owned());
    }
    if single.failures() != vec![single.clone()] {
        return Err("a single refusal's failures() did not answer itself alone".to_owned());
    }

    let detail = "the record store refused the listing";
    let layer = Refusal::Layer {
        detail: detail.to_owned(),
        retry: Retry::After(Duration::from_secs(5)),
    };
    let moment = Refusal::Momentary {
        detail: detail.to_owned(),
        retry: Retry::Now,
    };
    let failed = Refusal::Failed {
        detail: detail.to_owned(),
    };
    if Refusal::combine(&[layer.clone(), layer.clone()]) != Some(layer.clone()) {
        return Err("an exact duplicate sighting did not collapse to one failure".to_owned());
    }
    let distinct = Refusal::combine(&[layer.clone(), moment.clone(), failed.clone()])
        .ok_or("combining three failures answered nothing")?;
    if distinct.failures().len() != 3 {
        return Err(format!(
            "three distinct failures sharing prose were merged: `{distinct}` {:?}",
            distinct.failures()
        ));
    }
    let text = distinct.to_string();
    for expected in [
        "a layer of this machine refused: the record store refused the listing",
        "a fault of the moment: the record store refused the listing",
        "a fault no person's act changes: the record store refused the listing",
    ] {
        if !text.contains(expected) {
            return Err(format!(
                "a constituent lost its own spelling `{expected}` in the combined trouble: {text}"
            ));
        }
    }
    if !distinct.person_can_help() || distinct.retry() != Retry::Never {
        return Err(format!(
            "the combined trouble did not merge conservatively: `{distinct}` retry {:?} person {}",
            distinct.retry(),
            distinct.person_can_help()
        ));
    }

    let structured = Refusal::NoPath {
        candidates: Vec::new(),
        cause: "none".to_owned(),
    };
    let colliding = Refusal::Layer {
        detail: structured.to_string(),
        retry: Retry::Never,
    };
    let forward = Refusal::combine(&[structured.clone(), colliding.clone()])
        .ok_or("combining a structured failure with a colliding split answered nothing")?;
    let backward = Refusal::combine(&[colliding, structured.clone()])
        .ok_or("combining a colliding split with a structured failure answered nothing")?;
    if forward != backward
        || !forward.person_can_help()
        || forward.retry() != Retry::Never
        || forward.failures().len() != 2
    {
        return Err(format!(
            "a structured failure colliding with a split stayed order-dependent or merged: \
             `{forward}` / `{backward}` retry {:?} person {}",
            forward.retry(),
            forward.person_can_help()
        ));
    }
    let collision_text = forward.to_string();
    if collision_text
        .matches(structured.to_string().as_str())
        .count()
        != 2
        || !collision_text.contains(&format!("a layer of this machine refused: {structured}"))
    {
        return Err(format!(
            "a collision did not render each failure in its own spelling: {collision_text}"
        ));
    }
    let alpha = Refusal::Layer {
        detail: "alpha failure".to_owned(),
        retry: Retry::Now,
    };
    let beta = Refusal::Failed {
        detail: "beta failure".to_owned(),
    };
    let in_order = Refusal::combine(&[alpha.clone(), beta.clone()])
        .ok_or("combining two distinct failures answered nothing")?;
    let reversed = Refusal::combine(&[beta.clone(), alpha.clone()])
        .ok_or("combining two distinct failures reversed answered nothing")?;
    if in_order != reversed {
        return Err(format!(
            "the combined refusal depends on input order: `{in_order}` / `{reversed}`"
        ));
    }
    if in_order.failures() != vec![beta.clone(), alpha.clone()] {
        return Err(format!(
            "the combined failure list is not in canonical text order: {:?}",
            in_order.failures()
        ));
    }
    if !matches!(in_order, Refusal::Several { .. }) {
        return Err(format!(
            "two distinct failures did not combine as several: {in_order:?}"
        ));
    }
    let nested = Refusal::combine(&[in_order.clone(), alpha.clone(), beta.clone()])
        .ok_or("combining a combined refusal with its parts answered nothing")?;
    if nested != in_order {
        return Err(format!(
            "combining a combined refusal with its own parts changed it: `{nested}` / `{in_order}`"
        ));
    }
    Ok(())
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
