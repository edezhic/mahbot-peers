//! The events this crate emits for the acts and refusals it decides.
//!
//! Every event uses target `mahbot_peers` and names its act in both the event's metadata name and
//! an `event` field, so a product subscribes with tracing and decides where, how and how long each
//! fact is kept. The events are best-effort: nothing fails because a subscriber is absent or a
//! destination cannot be written, and their order is best-effort. An event for a completed act is
//! emitted after the effect it names has happened and outside the library's locks; a failed write
//! emits no success event. Bodies and results are never carried: message text and metadata,
//! action bodies and action results stay out of every event; an attachment failure's
//! `message_refused` names only the file's path.

use crate::identity::Fingerprint;
use crate::peer::access::{Pair, PersonName, Right, RightName};
use crate::peer::actions::ActionId;
use crate::peer::file::Digest;
use crate::peer::folder::{FolderName, FolderPath};
use crate::peer::messages::EnvelopeId;
use crate::peer::record::Timestamp;
use crate::peer::refusal::Refusal;
use crate::peer::rights::Operation;

/// The target every event this crate emits carries.
const TARGET: &str = "mahbot_peers";

/// Emit one event about a peer: the fingerprint and the caller's own fields.
macro_rules! peer_event {
    ($level:ident, $name:literal, $peer:expr, $($fields:tt)*) => {
        tracing::$level!(
            name: $name,
            target: TARGET,
            event = $name,
            peer = %$peer,
            $($fields)*
        );
    };
}

/// Emit one event about a pair and the right it concerns, followed by the caller's own fields.
macro_rules! pair_event {
    ($level:ident, $name:literal, $pair:expr, $right:expr, $($fields:tt)*) => {
        peer_event!(
            $level,
            $name,
            $pair.peer(),
            label = %$pair.label(),
            right = %$right,
            $($fields)*
        );
    };
}

/// Emit one event about a granted right: the pair fields, the caller's own fields, the right's
/// issuer and its term.
macro_rules! right_event {
    ($level:ident, $name:literal, $pair:expr, $right:expr, $($fields:tt)*) => {
        pair_event!(
            $level,
            $name,
            $pair,
            $right.name().as_str(),
            $($fields)*
            issuer = %$right.issuer(),
            expires_at = $right.expires_at().map(Timestamp::unix_seconds),
        );
    };
}

/// Emit one event about a file's content: the pair fields and the file's folder, name, length and
/// digest.
macro_rules! file_content_event {
    ($name:literal, $pair:expr, $right:expr, $folder:expr, $file:expr, $length:expr, $digest:expr) => {
        right_event!(
            info,
            $name,
            $pair,
            $right,
            folder = %$folder,
            file = %$file,
            length = $length,
            digest = %$digest,
        );
    };
}

/// A person granted a right on a pair.
pub(crate) fn granted(pair: &Pair, right: &Right, kind: &str) {
    right_event!(info, "granted", pair, right, kind = kind,);
}

/// A decision refused a pair a right, naming the operation and the folder when one was named.
pub(crate) fn refused(
    pair: &Pair,
    right: Option<&RightName>,
    operation: Operation,
    refusal: &Refusal,
    folder: Option<&FolderName>,
) {
    pair_event!(
        warn,
        "refused",
        pair,
        right.map_or("", RightName::as_str),
        operation = %operation,
        refusal = %refusal,
        folder = folder.map(FolderName::as_str),
    );
}

/// A term ended by its expiry.
pub(crate) fn ended(pair: &Pair, right: &RightName) {
    pair_event!(info, "ended", pair, right.as_str(),);
}

/// A person withdrew a right.
pub(crate) fn withdrawn(pair: &Pair, right: &RightName, by: PersonName) {
    let by = by.into_label();
    pair_event!(info, "withdrawn", pair, right.as_str(), by = %by,);
}

/// A person withdrew trust, clearing the rights named by the count.
pub(crate) fn trust_withdrawn(peer: &Fingerprint, by: PersonName, rights: usize) {
    let by = by.into_label();
    peer_event!(info, "trust_withdrawn", peer, by = %by, rights = rights,);
}

/// A person restored trust.
pub(crate) fn trust_restored(peer: &Fingerprint, by: PersonName) {
    let by = by.into_label();
    peer_event!(info, "trust_restored", peer, by = %by,);
}

/// A person cleared a peer's attempt lock.
pub(crate) fn attempt_lock_cleared(peer: &Fingerprint, by: PersonName) {
    let by = by.into_label();
    peer_event!(info, "attempt_lock_cleared", peer, by = %by,);
}

/// A person forgot one pair: every record and in-memory trace of the peer was erased.
pub(crate) fn forgotten(peer: &Fingerprint) {
    peer_event!(info, "forgotten", peer,);
}

/// An offer of a queued message met a permanent refusal from the receiver, or an attachment could
/// not be delivered; `reason` names the receiver's cause (`rights`, `not-supplied`, `floor`,
/// `product` or `unreadable`) or `attachment`, and `file` names the attachment when one failed. A
/// terminal refusal is emitted once per message as its outcome is reported; an attachment failure
/// names the same file once per message and file and ends with the message dropped when its
/// bounded retries run out.
pub(crate) fn message_refused(
    peer: &Fingerprint,
    id: EnvelopeId,
    count: u64,
    reason: &str,
    file: Option<&str>,
) {
    peer_event!(
        warn,
        "message_refused",
        peer,
        message_id = %id,
        count = count,
        reason = reason,
        file = file,
    );
}

/// A queued message was dropped without being taken: after the peer's trust was withdrawn
/// (`trust_withdrawn`), because the pair was forgotten (`forgotten`), because the product could no
/// longer fill its reference (`unfillable`), because its fields failed validation (`invalid`), or
/// because its attachment retries ran out (`attachment`); emitted once per message as its outcome
/// is reported.
pub(crate) fn message_dropped(peer: &Fingerprint, id: EnvelopeId, count: u64, reason: &str) {
    peer_event!(
        warn,
        "message_dropped",
        peer,
        message_id = %id,
        count = count,
        reason = reason,
    );
}

/// An action ran: emitted after the product's executor answered `Ran`. A declined action, a run
/// that timed out and a panic emit no success event.
pub(crate) fn action_executed(pair: &Pair, right: &Right, id: ActionId) {
    right_event!(info, "action_executed", pair, right, action_id = %id,);
}

/// A byte stream was opened under a right.
pub(crate) fn stream_opened(pair: &Pair, right: &Right) {
    right_event!(info, "stream_opened", pair, right,);
}

/// A folder or the machine's folder names were listed.
pub(crate) fn folder_listed(pair: &Pair, right: &Right, folder: Option<&FolderName>, count: u64) {
    right_event!(
        info,
        "folder_listed",
        pair,
        right,
        folder = folder.map(FolderName::as_str),
        count = count,
    );
}

/// A file was read from a folder.
pub(crate) fn file_read(
    pair: &Pair,
    right: &Right,
    folder: &FolderName,
    file: &FolderPath,
    offset: u64,
    length: u64,
) {
    right_event!(
        info,
        "file_read",
        pair,
        right,
        folder = %folder,
        file = %file,
        offset = offset,
        length = length,
    );
}

/// A file was fetched from a folder.
pub(crate) fn file_fetched(
    pair: &Pair,
    right: &Right,
    folder: &FolderName,
    file: &FolderPath,
    length: u64,
    digest: Digest,
) {
    file_content_event!("file_fetched", pair, right, folder, file, length, digest);
}

/// A file was written into a folder.
pub(crate) fn file_written(
    pair: &Pair,
    right: &Right,
    folder: &FolderName,
    file: &FolderPath,
    length: u64,
    digest: Digest,
) {
    file_content_event!("file_written", pair, right, folder, file, length, digest);
}

/// A file was replaced in a folder.
pub(crate) fn file_replaced(
    pair: &Pair,
    right: &Right,
    folder: &FolderName,
    file: &FolderPath,
    length: u64,
    digest: Digest,
) {
    file_content_event!("file_replaced", pair, right, folder, file, length, digest);
}

/// A file was deleted from a folder.
pub(crate) fn file_deleted(pair: &Pair, right: &Right, folder: &FolderName, file: &FolderPath) {
    right_event!(
        info,
        "file_deleted",
        pair,
        right,
        folder = %folder,
        file = %file,
    );
}

/// A file was renamed within a folder.
pub(crate) fn file_renamed(
    pair: &Pair,
    right: &Right,
    folder: &FolderName,
    from: &FolderPath,
    to: &FolderPath,
) {
    right_event!(
        info,
        "file_renamed",
        pair,
        right,
        folder = %folder,
        file = %from,
        to = %to,
    );
}
