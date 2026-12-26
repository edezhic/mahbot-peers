//! The events this crate emits for the acts and refusals it decides.
//!
//! Every event uses target `mahbot_peers` and names its act in both the event's metadata name and
//! an `event` field, so a product subscribes with tracing and decides where, how and how long each
//! fact is kept. The events are best-effort: nothing fails because a subscriber is absent or a
//! destination cannot be written, and their order is best-effort. An event for a completed act is
//! emitted after the effect it names has happened and outside the library's locks; a failed write
//! emits no success event. Bodies and results are never carried: message bodies, action bodies and
//! action results stay out of every event.

use crate::identity::Fingerprint;
use crate::peer::access::{Capability, Pair, PersonName, Right};
use crate::peer::actions::ActionId;
use crate::peer::file::Digest;
use crate::peer::folder::{FolderName, FolderPath};
use crate::peer::messages::EnvelopeId;
use crate::peer::record::Timestamp;
use crate::peer::refusal::Refusal;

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

/// Emit one event about a pair and a capability, followed by the caller's own fields.
macro_rules! pair_event {
    ($level:ident, $name:literal, $pair:expr, $capability:expr, $($fields:tt)*) => {
        peer_event!(
            $level,
            $name,
            $pair.peer(),
            label = %$pair.label(),
            capability = %$capability,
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
            $right.capability(),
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

/// A person or the default granted a capability on a pair.
pub(crate) fn granted(pair: &Pair, right: &Right, kind: &str) {
    right_event!(info, "granted", pair, right, kind = kind,);
}

/// A decision refused a pair a capability, naming the folder when the operation named one.
pub(crate) fn refused(
    pair: &Pair,
    capability: Capability,
    refusal: &Refusal,
    folder: Option<&FolderName>,
) {
    pair_event!(
        warn,
        "refused",
        pair,
        capability,
        refusal = %refusal,
        folder = folder.map(FolderName::as_str),
    );
}

/// A term ended by its expiry.
pub(crate) fn ended(pair: &Pair, capability: Capability) {
    pair_event!(info, "ended", pair, capability,);
}

/// A person withdrew a right.
pub(crate) fn withdrawn(pair: &Pair, capability: Capability, by: PersonName) {
    let by = by.into_label();
    pair_event!(info, "withdrawn", pair, capability, by = %by,);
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

/// An offer of a queued message met a permanent refusal from the receiver, so the sender drops it
/// once its queue can be removed. One event is emitted for each refused offer attempt: while
/// another writer holds the sender's queue the message stays queued and the offer is retried, so
/// the same message may appear once per refused attempt.
pub(crate) fn message_refused(peer: &Fingerprint, id: EnvelopeId, count: u64, reason: &str) {
    peer_event!(
        warn,
        "message_refused",
        peer,
        message_id = %id,
        count = count,
        reason = reason,
    );
}

/// A message left the sender's queue because the sender dropped it.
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
