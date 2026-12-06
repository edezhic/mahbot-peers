//! The files a backup or a repair must copy, named without opening anything.
//!
//! A backup runs against a root it must not open — the machine may be live, the account may
//! not be the one that can open it, or the file may be the very thing being repaired. These
//! functions name what the crate owns under a root and create nothing. The record's lock is
//! one file for the whole directory rather than one per peer: a record is removed when a
//! ceremony with a stranger ends, and a lock file per peer would outlive it.

use std::path::{Path, PathBuf};

use crate::identity::Fingerprint;
use crate::peer::actions::Actions;
use crate::peer::audit::AuditLog;
use crate::peer::messages::Messages;
use crate::peer::record::RecordStore;

/// The directory the peer records live in.
#[must_use]
pub fn records(root: &Path) -> PathBuf {
    RecordStore::dir_in(root)
}

/// One peer's record file.
#[must_use]
pub fn record(root: &Path, peer: &Fingerprint) -> PathBuf {
    RecordStore::path_for(root, peer)
}

/// The one lock file every record write holds.
#[must_use]
pub fn record_lock(root: &Path) -> PathBuf {
    RecordStore::lock_path(root)
}

/// The audit log: the record of what happened, in two parts under one header.
#[must_use]
pub fn audit(root: &Path) -> PathBuf {
    AuditLog::path_in(root)
}

/// The one lock file every write to the audit log holds, and every read that can.
#[must_use]
pub fn audit_lock(root: &Path) -> PathBuf {
    AuditLog::lock_in(root)
}

/// The directory the message queues live in.
#[must_use]
pub fn messages(root: &Path) -> PathBuf {
    Messages::dir_in(root)
}

/// One peer's message queue.
#[must_use]
pub fn message_queue(root: &Path, peer: &Fingerprint) -> PathBuf {
    Messages::path_for(root, peer)
}

/// The lock file one peer's message queue is written under.
#[must_use]
pub fn message_lock(root: &Path, peer: &Fingerprint) -> PathBuf {
    Messages::lock_path_for(root, peer)
}

/// The directory the action memories live in.
#[must_use]
pub fn actions(root: &Path) -> PathBuf {
    Actions::dir_in(root)
}

/// One peer's action memory.
#[must_use]
pub fn action_memory(root: &Path, peer: &Fingerprint) -> PathBuf {
    Actions::path_for(root, peer)
}

/// The lock file one peer's action memory is written under.
#[must_use]
pub fn action_lock(root: &Path, peer: &Fingerprint) -> PathBuf {
    Actions::lock_path_for(root, peer)
}

/// The machine's key file.
#[must_use]
pub fn identity(root: &Path) -> PathBuf {
    crate::identity::keyfile::file_in(root)
}
