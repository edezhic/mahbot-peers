//! The files a backup or a repair must copy, named without opening anything: a backup runs against
//! a root it must not open — the machine may be live, or the file may be the thing being repaired —
//! so these functions name what the crate owns under a root and create nothing.
//!
//! These build paths from the root as given, unresolved, so a backup or repair can name a link or
//! a not-yet-canonical path; `Machine::open` resolves its storage root once, so resolve the root
//! the same way before naming files.

use std::path::{Path, PathBuf};

use crate::identity::Fingerprint;
use crate::peer::actions::Actions;
use crate::peer::audit::AuditLog;
use crate::peer::messages::Messages;
use crate::peer::record::RecordStore;

#[must_use]
pub fn records(root: &Path) -> PathBuf {
    RecordStore::dir_in(root)
}

#[must_use]
pub fn record(root: &Path, peer: &Fingerprint) -> PathBuf {
    RecordStore::path_for(root, peer)
}

#[must_use]
pub fn record_lock(root: &Path) -> PathBuf {
    RecordStore::lock_path(root)
}

#[must_use]
pub fn audit(root: &Path) -> PathBuf {
    AuditLog::path_in(root)
}

#[must_use]
pub fn audit_lock(root: &Path) -> PathBuf {
    AuditLog::lock_in(root)
}

#[must_use]
pub fn messages(root: &Path) -> PathBuf {
    Messages::dir_in(root)
}

#[must_use]
pub fn message_queue(root: &Path, peer: &Fingerprint) -> PathBuf {
    Messages::path_for(root, peer)
}

#[must_use]
pub fn message_lock(root: &Path, peer: &Fingerprint) -> PathBuf {
    Messages::lock_path_for(root, peer)
}

#[must_use]
pub fn actions(root: &Path) -> PathBuf {
    Actions::dir_in(root)
}

#[must_use]
pub fn action_memory(root: &Path, peer: &Fingerprint) -> PathBuf {
    Actions::path_for(root, peer)
}

#[must_use]
pub fn action_lock(root: &Path, peer: &Fingerprint) -> PathBuf {
    Actions::lock_path_for(root, peer)
}

#[must_use]
pub fn identity(root: &Path) -> PathBuf {
    crate::identity::keyfile::file_in(root)
}
