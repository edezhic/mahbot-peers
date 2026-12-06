//! The one way this crate publishes a private file of its own: a temporary file beside the
//! destination, given the rule and checked, flushed, and published by one rename.
//!
//! The key file, the peer record, the audit log's creation and its compaction, the message queues
//! and the action memories all write this way, and all read through the same checked open, so the
//! ordering that keeps a private half out of the wrong access has one spelling: a file is private
//! before its first byte lands, not made private afterwards — every creating call carries the rule
//! itself, and the rule's values are `identity::access`'s. The log is created this way and its
//! entries are appended in place, because an append-only record must not be rewritten for an
//! ordinary write: its appends are opened, checked and written through the same descriptor, and
//! `peer::audit` states the lock, the flush and the one publish that replaces the log.
//!
//! The directories this crate keeps under a root — `peers/`, `messages/` and `actions/` — are made
//! and checked by the one function here too: a directory another account can write lets it delete
//! what this crate keeps, which is a silent un-pairing, so one this crate creates is born protected
//! and one it finds is checked.
//!
//! The lock files are the third shape: `peers/lock`, the `<hex>.lock` beside each queue and each
//! action memory, and the audit log's `audit.lock`. Every one of them is created and opened by
//! [`open_or_create_private`], because a lock published by a rename can leave two racing processes
//! holding two files at one path, each locking a file the other cannot see.
//!
//! One caller is not under the root. The file sink (`peer::transfer::Directory`) keeps the
//! product's received files and its unfinished ones in a directory the product names, which may
//! be anywhere the product can write; it creates and checks that directory and its `.unfinished`
//! child with [`create_private_dir`], and appends each unfinished file through
//! [`open_or_create_private`]. Its finished file is the one publish that does not come through
//! here: the unfinished file is already private and already whole, so the sink gives it its final
//! name with a hard link, which cannot replace one that is there. Nothing else outside the root
//! uses this module.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use crate::identity::access::{self, Insecurity, Opening};

/// A private file could not be opened, checked or created: the operating system's
/// refusal, or the access rule's.
///
/// One type for both, so the one open-check-and-create sequence the crate uses for
/// its private files has one spelling and each caller maps it to its own error.
pub(crate) enum PrivateFileError {
    Io(io::Error),
    Insecure(Insecurity),
}

/// Open a private file and hold it to the rule; `None` when nothing is there.
pub(crate) fn open_private(path: &Path) -> Result<Option<File>, PrivateFileError> {
    held(access::open(path, OpenOptions::new().read(true)))
}

/// The open the audit log uses for both its repair and its append: the log is cut
/// back and written through the descriptor the rule was checked on.
///
/// An append is a write at the end after the lock is taken, and a torn tail another
/// process left is cut before this one writes past it, so the handle needs write as
/// well as read. It is opened for reading because the check reads the file's own
/// access list from the handle, which a write-only handle on Windows does not grant.
pub(crate) fn repair_private(path: &Path) -> Result<Option<File>, PrivateFileError> {
    held(access::open(
        path,
        OpenOptions::new().read(true).write(true),
    ))
}

/// Hold an opened descriptor to the rule, so what is checked and what is used are
/// the same file whatever a link or a rename did in between.
fn held(opening: io::Result<Opening>) -> Result<Option<File>, PrivateFileError> {
    let file = match opening {
        Ok(Opening::File(file)) => file,
        Ok(Opening::Absent) => return Ok(None),
        Ok(Opening::Refused(reason)) => return Err(PrivateFileError::Insecure(reason)),
        Err(source) => return Err(PrivateFileError::Io(source)),
    };
    match access::check(&file) {
        Ok(Some(reason)) => Err(PrivateFileError::Insecure(reason)),
        Ok(None) => Ok(Some(file)),
        Err(source) => Err(PrivateFileError::Io(source)),
    }
}

/// Open `path`, creating it privately when it is not there: the one create-and-open a file this
/// crate keeps open to write or to lock is made through — `open_private`'s creating sibling.
///
/// Three callers: the file sink's unfinished file, which appends the bytes of a transfer as they
/// arrive; the audit log's lock file, which is never written; and the record store's per-peer and
/// per-directory lock files, which are opened to be locked. What all three need is what it
/// guarantees: the file is created through [`access::create_private_file`], so it carries the
/// rule's protection from its first instant on both platforms, and a link at that path is never
/// followed. A create that races another creator answers "already there" and the file is opened
/// instead, so two racing processes end up holding one file rather than two files at one path. A
/// file that is already there is checked like any other private one, so a file another account can
/// read is refused rather than appended to or locked.
pub(crate) fn open_or_create_private(path: &Path) -> Result<File, PrivateFileError> {
    match access::create_private_file(path) {
        Ok(file) => match access::check(&file) {
            Ok(Some(reason)) => Err(PrivateFileError::Insecure(reason)),
            Ok(None) => Ok(file),
            Err(source) => Err(PrivateFileError::Io(source)),
        },
        // There already: opened and checked the way every private file of this crate is, so a
        // link or a file another account can read is refused rather than appended to.
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let mut options = OpenOptions::new();
            options.read(true).append(true);
            held(access::open(path, &mut options))?.ok_or_else(|| {
                PrivateFileError::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    "the file vanished while it was opened",
                ))
            })
        }
        Err(source) => Err(PrivateFileError::Io(source)),
    }
}

/// A temporary file beside `path`, already carrying the rule and checked.
///
/// Nothing is written into it until this returns, and nothing can be: the creating call is
/// [`access::create_private_file`], so the file is born with the rule's protection on both
/// platforms. `tempfile` supplies the unique name and retries a name that is taken; the check
/// after it is the rule's own verdict on what was created.
pub(crate) fn private_temp(
    path: &Path,
    prefix: &str,
) -> Result<tempfile::NamedTempFile, PrivateFileError> {
    let dir = path.parent().ok_or_else(|| {
        PrivateFileError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path has no directory",
        ))
    })?;
    let temp = tempfile::Builder::new()
        .prefix(prefix)
        .make_in(dir, access::create_private_file)
        .map_err(PrivateFileError::Io)?;
    match access::check(temp.as_file()) {
        Ok(Some(reason)) => Err(PrivateFileError::Insecure(reason)),
        Ok(None) => Ok(temp),
        Err(source) => Err(PrivateFileError::Io(source)),
    }
}

/// Create `dir` if it is missing, and hold it to the directory rule.
///
/// A directory another account can write lets it delete a record or a queue, which is a silent
/// un-pairing, so an existing directory is checked as well as a new one.
///
/// A directory this crate creates is born with the rule's protection — the creating call
/// carries mode 0700 on unix and a protected access list on Windows — so it is never seen
/// half-made, by this process or another. Nothing is repaired and nothing is waited for: a
/// directory that does not pass is refused at once, with its remedy.
pub(crate) fn create_private_dir(dir: &Path) -> Result<(), PrivateFileError> {
    if !dir.is_dir() {
        match access::create_private_directory(dir) {
            Ok(()) => {}
            // Something is at the path and is not a directory — a regular file, or a
            // link to one. The check below refuses a link as a link; a regular file
            // fails its `O_DIRECTORY` open and surfaces as `Io`.
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(source) => return Err(PrivateFileError::Io(source)),
        }
    }
    match access::check_directory(dir).map_err(PrivateFileError::Io)? {
        None => Ok(()),
        Some(reason) => Err(PrivateFileError::Insecure(reason)),
    }
}

/// Read at most `max` bytes from `file`, and answer the length the file claimed.
///
/// The length is what the file's own metadata says, which is more than was read when
/// the file is past the cap; a caller that refuses an oversized file names it.
pub(crate) fn read_capped(file: File, max: u64) -> io::Result<(Vec<u8>, Option<u64>)> {
    let length = file.metadata().map(|metadata| metadata.len()).ok();
    let mut bytes = Vec::new();
    file.take(max).read_to_end(&mut bytes)?;
    Ok((bytes, length))
}

/// Create `path` holding `bytes`, privately.
///
/// The bytes land in a temporary file that already carries the rule, and the publish
/// is the one that never replaces: a file another process created in the same instant
/// is that process's, and the caller reads it instead. Creating a private file in
/// place would leave it reachable by another account until the mode was set, which is
/// the window this closes.
pub(crate) fn create_private(
    path: &Path,
    prefix: &str,
    bytes: &[u8],
) -> Result<(), PrivateFileError> {
    let mut temp = private_temp(path, prefix)?;
    temp.write_all(bytes).map_err(PrivateFileError::Io)?;
    temp.as_file().sync_all().map_err(PrivateFileError::Io)?;
    match temp.persist_noclobber(path) {
        Ok(_) => Ok(()),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(PrivateFileError::Io(error.error)),
    }
}
