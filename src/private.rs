//! The one way this crate publishes a private file of its own: a temporary file beside the
//! destination, given the rule and checked, flushed, and published by one rename — private before
//! its first byte lands, never made private afterwards. A lock file is created in place, never
//! published by a rename: two racing processes would hold two files at one path, each locking
//! the other's.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use crate::identity::access::{self, Insecurity, Opening};

pub(crate) enum PrivateFileError {
    Io(io::Error),
    Insecure(Insecurity),
}

pub(crate) fn open_private(path: &Path) -> Result<Option<File>, PrivateFileError> {
    held(access::open(path, OpenOptions::new().read(true)))
}

/// The handle needs write as well as read; the check reads the access list from it.
pub(crate) fn repair_private(path: &Path) -> Result<Option<File>, PrivateFileError> {
    held(access::open(
        path,
        OpenOptions::new().read(true).write(true),
    ))
}

/// So what is checked and what is used are the same file, whatever a link or a rename did between.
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

/// Created through [`access::create_private_file`], so it carries the rule from its first instant,
/// and a link at that path is never followed. A create that races another creator answers
/// "already there" and the file is opened instead, so two processes hold one file at one path.
pub(crate) fn open_or_create_private(path: &Path) -> Result<File, PrivateFileError> {
    match access::create_private_file(path) {
        Ok(file) => match access::check(&file) {
            Ok(Some(reason)) => Err(PrivateFileError::Insecure(reason)),
            Ok(None) => Ok(file),
            Err(source) => Err(PrivateFileError::Io(source)),
        },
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

/// Nothing is written into it until this returns; `tempfile` supplies the unique name.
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

/// An existing directory is checked too: one another account can write lets it delete a record.
pub(crate) fn create_private_dir(dir: &Path) -> Result<(), PrivateFileError> {
    if !dir.is_dir() {
        match access::create_private_directory(dir) {
            Ok(()) => {}
            // Something that is not a directory is refused by the check below.
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(source) => return Err(PrivateFileError::Io(source)),
        }
    }
    match access::check_directory(dir).map_err(PrivateFileError::Io)? {
        None => Ok(()),
        Some(reason) => Err(PrivateFileError::Insecure(reason)),
    }
}

/// The length is the file's own metadata, which is more than was read when it is past the cap.
pub(crate) fn read_capped(file: File, max: u64) -> io::Result<(Vec<u8>, Option<u64>)> {
    let length = file.metadata().map(|metadata| metadata.len()).ok();
    let mut bytes = Vec::new();
    file.take(max).read_to_end(&mut bytes)?;
    Ok((bytes, length))
}

/// A private temporary beside the destination, filled and flushed, ready to be published.
fn filled_temp(
    path: &Path,
    prefix: &str,
    bytes: &[u8],
) -> Result<tempfile::NamedTempFile, PrivateFileError> {
    let mut temp = private_temp(path, prefix)?;
    temp.write_all(bytes).map_err(PrivateFileError::Io)?;
    temp.as_file().sync_all().map_err(PrivateFileError::Io)?;
    Ok(temp)
}

/// The publish never replaces: a file another process created first is that process's.
pub(crate) fn create_private(
    path: &Path,
    prefix: &str,
    bytes: &[u8],
) -> Result<(), PrivateFileError> {
    match filled_temp(path, prefix, bytes)?.persist_noclobber(path) {
        Ok(_) => Ok(()),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(PrivateFileError::Io(error.error)),
    }
}

/// The publish replaces whatever is there: the rename is one step.
pub(crate) fn replace_private(
    path: &Path,
    prefix: &str,
    bytes: &[u8],
) -> Result<(), PrivateFileError> {
    filled_temp(path, prefix, bytes)?
        .persist(path)
        .map(drop)
        .map_err(|error| PrivateFileError::Io(error.error))
}
