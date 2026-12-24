//! The one way this crate publishes a private file of its own: a temporary file beside the
//! destination, given the rule and checked, flushed, and published by one rename — private before
//! its first byte lands, never made private afterwards. The directory holding the published file
//! is flushed after the rename, so the entry is durable before the publish returns. A lock file is
//! created in place, never published by a rename: two racing processes would hold two files at
//! one path, each locking the other's.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::durable;
use crate::identity::access::{self, Insecurity, Opening};

/// The number of random alphanumeric characters `tempfile` appends to a private temporary.
const TEMP_SUFFIX_LEN: usize = 6;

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
    checked_file(&file)?;
    Ok(Some(file))
}

/// The one place a private file's access check becomes this module's error.
fn checked_file(file: &File) -> Result<(), PrivateFileError> {
    match access::check(file) {
        Ok(Some(reason)) => Err(PrivateFileError::Insecure(reason)),
        Ok(None) => Ok(()),
        Err(source) => Err(PrivateFileError::Io(source)),
    }
}

/// Created through [`access::create_private_file`], so it carries the rule from its first instant,
/// and a link at that path is never followed. A create that races another creator answers
/// "already there" and the file is opened instead, so two processes hold one file at one path.
pub(crate) fn open_or_create_private(path: &Path) -> Result<File, PrivateFileError> {
    match access::create_private_file(path) {
        Ok(file) => {
            checked_file(&file)?;
            Ok(file)
        }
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
        .rand_bytes(TEMP_SUFFIX_LEN)
        .make_in(dir, access::create_private_file)
        .map_err(PrivateFileError::Io)?;
    checked_file(temp.as_file())?;
    Ok(temp)
}

/// An existing directory is checked too: one another account can write lets it delete a record.
/// A directory this call creates is flushed in its parent, so the new entry is durable.
pub(crate) fn create_private_dir(dir: &Path) -> Result<(), PrivateFileError> {
    let mut created = false;
    if !dir.is_dir() {
        match access::create_private_directory(dir) {
            Ok(()) => created = true,
            // Something that is not a directory is refused by the check below.
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(source) => return Err(PrivateFileError::Io(source)),
        }
    }
    if let Some(reason) = access::check_directory(dir).map_err(PrivateFileError::Io)? {
        return Err(PrivateFileError::Insecure(reason));
    }
    if created {
        durable::sync_parent(dir).map_err(PrivateFileError::Io)?;
    }
    Ok(())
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

/// The publish never replaces: a file another process created first is that process's. The
/// directory is flushed after the publish, and after a file another process already published, so
/// its entry is durable before it is used.
pub(crate) fn create_private(
    path: &Path,
    prefix: &str,
    bytes: &[u8],
) -> Result<(), PrivateFileError> {
    match filled_temp(path, prefix, bytes)?.persist_noclobber(path) {
        Ok(_) => {}
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(PrivateFileError::Io(error.error)),
    }
    durable::sync_parent(path).map_err(PrivateFileError::Io)
}

/// The publish replaces whatever is there: the rename is one step, then its directory is flushed.
pub(crate) fn replace_private(
    path: &Path,
    prefix: &str,
    bytes: &[u8],
) -> Result<(), PrivateFileError> {
    filled_temp(path, prefix, bytes)?
        .persist(path)
        .map_err(|error| PrivateFileError::Io(error.error))?;
    durable::sync_parent(path).map_err(PrivateFileError::Io)
}

/// A leftover temporary file or directory the opening sweep could not examine or remove; the
/// opener reports it as startup trouble.
#[derive(Debug)]
pub(crate) struct SweepFailure {
    detail: String,
}

impl SweepFailure {
    pub(crate) fn file(path: &Path, source: &io::Error) -> Self {
        Self {
            detail: format!(
                "the leftover temporary file {} could not be removed: {source}",
                path.display()
            ),
        }
    }

    pub(crate) fn scan(dir: &Path, source: &io::Error) -> Self {
        Self {
            detail: format!(
                "the directory {} could not be read for leftover temporary files: {source}",
                dir.display()
            ),
        }
    }

    pub(crate) fn other(detail: String) -> Self {
        Self { detail }
    }
}

impl fmt::Display for SweepFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

/// tempfile's suffix on a private temporary: six ASCII alphanumeric characters.
pub(crate) fn temp_suffix(suffix: &str) -> bool {
    suffix.len() == TEMP_SUFFIX_LEN && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

/// The name tempfile gives a private temporary under `prefix`.
fn is_temp_name(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(temp_suffix)
}

/// The regular files in `dir`, with their UTF-8 names; a missing directory has none.
pub(crate) fn regular_files(dir: &Path) -> io::Result<Vec<(PathBuf, String)>> {
    let mut found = Vec::new();
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(found),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if !file_type.is_file() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        found.push((path, name.to_owned()));
    }
    Ok(found)
}

/// The regular files in `dir` whose names are `prefix` plus tempfile's six-character suffix.
pub(crate) fn temp_candidates(dir: &Path, prefix: &str) -> io::Result<Vec<PathBuf>> {
    Ok(regular_files(dir)?
        .into_iter()
        .filter(|(_, name)| is_temp_name(name, prefix))
        .map(|(path, _)| path)
        .collect())
}

/// Remove a leftover temporary file; anything no longer a regular file is left alone.
fn remove_temp(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => {}
        Ok(_) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

pub(crate) fn remove_all(paths: impl IntoIterator<Item = PathBuf>) -> Vec<SweepFailure> {
    paths
        .into_iter()
        .filter_map(|path| match remove_temp(&path) {
            Ok(()) => None,
            Err(source) => Some(SweepFailure::file(&path, &source)),
        })
        .collect()
}

pub(crate) fn sweep_temps(dir: &Path, prefix: &str) -> Vec<SweepFailure> {
    match temp_candidates(dir, prefix) {
        Ok(candidates) => remove_all(candidates),
        Err(source) => vec![SweepFailure::scan(dir, &source)],
    }
}
