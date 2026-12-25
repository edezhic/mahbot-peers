//! The one way this crate publishes a private file of its own: a temporary file given the rule
//! and checked, flushed, and published by one rename — private before its first byte lands, never
//! made private afterwards. The temporary is in the configured temporary directory when one is
//! set, else beside the destination. Both the destination's directory and the temporary's
//! directory are flushed after the rename, so the entry is durable before the publish returns. A
//! lock file is created in place, never published by a rename: two racing processes would hold two
//! files at one path, each locking the other's. A configured temporary directory may be shared by
//! several roots: names staged there carry a token derived from the resolved storage root, so a
//! root's sweep removes only its own temporaries.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::durable;
use crate::identity::access::{self, Insecurity, Opening};
use crate::retry::{Retry, io_retry};

/// The number of random alphanumeric characters `tempfile` appends to a private temporary.
const TEMP_SUFFIX_LEN: usize = 6;

pub(crate) enum PrivateFileError {
    Io(io::Error),
    Insecure(Insecurity),
}

/// Where a private temporary is staged: beside its destination, or in a configured temporary
/// directory. A publish flushes the destination's directory and, when the temporary was staged
/// elsewhere, the temporary's directory too.
#[derive(Clone, Debug)]
pub(crate) struct Staging {
    dir: Option<PathBuf>,
    /// Names temporaries staged in `dir` so a shared directory only sweeps its own root's.
    scope: Option<String>,
}

/// The token a root's staged temporaries carry in a configured temporary directory: a digest of
/// the resolved root path, so two roots sharing the directory never sweep each other's writes.
pub(crate) fn staging_scope(root: &Path) -> String {
    let digest = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        root.as_os_str().as_encoded_bytes(),
    );
    crate::hex::encode(&digest.as_ref()[..8])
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

impl Staging {
    pub(crate) const fn sibling() -> Self {
        Self {
            dir: None,
            scope: None,
        }
    }

    /// Stage in `dir`, naming temporaries under `root`'s token so a directory shared by several
    /// roots only sweeps its own.
    pub(crate) fn in_dir(root: &Path, dir: PathBuf) -> Self {
        Self {
            dir: Some(dir),
            scope: Some(staging_scope(root)),
        }
    }

    pub(crate) fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    /// The destination's directory, then the configured temporary directory when it is another
    /// directory.
    pub(crate) fn sweep_dirs<'a>(&'a self, dir: &'a Path) -> Vec<&'a Path> {
        let mut dirs = vec![dir];
        if let Some(temp) = self.dir.as_deref()
            && temp != dir
        {
            dirs.push(temp);
        }
        dirs
    }

    fn temp_prefix(&self, prefix: &str) -> String {
        match &self.scope {
            Some(scope) => format!("{prefix}{scope}."),
            None => prefix.to_owned(),
        }
    }

    /// Whether `tail` (what follows a layer's prefix) names one of this staging's temporaries in
    /// `scan`: the configured temporary directory holds its root-scoped names, while the
    /// destination holds unscoped sibling names (and both when the configured directory is the
    /// destination).
    pub(crate) fn matches_temp_tail(&self, scan: &Path, destination: &Path, tail: &str) -> bool {
        let unscoped = scan == destination && temp_suffix(tail);
        let scoped = self.dir.as_deref() == Some(scan)
            && self.scope.as_deref().is_some_and(|scope| {
                tail.strip_prefix(scope)
                    .and_then(|rest| rest.strip_prefix('.'))
                    .is_some_and(temp_suffix)
            });
        unscoped || scoped
    }

    /// The regular files in `scan` whose names are `prefix` plus this staging's temporary tail.
    pub(crate) fn candidates_in(
        &self,
        scan: &Path,
        destination: &Path,
        prefix: &str,
    ) -> io::Result<Vec<PathBuf>> {
        Ok(regular_files(scan)?
            .into_iter()
            .filter(|(_, name)| {
                name.strip_prefix(prefix)
                    .is_some_and(|tail| self.matches_temp_tail(scan, destination, tail))
            })
            .map(|(path, _)| path)
            .collect())
    }

    /// Nothing is written into it until this returns; `tempfile` supplies the unique name.
    pub(crate) fn private_temp(
        &self,
        path: &Path,
        prefix: &str,
    ) -> Result<tempfile::NamedTempFile, PrivateFileError> {
        let dir = match self.dir.as_deref() {
            Some(dir) => dir,
            None => path.parent().ok_or_else(|| {
                PrivateFileError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the path has no directory",
                ))
            })?,
        };
        let prefix = self.temp_prefix(prefix);
        let temp = tempfile::Builder::new()
            .prefix(&prefix)
            .rand_bytes(TEMP_SUFFIX_LEN)
            .make_in(dir, access::create_private_file)
            .map_err(PrivateFileError::Io)?;
        checked_file(temp.as_file())?;
        Ok(temp)
    }

    /// A private temporary, filled and flushed, ready to be published.
    fn filled_temp(
        &self,
        path: &Path,
        prefix: &str,
        bytes: &[u8],
    ) -> Result<tempfile::NamedTempFile, PrivateFileError> {
        let mut temp = self.private_temp(path, prefix)?;
        temp.write_all(bytes).map_err(PrivateFileError::Io)?;
        temp.as_file().sync_all().map_err(PrivateFileError::Io)?;
        Ok(temp)
    }

    /// The publish never replaces: a file another process created first is that process's. The
    /// destination's directory is flushed after the publish, and after a file another process
    /// already published, so its entry is durable before it is used; a separate temporary
    /// directory is flushed too.
    pub(crate) fn create_private(
        &self,
        path: &Path,
        prefix: &str,
        bytes: &[u8],
    ) -> Result<(), PrivateFileError> {
        match self
            .filled_temp(path, prefix, bytes)?
            .persist_noclobber(path)
        {
            Ok(_) => {}
            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(PrivateFileError::Io(error.error)),
        }
        self.sync_after_publish(path).map_err(PrivateFileError::Io)
    }

    /// The publish replaces whatever is there: the rename is one step, then the destination's
    /// directory and a separate temporary directory are flushed.
    pub(crate) fn replace_private(
        &self,
        path: &Path,
        prefix: &str,
        bytes: &[u8],
    ) -> Result<(), PrivateFileError> {
        self.filled_temp(path, prefix, bytes)?
            .persist(path)
            .map_err(|error| PrivateFileError::Io(error.error))?;
        self.sync_after_publish(path).map_err(PrivateFileError::Io)
    }

    /// Flush the destination's directory and, when the temporary was staged in another directory,
    /// that directory too, so the rename's removal there is durable.
    pub(crate) fn sync_after_publish(&self, path: &Path) -> io::Result<()> {
        durable::sync_parent(path)?;
        if let Some(dir) = self.dir.as_deref()
            && path.parent() != Some(dir)
        {
            durable::sync_dir(dir)?;
        }
        Ok(())
    }

    pub(crate) fn sweep_temps(&self, dir: &Path, prefix: &str) -> Vec<SweepFailure> {
        let mut failures = Vec::new();
        for scan in self.sweep_dirs(dir) {
            match self.candidates_in(scan, dir, prefix) {
                Ok(candidates) => failures.extend(remove_all(candidates)),
                Err(source) => failures.push(SweepFailure::scan(scan, &source)),
            }
        }
        failures
    }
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

/// A leftover temporary file or directory the opening sweep could not examine or remove; the
/// opener reports it as startup trouble.
#[derive(Debug)]
pub(crate) struct SweepFailure {
    detail: String,
    retry: Retry,
    person_can_help: bool,
}

impl SweepFailure {
    pub(crate) fn file(path: &Path, source: &io::Error) -> Self {
        let retry = io_retry(source);
        Self {
            detail: format!(
                "the leftover temporary file {} could not be removed: {source}",
                path.display()
            ),
            retry,
            person_can_help: retry == Retry::Never,
        }
    }

    pub(crate) fn scan(dir: &Path, source: &io::Error) -> Self {
        let retry = io_retry(source);
        Self {
            detail: format!(
                "the directory {} could not be read for leftover temporary files: {source}",
                dir.display()
            ),
            retry,
            person_can_help: retry == Retry::Never,
        }
    }

    pub(crate) fn other(detail: String, retry: Retry, person_can_help: bool) -> Self {
        Self {
            detail,
            retry,
            person_can_help,
        }
    }

    pub(crate) fn retry(&self) -> Retry {
        self.retry
    }

    pub(crate) fn person_can_help(&self) -> bool {
        self.person_can_help
    }
}

impl fmt::Display for SweepFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

/// tempfile's suffix on a private temporary: six ASCII alphanumeric characters.
fn temp_suffix(suffix: &str) -> bool {
    suffix.len() == TEMP_SUFFIX_LEN && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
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
