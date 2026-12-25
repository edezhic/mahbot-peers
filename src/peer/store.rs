//! One spelling for the per-peer private files a layer keeps under a root.
//!
//! A directory under the root, one file per peer named by its hex, one per-peer lock file beside
//! it, and one writer in this process; only the name and the bytes differ, so each layer keeps
//! its own format. A fresh per-peer store publishes a valid empty journal before its per-peer lock
//! marker, so a marker without its journal is damage while a crash before the marker leaves an
//! empty store; the directory's `lock` guards that creation.
//!
//! A self-update can leave two processes on one root. The locks keep every write whole: nothing
//! durable is lost, a pairing is never dropped, an action never runs twice, a message is never
//! taken twice or lost from the queue, and the key is never replaced. Not promised: that a live
//! connection survives, that the machine is continuously findable, that the two do not displace
//! each other's beacon registration, or that both accept at once.
//!
//! A layer's temporary carries the peer it belongs to: the opening sweep removes it under that
//! peer's lock when the journal exists, and under the directory's creation lock when it does not,
//! so a live writer is never disturbed and a fresh store's interrupted creation is swept. The
//! temporary is staged beside the journal or in the configured temporary directory (under the
//! root's token there, so a shared directory is swept only for its own root), and a publish flushes
//! the destination's directory and a separate temporary directory too.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, TryLockError};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::thread;

use crate::hex;
use crate::identity::PeerId;
use crate::identity::access::Insecurity;
use crate::private::{self, PrivateFileError, Staging};
use crate::retry::{Retry, io_retry};

/// `<64 hex>.lock` per peer, or one `lock` for a directory whose files a removal takes away and
/// whose fresh-peer journal creation it guards.
const LOCK: &str = "lock";

pub(crate) enum Fault {
    RootMissing(PathBuf),
    Io { path: PathBuf, source: io::Error },
    Insecure { path: PathBuf, reason: Insecurity },
    Busy(PeerId),
}

impl Fault {
    pub(crate) fn retry(&self) -> Retry {
        match self {
            Self::RootMissing(_) => Retry::Never,
            Self::Io { source, .. } => io_retry(source),
            Self::Insecure { reason, .. } => reason.retry(),
            Self::Busy(_) => Retry::Now,
        }
    }

    pub(crate) fn person_can_help(&self) -> bool {
        match self {
            Self::RootMissing(_) => false,
            Self::Io { .. } => matches!(self.retry(), Retry::Never),
            Self::Insecure { reason, .. } => reason.person_can_help(),
            Self::Busy(_) => true,
        }
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootMissing(path) => write!(
                f,
                "{}: the storage root does not exist or is not a directory; it is never created",
                path.display()
            ),
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Insecure { path, reason } => reason.write_finding(f, path),
            Self::Busy(peer) => write!(
                f,
                "another writer holds the store for {peer} this instant; try again"
            ),
        }
    }
}

/// A lock can also discover that the journal its marker belongs to is gone: damage, not a fresh
/// store.
pub(crate) enum LockFault {
    Fault(Fault),
    Missing { journal: PathBuf, lock: PathBuf },
}

impl From<Fault> for LockFault {
    fn from(fault: Fault) -> Self {
        Self::Fault(fault)
    }
}

pub(crate) struct Files {
    dir: PathBuf,
    /// The layer's name: the directory's, and the extension of every file in it.
    name: &'static str,
    /// A valid empty journal, published before a fresh store's marker.
    empty: Vec<u8>,
    writer: Mutex<()>,
    staging: Staging,
}

impl Files {
    pub(crate) fn open_staged(
        root: &Path,
        name: &'static str,
        empty: Vec<u8>,
        staging: &Staging,
    ) -> Result<Self, Fault> {
        if !root.is_dir() {
            return Err(Fault::RootMissing(root.to_owned()));
        }
        let dir = root.join(name);
        private::create_private_dir(&dir).map_err(|error| mapped(error, &dir))?;
        Ok(Self {
            dir,
            name,
            empty,
            writer: Mutex::new(()),
            staging: staging.clone(),
        })
    }

    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    pub(crate) fn staging(&self) -> &Staging {
        &self.staging
    }

    pub(crate) fn path(&self, peer: &PeerId) -> PathBuf {
        path_in(&self.dir, peer, self.name)
    }

    fn lock_path(&self, peer: &PeerId) -> PathBuf {
        lock_in(&self.dir, peer)
    }

    pub(crate) fn lock(&self, peer: &PeerId) -> Result<Held<'_>, LockFault> {
        // This process's writer first: a second task waits for the holder's few file
        // operations, never for a caller's own code.
        let writer = self
            .writer
            .lock()
            .expect("a store's writer is not poisoned");
        let journal = self.path(peer);
        let lock_path = self.lock_path(peer);
        if exists(&lock_path)? {
            if !exists(&journal)? {
                return Err(LockFault::Missing {
                    journal,
                    lock: lock_path,
                });
            }
        } else if !exists(&journal)? {
            // Publish a valid empty journal before the marker, so a power loss between the two
            // never leaves a lock marker that reads as damage over a store never created.
            self.create_empty(peer)?;
        }
        let Some(lock) = Lock::take(&lock_path, ONE_ATTEMPT)? else {
            return Err(Fault::Busy(*peer).into());
        };
        Ok(Held {
            _lock: lock,
            _writer: writer,
        })
    }

    /// Whether `peer` has a store marker: its journal or its lock file.
    pub(crate) fn present(&self, peer: &PeerId) -> Result<bool, Fault> {
        Ok(exists(&self.path(peer))? || exists(&self.lock_path(peer))?)
    }

    fn create_empty(&self, peer: &PeerId) -> Result<(), Fault> {
        let lock_path = shared_lock_in(&self.dir);
        let Some(_lock) = Lock::take(&lock_path, LOCK_ATTEMPTS)? else {
            return Err(Fault::Busy(*peer));
        };
        let journal = self.path(peer);
        let prefix = self.temp_prefix(peer);
        self.staging
            .create_private(&journal, &prefix, &self.empty)
            .map_err(|error| mapped(error, &journal))
    }

    pub(crate) fn missing(&self, peer: &PeerId) -> Result<Option<(PathBuf, PathBuf)>, Fault> {
        let lock = self.lock_path(peer);
        if !exists(&lock)? {
            return Ok(None);
        }
        let journal = self.path(peer);
        if exists(&journal)? {
            return Ok(None);
        }
        Ok(Some((journal, lock)))
    }

    pub(crate) fn first_missing(&self) -> Result<Option<(PathBuf, PathBuf)>, Fault> {
        let entries = fs::read_dir(&self.dir).map_err(|source| Fault::Io {
            path: self.dir.clone(),
            source,
        })?;
        let mut first: Option<(PathBuf, PathBuf)> = None;
        for entry in entries {
            let entry = entry.map_err(|source| Fault::Io {
                path: self.dir.clone(),
                source,
            })?;
            let lock = entry.path();
            let Some(peer) = peer_in(&lock, LOCK) else {
                continue;
            };
            let Some(pair) = self.missing(&peer)? else {
                continue;
            };
            if first.as_ref().is_none_or(|(journal, _)| pair.0 < *journal) {
                first = Some(pair);
            }
        }
        Ok(first)
    }

    pub(crate) fn publish(&self, peer: &PeerId, bytes: &[u8]) -> Result<(), Fault> {
        let path = self.path(peer);
        let prefix = self.temp_prefix(peer);
        self.staging
            .replace_private(&path, &prefix, bytes)
            .map_err(|error| mapped(error, &path))
    }

    /// The prefix a layer's temporary carries, with the peer whose journal it belongs to.
    pub(crate) fn temp_prefix(&self, peer: &PeerId) -> String {
        format!(".{}.{}.", self.name, hex::encode(peer.as_bytes()))
    }

    /// Sweep leftover peer-scoped temporaries under the lock that guards the write they belong
    /// to. A busy lock means a live writer, so the temporary is left alone.
    pub(crate) fn sweep_temps(&self) -> Vec<private::SweepFailure> {
        let prefix = format!(".{}.", self.name);
        let mut failures = Vec::new();
        let mut by_peer: BTreeMap<PeerId, Vec<PathBuf>> = BTreeMap::new();
        for dir in self.staging.sweep_dirs(&self.dir) {
            let entries = match private::regular_files(dir) {
                Ok(entries) => entries,
                Err(source) => {
                    failures.push(private::SweepFailure::scan(dir, &source));
                    continue;
                }
            };
            for (path, name) in entries {
                let Some(rest) = name.strip_prefix(&prefix) else {
                    continue;
                };
                let Some((hex, tail)) = rest.split_once('.') else {
                    continue;
                };
                if self.staging.matches_temp_tail(dir, &self.dir, tail)
                    && let Some(peer) = PeerId::from_hex(hex)
                {
                    by_peer.entry(peer).or_default().push(path);
                }
            }
        }
        for (peer, paths) in by_peer {
            failures.extend(self.sweep_peer_temps(peer, paths));
        }
        failures
    }

    fn sweep_peer_temps(&self, peer: PeerId, paths: Vec<PathBuf>) -> Vec<private::SweepFailure> {
        let journal = self.path(&peer);
        let journal_exists = match exists(&journal) {
            Ok(exists) => exists,
            Err(fault) => return vec![self.sweep_fault(&fault)],
        };
        if journal_exists {
            return self.sweep_under(&self.lock_path(&peer), paths);
        }
        // Without its journal, only a fresh store's creation owns the temporary; it holds the
        // directory's creation lock while it writes and publishes the journal.
        let creation_lock = shared_lock_in(&self.dir);
        let lock = match Lock::take_present(&creation_lock, ONE_ATTEMPT) {
            Ok(Some(lock)) => lock,
            Ok(None) => return Vec::new(),
            Err(fault) => return vec![self.sweep_fault(&fault)],
        };
        match exists(&journal) {
            Ok(true) => {
                drop(lock);
                self.sweep_under(&self.lock_path(&peer), paths)
            }
            Ok(false) => {
                let failures = private::remove_all(paths);
                drop(lock);
                failures
            }
            Err(fault) => {
                drop(lock);
                vec![self.sweep_fault(&fault)]
            }
        }
    }

    fn sweep_under(&self, lock_path: &Path, paths: Vec<PathBuf>) -> Vec<private::SweepFailure> {
        match Lock::take_present(lock_path, ONE_ATTEMPT) {
            Ok(Some(_lock)) => private::remove_all(paths),
            Ok(None) => Vec::new(),
            Err(fault) => vec![self.sweep_fault(&fault)],
        }
    }

    fn sweep_fault(&self, fault: &Fault) -> private::SweepFailure {
        private::SweepFailure::other(
            format!(
                "the leftover temporary file(s) in {} could not be swept: {fault}",
                self.dir.display()
            ),
            fault.retry(),
            fault.person_can_help(),
        )
    }
}

/// The peer lock is declared first so it drops first: fields drop in declaration order, and a
/// second task must not take the writer and then find the file still locked.
pub(crate) struct Held<'a> {
    _lock: Lock,
    _writer: MutexGuard<'a, ()>,
}

pub(crate) struct Lock {
    file: File,
}

impl Lock {
    /// Take the lock only when its marker already exists, so a sweep never creates one.
    pub(crate) fn take_present(path: &Path, attempts: u32) -> Result<Option<Self>, Fault> {
        if !exists(path)? {
            return Ok(None);
        }
        Self::take(path, attempts)
    }

    /// The bound is a count, not a duration: a synchronous call has no timer to pause on. Each
    /// attempt yields the processor, so the holder can finish its publish between two.
    pub(crate) fn take(path: &Path, attempts: u32) -> Result<Option<Self>, Fault> {
        let file = lock_file(path)?;
        for _ in 0..attempts {
            match file.try_lock() {
                Ok(()) => return Ok(Some(Self { file })),
                Err(TryLockError::WouldBlock) => thread::yield_now(),
                Err(TryLockError::Error(source)) => {
                    return Err(Fault::Io {
                        path: path.to_owned(),
                        source,
                    });
                }
            }
        }
        Ok(None)
    }
}

/// The one attempt a background write makes: a claim, the prune, an ending, an address
/// fact.
pub(crate) const ONE_ATTEMPT: u32 = 1;

/// A bound on how long one small publish is waited for, not a retry policy: one attempt is
/// a scheduler round trip, and the number ends, which is the property it is here for.
pub(crate) const LOCK_ATTEMPTS: u32 = 1 << 14;

/// A person's act, the ceremony and the default a pair comes into being with wait for the
/// lock; every other write takes the one attempt that is not a wait. `Files::lock` takes
/// this process's writer before the lock file; a layer that chooses here takes it after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Locking {
    Bounded,
    Try,
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

pub(crate) fn path_in(dir: &Path, peer: &PeerId, name: &str) -> PathBuf {
    dir.join(format!("{}.{name}", hex::encode(peer.as_bytes())))
}

pub(crate) fn lock_in(dir: &Path, peer: &PeerId) -> PathBuf {
    path_in(dir, peer, LOCK)
}

pub(crate) fn shared_lock_in(dir: &Path) -> PathBuf {
    dir.join(LOCK)
}

/// Cuts a file back to `offset` after a torn tail, refusing one that shrank past it.
pub(crate) fn cut_torn_tail(file: &File, offset: u64, what: &str) -> io::Result<()> {
    let len = file.metadata()?.len();
    if len < offset {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{what} shrank while it was open"),
        ));
    }
    if len > offset {
        file.set_len(offset)?;
    }
    Ok(())
}

/// The eight bytes before `at`, or zeros when `at` is under eight; a file ending before `at` is
/// an error.
pub(crate) fn boundary(file: &mut File, at: u64) -> io::Result<[u8; 8]> {
    let mut bytes = [0u8; 8];
    if at >= 8 {
        file.seek(SeekFrom::Start(at - 8))?;
        file.read_exact(&mut bytes)?;
    }
    Ok(bytes)
}

pub(crate) fn last_eight(bytes: &[u8]) -> [u8; 8] {
    bytes[bytes.len() - 8..]
        .try_into()
        .expect("a record or snapshot is at least eight bytes")
}

/// Whether `path` carries durable content: an absent or empty file and a file holding only a valid
/// empty header (`empty_header`, with `header_len` zero when the format has none) are not state.
pub(crate) fn file_state(
    path: &Path,
    header_len: usize,
    empty_header: &impl Fn(&[u8]) -> bool,
) -> io::Result<bool> {
    let len = match fs::metadata(path) {
        Ok(metadata) => metadata.len(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    if len == 0 {
        return Ok(false);
    }
    if header_len == 0 || len != header_len as u64 {
        return Ok(true);
    }
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    let mut bytes = vec![0u8; header_len];
    file.read_exact(&mut bytes)?;
    Ok(!empty_header(&bytes))
}

/// Counts peer-named `extension` files under `dir` that carry content; see [`file_state`].
pub(crate) fn state_in(
    dir: &Path,
    extension: &str,
    header_len: usize,
    empty_header: impl Fn(&[u8]) -> bool,
) -> io::Result<usize> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
    };
    let mut count = 0;
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let path = entry.path();
        if peer_in(&path, extension).is_none() {
            continue;
        }
        if file_state(&path, header_len, &empty_header)? {
            count += 1;
        }
    }
    Ok(count)
}

/// The peer named by `path` when it has `extension` and a hex peer stem.
fn peer_in(path: &Path, extension: &str) -> Option<PeerId> {
    if path.extension().is_none_or(|found| found != extension) {
        return None;
    }
    let stem = path.file_stem()?.to_string_lossy();
    PeerId::from_hex(&stem)
}

/// Whether `path` exists, reporting an unreadable parent instead of treating it as absent.
fn exists(path: &Path) -> Result<bool, Fault> {
    path.try_exists().map_err(|source| Fault::Io {
        path: path.to_owned(),
        source,
    })
}

fn lock_file(path: &Path) -> Result<File, Fault> {
    private::open_or_create_private(path).map_err(|error| mapped(error, path))
}

fn mapped(error: PrivateFileError, path: &Path) -> Fault {
    match error {
        PrivateFileError::Io(source) => Fault::Io {
            path: path.to_owned(),
            source,
        },
        PrivateFileError::Insecure(reason) => Fault::Insecure {
            path: path.to_owned(),
            reason,
        },
    }
}
