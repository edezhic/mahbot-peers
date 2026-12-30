//! The durable records a machine keeps and the storage implementations a host may supply.
//!
//! A record is a short printable key the library builds and an opaque byte value whose format the
//! library owns. [`Storage`] is synchronous, shared (`Send + Sync`) and offers four operations:
//! read, write, delete and prefix list, plus a default `exclusive` guard for an operation that
//! reads, decides and writes and a default `findings` for non-fatal startup reports. A write is
//! atomic for its record and returns only once the value is durable; a failed write never leaves a
//! value the library may trust as its own. Delete is durable and idempotent. Listing returns the
//! complete set of keys present under the prefix, in no guaranteed order; the library encodes its
//! own ordering in the keys and values. A value never exceeds [`MAX_RECORD_VALUE_BYTES`], the
//! 10 MiB peer-record ceiling; a host store must accept values up to that bound and refuse a
//! larger write before it is written, and the library's readers treat a stored value above it as
//! damage.
//!
//! A host supplies its own implementation to keep the same records in its own database.
//! [`FileStorage`] is the library's file-backed implementation: it owns the root directory's
//! ownership and permission checks, its temporary files and their sweep at open, its root lock
//! (for writes, removals and an operation's exclusive section), and the refusal of a root left by
//! the old journal layout. One storage belongs to one running machine at a time; the library
//! takes no lifetime lock over a host-supplied storage or over a file-backed root, while it holds
//! its own per-peer locks and the storage's exclusive section around storage calls. A record value
//! can hold the machine's identity secrets and the product's message references, and the library
//! does not encrypt it. [`StorageError`] and [`StorageFinding`] carry the store's classification
//! and a stable identity by which repeated sightings merge.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, TryLockError};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::ThreadId;

use zeroize::Zeroizing;

use crate::durable;
use crate::hex;
use crate::identity::access::{
    self, Cause, DirectoryKind, Insecurity, ResolvedDirectory, RootRefusal,
};
use crate::peer::keys;
use crate::peer::record::MAX_RECORD_BYTES;
use crate::private::{self, PrivateFileError, Staging, SweepFailure};
use crate::retry::{Retry, io_retry};

/// The largest bound any durable record may reach: the 10 MiB peer-record ceiling
/// (`MAX_RECORD_BYTES`). The library's own records stay smaller in practice — the identity is
/// about 5 KiB, a queued message reference at most 1 KiB plus its header, and the fullest id
/// bucket about 1.5 MiB.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the 10 MiB record ceiling fits a 32-bit usize"
)]
pub const MAX_RECORD_VALUE_BYTES: usize = MAX_RECORD_BYTES as usize;

/// The longest key [`FileStorage`] maps to a file name; every key the library builds fits.
const MAX_KEY_BYTES: usize = 120;

const _: () = assert!(
    keys::LONGEST_KEY_BYTES <= MAX_KEY_BYTES,
    "every library record key fits the file-backed store's key bound"
);

/// The one failure a host storage reports: the store could not complete the operation. A host
/// classifies its own failures with [`StorageError::classified`] or [`StorageError::identified`]:
/// whether trying again may pass it ([`Retry::Now`], [`Retry::After`], [`Retry::Later`] or
/// [`Retry::Never`]) and whether a person's act can mend it. A busy or locked backend picks a
/// retry that may pass (`Retry::Now`, `Retry::After(wait)` or `Retry::Later`) with
/// `person_can_help(false)`; a full disk or a forbidden path picks `Retry::Never` with
/// `person_can_help(true)`; a damaged host backend is a store failure the host owns, with whatever
/// retry the host knows and `person_can_help(false)`, because repairing it is not a person's
/// repair of durable state (a library record whose bytes do not parse is damage a person repairs
/// by deleting that record). An unclassified failure from [`StorageError::new`] keeps today's
/// default — retryable now, not a person's repair. The file-backed store classifies its own
/// directory and record-file conditions from the condition it met, so the same condition reports
/// the same retry and person-can-help answer on every surface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageError {
    detail: String,
    /// The failure's source identity for deduplication; a host store's own error text is the only
    /// identity it can give, while the file-backed store names the directory condition it hit and
    /// a host store may name its own. `None` means the detail itself is the identity.
    identity: Option<String>,
    retry: Retry,
    person_can_help: bool,
}

impl StorageError {
    /// An unclassified failure: retryable now, and not a person's act mends it.
    #[must_use]
    pub fn new(detail: impl Into<String>) -> Self {
        Self::classified(detail, Retry::Now, false)
    }

    /// A failure whose detail is its own source identity, with the classification the store knows:
    /// `retry` says whether trying again may pass it, and `person_can_help` whether a person's act
    /// can mend it.
    #[must_use]
    pub fn classified(detail: impl Into<String>, retry: Retry, person_can_help: bool) -> Self {
        Self {
            detail: detail.into(),
            identity: None,
            retry,
            person_can_help,
        }
    }

    /// A classified failure whose repeated sightings merge by `identity` rather than by its detail
    /// wording. The identity is the host's own choice and stays the same for the same backend
    /// condition across paths and, when the host wants it to, restarts; merging never crosses from
    /// a peer's trouble to machine trouble.
    #[must_use]
    pub fn identified(
        identity: impl Into<String>,
        detail: impl Into<String>,
        retry: Retry,
        person_can_help: bool,
    ) -> Self {
        let detail = detail.into();
        let identity = identity.into();
        Self {
            identity: (identity != detail).then_some(identity),
            detail,
            retry,
            person_can_help,
        }
    }

    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }

    /// The failure's source identity: the stable identity it was given, or its detail when it has
    /// none. Repeated sightings sharing an identity merge on a trouble surface.
    #[must_use]
    pub fn identity(&self) -> &str {
        self.identity.as_deref().unwrap_or(&self.detail)
    }

    /// Whether trying again later with nobody changing anything may pass it; an unclassified
    /// store failure is retryable now.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        self.retry
    }

    /// Whether a person's act mends it; an unclassified store failure is the host's or the
    /// machine's, not a person's repair of durable state.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        self.person_can_help
    }
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for StorageError {}

/// An exclusive storage section held around one store-level read-decide-write sequence (a
/// high-level verb may run several such sequences; state listings run outside any section).
/// Dropping the guard ends the section, and the guard may be dropped on a different thread from
/// the one that took it. The section excludes other acquirers of the same storage — another
/// process on the same root, another caller — not the library's own calls: the library performs
/// reads, writes, deletes and lists while the guard is alive, and those calls must not be blocked
/// by it. The section is not a transaction: it carries no commit or rollback outcome, and each
/// write is durable when it returns rather than when the guard is dropped. The default storage
/// has no section; a file-backed storage holds its root lock so a self-update overlap cannot
/// interleave two operations. A host storage with its own section builds one with
/// [`StorageGuard::held`]; a storage with none uses [`StorageGuard::none`].
#[must_use]
pub struct StorageGuard {
    guard: Option<Box<dyn Send + Sync>>,
}

impl StorageGuard {
    /// A guard that holds no section: what a storage needing no operation lock returns.
    pub const fn none() -> Self {
        Self { guard: None }
    }

    /// A guard holding `guard`'s section until it is dropped; a host storage returns one from
    /// [`Storage::exclusive`] when its reads, decisions and writes need to stand alone. The guard
    /// is `'static` and may be dropped on a different thread from the one that took it.
    pub fn held(guard: Box<dyn Send + Sync>) -> Self {
        Self { guard: Some(guard) }
    }
}

impl fmt::Debug for StorageGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageGuard")
            .field("held", &self.guard.is_some())
            .finish()
    }
}

/// A non-fatal finding from opening a storage — a temporary a file-backed store could not sweep, a
/// file where it keeps records that is not one — reported through the machine's trouble surface.
/// Like [`StorageError`], a finding carries the store's classification and a stable identity:
/// [`StorageFinding::new`] keeps the unclassified default (never retry, a person can help), while
/// [`StorageFinding::classified`] and [`StorageFinding::identified`] state what the store knows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageFinding {
    detail: String,
    identity: Option<String>,
    retry: Retry,
    person_can_help: bool,
}

impl StorageFinding {
    /// An unclassified finding: no retry to wait out, and a person repairs it on the machine they
    /// run.
    #[must_use]
    pub fn new(detail: impl Into<String>) -> Self {
        Self::classified(detail, Retry::Never, true)
    }

    /// A finding whose detail is its own source identity, with the classification the store
    /// knows: `retry` says whether trying again may pass it, and `person_can_help` whether a
    /// person's act can mend it.
    #[must_use]
    pub fn classified(detail: impl Into<String>, retry: Retry, person_can_help: bool) -> Self {
        Self {
            detail: detail.into(),
            identity: None,
            retry,
            person_can_help,
        }
    }

    /// A classified finding whose repeated sightings merge by `identity` rather than by its detail
    /// wording. The identity is the host's own choice and stays the same for the same backend
    /// condition across paths and, when the host wants it to, restarts.
    #[must_use]
    pub fn identified(
        identity: impl Into<String>,
        detail: impl Into<String>,
        retry: Retry,
        person_can_help: bool,
    ) -> Self {
        let detail = detail.into();
        let identity = identity.into();
        Self {
            identity: (identity != detail).then_some(identity),
            detail,
            retry,
            person_can_help,
        }
    }

    /// The finding's source identity: the stable identity it was given, or its detail when it has
    /// none.
    #[must_use]
    pub fn identity(&self) -> &str {
        self.identity.as_deref().unwrap_or(&self.detail)
    }

    #[must_use]
    pub const fn retry(&self) -> Retry {
        self.retry
    }

    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        self.person_can_help
    }

    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for StorageFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

/// The durable records of one machine. Implementations are shared and synchronous (`Send + Sync`).
///
/// Every call runs inline on whatever thread is doing the library's work at that moment — the
/// thread that called a public verb, a task the host's runtime spawned, or its polling thread —
/// may be called concurrently from several threads, and may arrive while the library holds its own
/// locks, including from a path where the library is dropping its state. A host worker serving
/// the storage (and the clock) must serialize the calls, outlive the library's teardown and never
/// re-enter the machine; a host whose database is async and single-threaded gives it its own
/// thread or runtime and blocks the callback until that worker answers, because a callback must
/// never wait on the same single-threaded runtime that drives the machine. The callback must not
/// block the runtime that drives the machine; blocking on the host's own worker thread is the
/// documented pattern.
///
/// The storage handed to the library holds only the library's records: a product keeps its other
/// data in its own tables and never exposes it through this trait. Normally a listing returns
/// only the keys the library wrote, but keys it did not write (leftovers, damaged or unknown
/// keys) may be present in the store and are returned too, and the library reports them as
/// unknown-key trouble.
///
/// The value of a record is opaque to the host: its format belongs to the library. Keys are short
/// printable ASCII the library builds; the host may namespace or table them as it chooses. A value
/// never exceeds [`MAX_RECORD_VALUE_BYTES`]. A host store must accept values up to that bound and
/// refuse a larger write before it is written, and the library's readers treat a stored value
/// above it as damage. No cross-record transaction is promised: each write is atomic for its own
/// record only.
pub trait Storage: Send + Sync {
    /// The last written value for `key`, or `None` when no record is there.
    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError>;

    /// Write `key` atomically; returns only once the value is durable. After a failed write the
    /// library has no value it may trust as its own, and never treats the write as a success.
    fn write(&self, key: &str, value: &[u8]) -> Result<(), StorageError>;

    /// Delete `key` durably; deleting an absent key succeeds.
    fn delete(&self, key: &str) -> Result<(), StorageError>;

    /// Every key present in the store whose name starts with `prefix`, in no guaranteed order and
    /// with no paging. Keys the library did not write are returned too and reported as unknown-key
    /// trouble. A machine state read lists the whole store (empty prefix) and each record family
    /// on every call; a per-peer state read lists that peer's families; record validation reads
    /// bounded round-robin slices of the records rather than reading every record on each state
    /// read.
    fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError>;

    /// Opens the storage's exclusive section, a mutual-exclusion claim around one store-level
    /// read-decide-write sequence (a high-level verb may run several; state listings run outside
    /// any section). Dropping the guard ends it; the guard is `'static` and may be dropped on a
    /// different thread from the one that took it. The section excludes other acquirers of the
    /// same storage — another process on the same root, another caller — and not the library's
    /// own calls: the library calls `read`, `write`, `delete` and `list` while the guard is alive,
    /// and those calls must not be blocked by the section. A store that hands every call to one
    /// worker thread treats them as re-entrant calls inside the section rather than blocking the
    /// worker; calls from other library threads during the section are the host's to serialize or
    /// reject as it sees fit, but must not deadlock. The section is not a transaction: it carries
    /// no commit or rollback outcome, and the host must not defer or buffer writes until the
    /// guard is dropped — each write is durable when it returns. The default is a no-op guard,
    /// because one storage belongs to one running machine at a time and needs no cross-process
    /// exclusion; the file-backed store holds its root lock so two processes overlapping on one
    /// root cannot interleave their operations.
    fn exclusive(&self) -> Result<StorageGuard, StorageError> {
        Ok(StorageGuard::none())
    }

    /// Non-fatal findings from the storage as it stands, such as a file-backed store's leftovers it
    /// could not sweep or files that are not records; each carries the store's classification and
    /// stable identity like a [`StorageError`]. A product-backed store leaves this empty. The
    /// library asks when the machine projects its state.
    fn findings(&self) -> Vec<StorageFinding> {
        Vec::new()
    }
}

/// Why a configured directory — the temporary directory or the attachments directory — was refused
/// at open; nothing was created or minted when one of these is returned.
#[derive(Debug)]
#[non_exhaustive]
pub enum DirectoryError {
    /// The directory does not exist or is not a directory; the crate never creates it.
    Missing { path: PathBuf },
    /// Judged like the storage root, and refused for the same reason.
    Refused(RootRefusal),
    /// The directory or its filesystem identity could not be read.
    Io { path: PathBuf, source: io::Error },
}

impl DirectoryError {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::Missing { .. } => Retry::Never,
            Self::Refused(refusal) => refusal.retry(),
            Self::Io { source, .. } => io_retry(source),
        }
    }

    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Missing { .. } => false,
            Self::Refused(refusal) => refusal.person_can_help(),
            Self::Io { source, .. } => matches!(io_retry(source), Retry::Never),
        }
    }

    /// Write the refusal naming the configured directory as `label`.
    pub(crate) fn fmt_named(&self, f: &mut fmt::Formatter<'_>, label: &str) -> fmt::Result {
        match self {
            Self::Missing { path } => write!(
                f,
                "{}: the {label} does not exist or is not a directory; it is never created",
                path.display()
            ),
            Self::Refused(refusal) => fmt::Display::fmt(refusal, f),
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
        }
    }
}

impl fmt::Display for DirectoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.fmt_named(f, "configured directory")
    }
}

impl std::error::Error for DirectoryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Why a file-backed storage was refused at open; no record directory or identity is created when
/// one of these returns.
#[derive(Debug)]
#[non_exhaustive]
pub enum FileStorageError {
    /// The root does not exist or is not a directory; it is never created.
    RootMissing {
        path: PathBuf,
    },
    /// The root or the directory that holds it is reachable by another account.
    Root(RootRefusal),
    Io {
        path: PathBuf,
        source: io::Error,
    },
    /// A directory the store creates or a file it stages gives another account access.
    Insecure {
        path: PathBuf,
        reason: Insecurity,
    },
    TempDir(DirectoryError),
    /// One rename could not publish a finished write from the temporary directory to the storage
    /// root.
    TempDirDifferentFilesystem {
        root: PathBuf,
        temporary: PathBuf,
    },
    /// The root still holds records of the old journal layout; they are not read and not migrated.
    /// `found` names what is there; the repair is deleting it.
    OldLayout {
        root: PathBuf,
        found: Vec<String>,
    },
}

impl FileStorageError {
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::RootMissing { .. }
            | Self::TempDirDifferentFilesystem { .. }
            | Self::OldLayout { .. } => Retry::Never,
            Self::Root(refusal) => refusal.retry(),
            Self::Io { source, .. } => io_retry(source),
            Self::Insecure { reason, .. } => reason.retry(),
            Self::TempDir(error) => error.retry(),
        }
    }

    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::RootMissing { .. } | Self::TempDirDifferentFilesystem { .. } => false,
            Self::Root(refusal) => refusal.person_can_help(),
            Self::Io { source, .. } => matches!(io_retry(source), Retry::Never),
            Self::Insecure { reason, .. } => reason.person_can_help(),
            Self::TempDir(error) => error.person_can_help(),
            Self::OldLayout { .. } => true,
        }
    }
}

impl fmt::Display for FileStorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootMissing { path } => write!(
                f,
                "{}: the storage root does not exist or is not a directory; it is never created",
                path.display()
            ),
            Self::Root(refusal) => refusal.fmt(f),
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Insecure { path, reason } => reason.write_finding(f, path),
            Self::TempDir(error) => error.fmt_named(f, "temporary directory"),
            Self::TempDirDifferentFilesystem { root, temporary } => write!(
                f,
                "the temporary directory {} is on a different filesystem from the storage root \
                 {}; a finished write could not be published there by one rename",
                temporary.display(),
                root.display()
            ),
            Self::OldLayout { root, found } => {
                write!(
                    f,
                    "{} still holds records of the old file layout — {}; this build does not read \
                     or migrate them, and no identity was minted over them. Delete the old \
                     records to start fresh",
                    root.display(),
                    found.join(", ")
                )
            }
        }
    }
}

impl std::error::Error for FileStorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::TempDir(error) => Some(error),
            _ => None,
        }
    }
}

pub(crate) fn resolve_configured_directory(
    path: &Path,
    kind: DirectoryKind,
) -> Result<PathBuf, DirectoryError> {
    match access::resolve_judged(path, kind) {
        Ok(ResolvedDirectory::Directory(resolved)) => Ok(resolved),
        Ok(ResolvedDirectory::Missing) => Err(DirectoryError::Missing {
            path: path.to_owned(),
        }),
        Ok(ResolvedDirectory::Refused(refusal)) => Err(DirectoryError::Refused(refusal)),
        Err(source) => Err(DirectoryError::Io {
            path: path.to_owned(),
            source,
        }),
    }
}

/// The filename extension of a record file under `records/`.
const RECORD_EXTENSION: &str = "record";

/// The prefix of a temporary record file staged beside its destination or in the temp directory.
const TEMP_PREFIX: &str = ".record.";

/// The root lock a write, removal, exclusive section and opening sweep hold.
const LOCK: &str = "lock";

/// The library's file-backed storage: one file per record under `<root>/records/`, named by the
/// hex of the record's key, with temporaries staged beside the file or in the configured temporary
/// directory and published by one rename. The root is judged and resolved once at open; ownership
/// and permission checks stay inside this module, and the path helpers below name what a backup or
/// repair of a root copies or deletes without opening anything. A fresh empty root is left
/// untouched until the first record is written; an existing records directory or leftover
/// temporary makes the store validate and sweep the root at open, while files that are neither
/// records nor temporaries are reported as findings and left in place.
#[derive(Clone)]
pub struct FileStorage {
    inner: Arc<Inner>,
}

struct Inner {
    root: PathBuf,
    dir: PathBuf,
    staging: Staging,
    lock: PathBuf,
    section: Arc<RootLock>,
    /// Whether the records directory was present at open or created by a write; a directory that
    /// was never there is an empty store, while one that vanished after it existed is an error.
    had_dir: AtomicBool,
    /// Leftovers the opening sweep could not remove or scan, kept with their cause and dropped
    /// from findings once the path is gone or its directory is readable again.
    sweep_failures: Mutex<Vec<SweepFailure>>,
}

impl fmt::Debug for FileStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileStorage")
            .field("root", &self.inner.root)
            .finish_non_exhaustive()
    }
}

impl FileStorage {
    /// Open a root that already exists, staging temporaries beside their destinations. The root is
    /// resolved and judged once, a root left by the old journal layout is refused, and leftover
    /// temporaries are swept under the root lock; a leftover that cannot be swept is reported
    /// through [`Storage::findings`]. A fresh empty root is left untouched until the first record is
    /// written, so an open refused later leaves no directory or lock file behind.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, FileStorageError> {
        Self::open_inner(root.into(), None)
    }

    /// As [`FileStorage::open`], staging temporaries in `temp_dir` when one is configured. The
    /// directory must already exist, is judged like the root, and must be on the same filesystem as
    /// the root, because a finished write is published there by one rename.
    pub fn open_with_temp_dir(
        root: impl Into<PathBuf>,
        temp_dir: impl Into<PathBuf>,
    ) -> Result<Self, FileStorageError> {
        Self::open_inner(root.into(), Some(temp_dir.into()))
    }

    fn open_inner(root: PathBuf, temp_dir: Option<PathBuf>) -> Result<Self, FileStorageError> {
        let resolved = match access::resolve_judged(&root, DirectoryKind::StorageRoot) {
            Ok(ResolvedDirectory::Directory(resolved)) => resolved,
            Ok(ResolvedDirectory::Missing) => {
                return Err(FileStorageError::RootMissing { path: root });
            }
            Ok(ResolvedDirectory::Refused(refusal)) => {
                return Err(FileStorageError::Root(refusal));
            }
            Err(source) => return Err(FileStorageError::Io { path: root, source }),
        };
        let temp = match temp_dir {
            None => None,
            Some(path) => {
                let temp = resolve_configured_directory(&path, DirectoryKind::Temporary)
                    .map_err(FileStorageError::TempDir)?;
                match durable::same_filesystem(&resolved, &temp) {
                    Ok(true) => {}
                    Ok(false) => {
                        return Err(FileStorageError::TempDirDifferentFilesystem {
                            root: resolved.clone(),
                            temporary: temp,
                        });
                    }
                    Err(source) => {
                        return Err(FileStorageError::TempDir(DirectoryError::Io {
                            path: temp,
                            source,
                        }));
                    }
                }
                Some(temp)
            }
        };
        let found = old_layout_found(&resolved).map_err(|source| FileStorageError::Io {
            path: resolved.clone(),
            source,
        })?;
        if !found.is_empty() {
            return Err(FileStorageError::OldLayout {
                root: resolved.clone(),
                found,
            });
        }
        let dir = records_dir(&resolved);
        let dir_present = match fs::symlink_metadata(&dir) {
            Ok(metadata) => {
                let file_type = metadata.file_type();
                if file_type.is_symlink() {
                    return Err(FileStorageError::Insecure {
                        path: dir,
                        reason: Insecurity::of(&Cause::Link),
                    });
                }
                if !file_type.is_dir() {
                    return Err(FileStorageError::Insecure {
                        path: dir,
                        reason: Insecurity::of(&Cause::NotDirectory),
                    });
                }
                true
            }
            Err(source) if source.kind() == io::ErrorKind::NotFound => false,
            Err(source) => return Err(FileStorageError::Io { path: dir, source }),
        };
        if dir_present {
            private::create_private_dir(&dir).map_err(|error| file_error(&dir, error))?;
        }
        let staging = match temp {
            Some(temp) => Staging::in_dir(&resolved, temp),
            None => Staging::sibling(),
        };
        // The opening lock is checked before any directory is created, so a refused open leaves no
        // directory behind; a root with neither records nor leftovers creates nothing at all, and
        // inert leftovers such as an `audit.log` are not records or temporaries.
        let lock = lock_file(&resolved);
        let section = Arc::new(RootLock::new(lock.clone()));
        let has_temps = !staging.present_temps(&dir, TEMP_PREFIX).is_empty();
        let wants_section = dir_present || has_temps;
        let held = match section.try_lock(wants_section) {
            Ok(TrySection::Acquired(guard)) => Some(guard),
            Ok(TrySection::Busy | TrySection::Absent) => None,
            Err(error) => return Err(file_error(&lock, error)),
        };
        let mut sweep_failures = Vec::new();
        if wants_section && held.is_some() {
            // Leftovers from an interrupted write are swept now; anything that cannot be swept
            // stays with its cause and is reported by `findings` while it remains.
            sweep_failures = staging.sweep_temps(&dir, TEMP_PREFIX);
        }
        drop(held);
        Ok(Self {
            inner: Arc::new(Inner {
                root: resolved,
                dir,
                staging,
                lock,
                section,
                had_dir: AtomicBool::new(dir_present),
                sweep_failures: Mutex::new(sweep_failures),
            }),
        })
    }

    /// The directory under `root` holding the file-backed store's records.
    #[must_use]
    pub fn records_dir(root: &Path) -> PathBuf {
        records_dir(root)
    }

    /// The file holding `key`'s record under `root`, built without opening or creating anything.
    #[must_use]
    pub fn record_file(root: &Path, key: &str) -> PathBuf {
        record_file(root, key)
    }

    /// The key a record file holds, when its name is a record's; built without opening anything.
    #[must_use]
    pub fn record_key(file: &Path) -> Option<String> {
        record_key(file)
    }

    /// The root lock file a write, removal or operation section holds; built without opening anything.
    #[must_use]
    pub fn lock_file(root: &Path) -> PathBuf {
        lock_file(root)
    }

    /// The file holding the identity's record under `root`; built without opening anything.
    #[must_use]
    pub fn identity_file(root: &Path) -> PathBuf {
        record_file(root, keys::IDENTITY)
    }

    /// A records directory that is missing after it existed or cannot be read, in the one wording
    /// shared with findings; a directory that was never there is not an error.
    fn directory_error(&self) -> Option<StorageError> {
        match fs::read_dir(&self.inner.dir) {
            Ok(_) => None,
            Err(source)
                if source.kind() == io::ErrorKind::NotFound
                    && !self.inner.had_dir.load(Ordering::SeqCst) =>
            {
                None
            }
            Err(source) => Some(directory_storage_error(&self.inner.dir, &source)),
        }
    }
}

impl Storage for FileStorage {
    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        check_key(key)?;
        let path = record_file(&self.inner.root, key);
        let file = match private::open_private(&path) {
            Ok(Some(file)) => file,
            Ok(None) => {
                if !self.inner.dir.is_dir() && self.inner.had_dir.load(Ordering::SeqCst) {
                    return Err(directory_gone_error(&self.inner.dir));
                }
                return Ok(None);
            }
            Err(error) => {
                if matches!(error, PrivateFileError::Io(_))
                    && let Some(directory) = self.directory_error()
                {
                    return Err(directory);
                }
                return Err(private_error(&path, error));
            }
        };
        let mut bytes = Zeroizing::new(Vec::new());
        file.take(MAX_RECORD_VALUE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|source| io_error(&path, &source))?;
        if bytes.len() > MAX_RECORD_VALUE_BYTES {
            return Err(StorageError::new(format!(
                "{}: the record exceeds {MAX_RECORD_VALUE_BYTES} bytes",
                path.display()
            )));
        }
        Ok(Some(std::mem::take(&mut *bytes)))
    }

    fn write(&self, key: &str, value: &[u8]) -> Result<(), StorageError> {
        check_key(key)?;
        if value.len() > MAX_RECORD_VALUE_BYTES {
            return Err(StorageError::new(format!(
                "the record for `{key}` is {} bytes, more than {MAX_RECORD_VALUE_BYTES}",
                value.len()
            )));
        }
        let path = record_file(&self.inner.root, key);
        let _held = self
            .inner
            .section
            .lock()
            .map_err(|error| private_error(&self.inner.lock, error))?;
        if self.inner.dir.is_dir() {
            self.inner.had_dir.store(true, Ordering::SeqCst);
        } else if self.inner.had_dir.load(Ordering::SeqCst) {
            return Err(self
                .directory_error()
                .unwrap_or_else(|| directory_gone_error(&self.inner.dir)));
        } else {
            private::create_private_dir(&self.inner.dir)
                .map_err(|error| directory_path_error(&self.inner.dir, error))?;
            self.inner.had_dir.store(true, Ordering::SeqCst);
        }
        self.inner
            .staging
            .replace_private(&path, TEMP_PREFIX, value)
            .map_err(|error| {
                if matches!(error, PrivateFileError::Io(_))
                    && let Some(directory) = self.directory_error()
                {
                    return directory;
                }
                private_error(&path, error)
            })
    }

    fn delete(&self, key: &str) -> Result<(), StorageError> {
        check_key(key)?;
        if !self.inner.dir.is_dir() {
            if let Some(error) = self.directory_error() {
                return Err(error);
            }
            return Ok(());
        }
        let path = record_file(&self.inner.root, key);
        let _held = self
            .inner
            .section
            .lock()
            .map_err(|error| private_error(&self.inner.lock, error))?;
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if let Some(directory) = self.directory_error() {
                    return Err(directory);
                }
            }
            Err(source) => {
                if let Some(directory) = self.directory_error() {
                    return Err(directory);
                }
                return Err(io_error(&path, &source));
            }
        }
        durable::sync_parent(&path).map_err(|source| {
            self.directory_error()
                .unwrap_or_else(|| io_error(&path, &source))
        })
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
        let entries = match fs::read_dir(&self.inner.dir) {
            Ok(entries) => entries,
            Err(source)
                if source.kind() == io::ErrorKind::NotFound
                    && !self.inner.had_dir.load(Ordering::SeqCst) =>
            {
                return Ok(Vec::new());
            }
            Err(source) => return Err(directory_storage_error(&self.inner.dir, &source)),
        };
        let mut keys = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(source) if source.kind() == io::ErrorKind::NotFound => continue,
                Err(source) => {
                    return Err(directory_storage_error(&self.inner.dir, &source));
                }
            };
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(source) if source.kind() == io::ErrorKind::NotFound => continue,
                Err(source) => {
                    return Err(directory_storage_error(&self.inner.dir, &source));
                }
            };
            if !file_type.is_file() {
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Some(key) = key_of_name(name) else {
                continue;
            };
            if key.starts_with(prefix) {
                keys.push(key);
            }
        }
        keys.sort_unstable();
        Ok(keys)
    }

    fn exclusive(&self) -> Result<StorageGuard, StorageError> {
        let guard = self
            .inner
            .section
            .lock()
            .map_err(|error| private_error(&self.inner.lock, error))?;
        Ok(StorageGuard::held(Box::new(guard)))
    }

    fn findings(&self) -> Vec<StorageFinding> {
        let mut findings = Vec::new();
        // The opening sweep's failures keep their cause and clear once their path is gone or its
        // directory reads again; the configured temporary directory is not re-scanned here.
        let mut sweep_paths = BTreeSet::new();
        {
            let mut failures = self
                .inner
                .sweep_failures
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            failures.retain(|failure| {
                let path = failure.path();
                if sweep_failure_stands(path) {
                    sweep_paths.insert(path.to_path_buf());
                    true
                } else {
                    false
                }
            });
            for failure in failures.iter() {
                findings.push(sweep_finding(failure));
            }
        }
        let entries = match fs::read_dir(&self.inner.dir) {
            Ok(entries) => Some(entries),
            Err(source)
                if !self.inner.had_dir.load(Ordering::SeqCst)
                    && source.kind() == io::ErrorKind::NotFound =>
            {
                None
            }
            Err(source) => {
                if !sweep_paths.contains(&self.inner.dir) {
                    findings.push(unreadable_directory(&self.inner.dir, &source));
                }
                None
            }
        };
        let Some(entries) = entries else {
            findings.sort_by(|left, right| {
                left.detail
                    .cmp(&right.detail)
                    .then_with(|| left.identity().cmp(right.identity()))
            });
            findings.dedup();
            return findings;
        };
        // Hold a free root lock while scanning: a writer that holds it may be staging a live
        // temporary that is not a leftover. `try_lock(false)` creates nothing; an absent lock file
        // cannot prove no writer is starting, so it is treated as busy.
        let mut held: Option<SectionGuard> = None;
        let lock_free = match self.inner.section.try_lock(false) {
            Ok(TrySection::Acquired(guard)) => {
                held = Some(guard);
                true
            }
            Ok(TrySection::Absent | TrySection::Busy) => false,
            Err(error) => {
                findings.push(private_finding(&self.inner.lock, error));
                false
            }
        };
        findings.extend(record_findings(
            entries,
            &self.inner.dir,
            &self.inner.staging,
            lock_free,
            &sweep_paths,
        ));
        drop(held);
        findings.sort_by(|left, right| {
            left.detail
                .cmp(&right.detail)
                .then_with(|| left.identity().cmp(right.identity()))
        });
        findings.dedup();
        findings
    }
}

/// Findings for the entries of `records/`: non-regular paths, files that are not records, and
/// leftover temporaries while the root lock is free. An entry or path that vanished during the
/// read is skipped.
fn record_findings(
    entries: impl IntoIterator<Item = io::Result<fs::DirEntry>>,
    dir: &Path,
    staging: &Staging,
    lock_free: bool,
    sweep_paths: &BTreeSet<PathBuf>,
) -> Vec<StorageFinding> {
    let mut findings = Vec::new();
    let mut unknown = BTreeSet::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(source) if source.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => {
                if !sweep_paths.contains(dir) {
                    findings.push(unreadable_directory(dir, &source));
                }
                continue;
            }
        };
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(source) if source.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => {
                if !sweep_paths.contains(dir) {
                    findings.push(unreadable_directory(dir, &source));
                }
                continue;
            }
        };
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            if file_type.is_file() {
                if path_present(&path) {
                    unknown.insert(path);
                }
            } else if path_present(&path) {
                findings.push(not_record_finding(&path, file_type));
            }
            continue;
        };
        if !file_type.is_file() {
            // A directory or link standing where a record, temporary or other file would be is
            // not what the store reads; reported with its repair.
            if path_present(&path) {
                findings.push(not_record_finding(&path, file_type));
            }
            continue;
        }
        let temp_named = name
            .strip_prefix(TEMP_PREFIX)
            .is_some_and(|tail| staging.matches_temp_tail(dir, dir, tail));
        if temp_named {
            // A live writer holds the root lock this instant; a temporary it stages is not a
            // leftover to report. A leftover the opening sweep already reports keeps its cause.
            if lock_free && !sweep_paths.contains(&path) && path_present(&path) {
                findings.push(StorageFinding::new(format!(
                    "the leftover temporary file {} is left from an interrupted write; delete it",
                    path.display()
                )));
            }
            continue;
        }
        if key_of_name(name).is_some() {
            continue;
        }
        if path_present(&path) {
            unknown.insert(path);
        }
    }
    for path in unknown {
        findings.push(StorageFinding::new(format!(
            "{} is not a record of the file-backed store; delete it",
            path.display()
        )));
    }
    findings
}

/// Whether a sweep failure still applies: a leftover path still present, or a directory scan
/// failure whose directory still cannot be read. A vanished path or a readable directory clears it.
fn sweep_failure_stands(path: &Path) -> bool {
    if path.is_dir() {
        return match fs::read_dir(path) {
            Ok(_) => false,
            Err(source) => source.kind() != io::ErrorKind::NotFound,
        };
    }
    path_present(path)
}

/// Whether `path` is still in the directory, without following a symbolic link.
fn path_present(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(source) => source.kind() != io::ErrorKind::NotFound,
    }
}

/// The source identity one records directory's failure carries on every operation and finding, so
/// the same directory condition is one failure however it was met.
fn directory_identity(dir: &Path) -> String {
    format!("directory:{}", dir.display())
}

/// One records-directory condition: its wording and the classification its I/O error gives.
fn directory_failure(dir: &Path, source: &io::Error) -> (String, Retry, bool) {
    let retry = io_retry(source);
    (
        directory_unreadable(dir, source),
        retry,
        retry == Retry::Never,
    )
}

/// A records-directory failure on an operation or an exclusive section; it carries the same
/// identity and classification as the finding for that condition.
fn directory_storage_error(dir: &Path, source: &io::Error) -> StorageError {
    let (detail, retry, person_can_help) = directory_failure(dir, source);
    StorageError::identified(directory_identity(dir), detail, retry, person_can_help)
}

/// A records-directory path condition from an operation: an I/O error keeps the directory's shared
/// identity and classification, and any other condition carries the directory identity too.
fn directory_path_error(dir: &Path, error: PrivateFileError) -> StorageError {
    match error {
        PrivateFileError::Io(source) => directory_storage_error(dir, &source),
        PrivateFileError::Insecure(reason) => StorageError::identified(
            directory_identity(dir),
            reason.finding_text(dir),
            reason.retry(),
            reason.person_can_help(),
        ),
    }
}

/// A records directory that existed and is gone now: the missing-directory condition of the
/// absent record, which a retry may pass when the directory comes back.
fn directory_gone_error(dir: &Path) -> StorageError {
    directory_storage_error(dir, &io::Error::from(io::ErrorKind::NotFound))
}

/// The one wording for a records directory that is gone.
fn directory_gone(dir: &Path) -> String {
    format!("the records directory {} is gone", dir.display())
}

/// The one wording for a records directory that could not be read; a directory the store had and
/// that is missing now reads as gone.
fn directory_unreadable(dir: &Path, source: &io::Error) -> String {
    if source.kind() == io::ErrorKind::NotFound {
        directory_gone(dir)
    } else {
        format!(
            "the records directory {} could not be read: {source}",
            dir.display()
        )
    }
}

/// A records directory that could not be read, in the same identity and classification its
/// operations carry.
fn unreadable_directory(dir: &Path, source: &io::Error) -> StorageFinding {
    let (detail, retry, person_can_help) = directory_failure(dir, source);
    StorageFinding::identified(directory_identity(dir), detail, retry, person_can_help)
}

/// A retained sweep failure as a finding: a directory scan failure carries the directory's own
/// identity so it is the same failure as the live read and listing failures of that directory.
fn sweep_finding(failure: &SweepFailure) -> StorageFinding {
    let detail = failure.to_string();
    if failure.is_scan() {
        StorageFinding::identified(
            directory_identity(failure.path()),
            detail,
            failure.retry(),
            failure.person_can_help(),
        )
    } else {
        StorageFinding::classified(detail, failure.retry(), failure.person_can_help())
    }
}

/// A link, directory or other non-regular path where the file-backed store keeps files: reported
/// with its repair rather than silently skipped.
fn not_record_finding(path: &Path, file_type: fs::FileType) -> StorageFinding {
    let cause = if file_type.is_symlink() {
        Cause::Link
    } else {
        Cause::NotRegularFile
    };
    let reason = Insecurity::of(&cause);
    StorageFinding::classified(
        reason.finding_text(path),
        reason.retry(),
        reason.person_can_help(),
    )
}

fn records_dir(root: &Path) -> PathBuf {
    root.join("records")
}

fn record_file(root: &Path, key: &str) -> PathBuf {
    records_dir(root).join(format!(
        "{}.{RECORD_EXTENSION}",
        hex::encode(key.as_bytes())
    ))
}

fn record_key(file: &Path) -> Option<String> {
    let name = file.file_name()?.to_str()?;
    key_of_name(name)
}

fn lock_file(root: &Path) -> PathBuf {
    root.join(LOCK)
}

fn valid_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= MAX_KEY_BYTES && key.bytes().all(|byte| byte.is_ascii_graphic())
}

fn check_key(key: &str) -> Result<(), StorageError> {
    if !valid_key(key) {
        return Err(StorageError::new(format!(
            "`{key}` is not a record key: short printable ASCII text"
        )));
    }
    Ok(())
}

fn key_of_name(name: &str) -> Option<String> {
    let (stem, extension) = name.rsplit_once('.')?;
    if extension != RECORD_EXTENSION || !stem.is_ascii() {
        return None;
    }
    let key = String::from_utf8(hex::decode(stem)?).ok()?;
    valid_key(&key).then_some(key)
}

/// One file condition's wording and the classification its I/O error gives.
fn io_detail(path: &Path, source: &io::Error) -> (String, Retry, bool) {
    let retry = io_retry(source);
    (
        format!("{}: {source}", path.display()),
        retry,
        retry == Retry::Never,
    )
}

/// An I/O failure on one record path, classified as its finding would be.
fn io_error(path: &Path, source: &io::Error) -> StorageError {
    let (detail, retry, person_can_help) = io_detail(path, source);
    StorageError::classified(detail, retry, person_can_help)
}

fn private_detail(path: &Path, error: PrivateFileError) -> (String, Retry, bool) {
    match error {
        PrivateFileError::Io(source) => io_detail(path, &source),
        PrivateFileError::Insecure(reason) => (
            reason.finding_text(path),
            reason.retry(),
            reason.person_can_help(),
        ),
    }
}

fn private_error(path: &Path, error: PrivateFileError) -> StorageError {
    let (detail, retry, person_can_help) = private_detail(path, error);
    StorageError::classified(detail, retry, person_can_help)
}

fn private_finding(path: &Path, error: PrivateFileError) -> StorageFinding {
    let (detail, retry, person_can_help) = private_detail(path, error);
    StorageFinding::classified(detail, retry, person_can_help)
}

fn file_error(path: &Path, error: PrivateFileError) -> FileStorageError {
    match error {
        PrivateFileError::Insecure(reason) => FileStorageError::Insecure {
            path: path.to_owned(),
            reason,
        },
        PrivateFileError::Io(source) => FileStorageError::Io {
            path: path.to_owned(),
            source,
        },
    }
}

/// The old layout's items that still carry state: an old identity key or old-format records in
/// the old directories. Empty old directories, lock markers and leftover temporaries stay inert.
fn old_layout_found(root: &Path) -> io::Result<Vec<String>> {
    let mut found = Vec::new();
    let key = root.join(crate::identity::keyfile::FILE_NAME);
    if key.try_exists()? {
        found.push(crate::identity::keyfile::FILE_NAME.to_owned());
    }
    for (dir, extension, what) in [
        ("peers", "record", "peer record file"),
        ("messages", "messages", "message queue file"),
        ("actions", "actions", "action memory file"),
    ] {
        let path = root.join(dir);
        if !path.is_dir() {
            continue;
        }
        let mut count = 0usize;
        for entry in fs::read_dir(&path)? {
            let path = entry?.path();
            if !path.is_file() {
                continue;
            }
            if path.extension().is_none_or(|ext| ext != extension) {
                continue;
            }
            count += 1;
        }
        if count > 0 {
            found.push(format!("{count} {what}(s) under {}", path.display()));
        }
    }
    Ok(found)
}

/// The root lock a write, removal and one library operation hold, and the opening sweep tries;
/// the lock file is created in place, a holder releases it when the guard drops, and the same
/// thread re-enters without locking again. Waiting threads sleep on a condition variable; another
/// process holding the file lock is waited for by one acquiring thread while this process's others
/// sleep on the same condition, and `try_lock` never waits on either.
struct RootLock {
    path: PathBuf,
    state: Mutex<RootLockState>,
    ready: Condvar,
}

struct RootLockState {
    owner: Option<ThreadId>,
    depth: usize,
    file: Option<File>,
    acquiring: bool,
}

enum TrySection {
    Acquired(SectionGuard),
    Busy,
    Absent,
}

struct SectionGuard {
    lock: Arc<RootLock>,
}

impl RootLock {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            state: Mutex::new(RootLockState {
                owner: None,
                depth: 0,
                file: None,
                acquiring: false,
            }),
            ready: Condvar::new(),
        }
    }

    /// Wait for the root lock: a second writer's publish is waited for, not a retry policy.
    fn lock(self: &Arc<Self>) -> Result<SectionGuard, PrivateFileError> {
        let me = std::thread::current().id();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(owner) = state.owner {
                if owner == me {
                    state.depth += 1;
                    return Ok(SectionGuard {
                        lock: Arc::clone(self),
                    });
                }
                state = self
                    .ready
                    .wait(state)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                continue;
            }
            if state.acquiring {
                state = self
                    .ready
                    .wait(state)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                continue;
            }
            state.acquiring = true;
            drop(state);
            let acquired = (|| {
                let file = private::open_or_create_private(&self.path)?;
                file.lock().map_err(PrivateFileError::Io)?;
                Ok(file)
            })();
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.acquiring = false;
            match acquired {
                Ok(file) => {
                    state.owner = Some(me);
                    state.depth = 1;
                    state.file = Some(file);
                    drop(state);
                    self.ready.notify_all();
                    return Ok(SectionGuard {
                        lock: Arc::clone(self),
                    });
                }
                Err(error) => {
                    drop(state);
                    self.ready.notify_all();
                    return Err(error);
                }
            }
        }
    }

    /// Take the root lock only when it is free: the opening sweep removes nothing while a live
    /// writer holds it. `create` makes the lock file when absent; otherwise an absent file is
    /// reported and nothing is created. A section another thread is acquiring or another process
    /// holds answers `Busy` at once, never waiting.
    fn try_lock(self: &Arc<Self>, create: bool) -> Result<TrySection, PrivateFileError> {
        let me = std::thread::current().id();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.acquiring {
            return Ok(TrySection::Busy);
        }
        if let Some(owner) = state.owner {
            if owner == me {
                state.depth += 1;
                return Ok(TrySection::Acquired(SectionGuard {
                    lock: Arc::clone(self),
                }));
            }
            return Ok(TrySection::Busy);
        }
        let file = if create {
            private::open_or_create_private(&self.path)?
        } else {
            match private::open_private(&self.path)? {
                Some(file) => file,
                None => return Ok(TrySection::Absent),
            }
        };
        match file.try_lock() {
            Ok(()) => {
                state.owner = Some(me);
                state.depth = 1;
                state.file = Some(file);
                Ok(TrySection::Acquired(SectionGuard {
                    lock: Arc::clone(self),
                }))
            }
            Err(TryLockError::WouldBlock) => Ok(TrySection::Busy),
            Err(TryLockError::Error(source)) => Err(PrivateFileError::Io(source)),
        }
    }
}

impl Drop for SectionGuard {
    fn drop(&mut self) {
        let mut state = self
            .lock
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.depth -= 1;
        if state.depth == 0 && state.owner.is_some() {
            if let Some(file) = state.file.take() {
                let _ = file.unlock();
            }
            state.owner = None;
            drop(state);
            self.lock.ready.notify_all();
        }
    }
}
