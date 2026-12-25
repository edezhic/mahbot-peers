//! The sink this crate ships; its public contract is on [`crate::peer::Directory`].

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use aws_lc_rs::digest::{Context, SHA256};

use crate::durable;
use crate::hex;
use crate::identity::Fingerprint;
use crate::identity::access::Insecurity;
use crate::peer::transfer::{
    Digest, Held, MAX_RUNNING_TRANSFERS, MAX_TRANSFER_BYTES, Settled, Sink, Stored, TRANSFER_CHUNK,
    TransferName, TransferOutcome,
};
use crate::private;
use crate::retry::{Retry, io_retry};

pub const UNFINISHED_DIR: &str = ".unfinished";

/// Enough that a peer repeating a file it just sent is answered already complete.
pub const MAX_PUBLISHED_NAMES: usize = 1024;

/// The place's global default across all peers: one tebibyte, enough for one peer's 1024
/// maximum-size transfers.
pub const MAX_UNFINISHED_BYTES: u64 = 1 << 40;

const _: () = assert!(
    MAX_UNFINISHED_BYTES >= MAX_TRANSFER_BYTES * MAX_RUNNING_TRANSFERS as u64,
    "the unfinished place cannot hold the transfers this machine may run at once"
);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unfinished {
    /// Keep it, so a later offer of that name with the same digest resumes from where it stopped;
    /// an offer of different content discards the stale partial and starts from zero.
    Keep,
    /// Remove it, so the next offer starts from zero; opening the sink sweeps dead partials and
    /// leaves a live instance's alone, and one it cannot lock or open is left too rather than
    /// taken on trust. The default.
    #[default]
    Remove,
}

#[derive(Debug)]
#[non_exhaustive]
pub enum SinkError {
    Io { path: PathBuf, source: io::Error },
    Insecure { path: PathBuf, reason: Insecurity },
}

impl fmt::Display for SinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(
                    f,
                    "the directory {} could not be used: {source}",
                    path.display()
                )
            }
            Self::Insecure { path, reason } => {
                write!(
                    f,
                    "the directory {} cannot receive files: {reason}",
                    path.display()
                )?;
                match reason.remedy(path) {
                    Some(command) => write!(f, "; {command}"),
                    None => Ok(()),
                }
            }
        }
    }
}

impl std::error::Error for SinkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Insecure { .. } => None,
        }
    }
}

#[derive(Clone, Copy)]
struct PublishedFile {
    digest: Digest,
    length: u64,
}

/// Names published in this process, oldest first so the bound drops the oldest.
#[derive(Default)]
struct Published {
    known: VecDeque<((Fingerprint, TransferName), PublishedFile)>,
    /// Whether this process published anything at all; a restart resets it.
    ever: bool,
}

impl Published {
    fn get(&self, peer: &Fingerprint, name: &TransferName) -> Option<PublishedFile> {
        self.known
            .iter()
            .find(|((each, called), _)| each == peer && called == name)
            .map(|(_, file)| *file)
    }

    fn forget(&mut self, peer: &Fingerprint, name: &TransferName) {
        self.known
            .retain(|((each, called), _)| each != peer || called != name);
    }

    fn named(&self, name: &TransferName) -> bool {
        self.known.iter().any(|((_, called), _)| called == name)
    }

    fn remember(&mut self, peer: &Fingerprint, name: &TransferName, file: PublishedFile) {
        self.forget(peer, name);
        self.known.push_back(((*peer, name.clone()), file));
        self.ever = true;
        if self.known.len() > MAX_PUBLISHED_NAMES {
            self.known.pop_front();
        }
    }
}

type PartialHandles = BTreeMap<(Fingerprint, TransferName), (PathBuf, Arc<File>)>;

/// The one place a transfer's name becomes a path; nothing but a bare name gets here.
/// A receive is assembled in `<dir>/.unfinished/` as `<key>.<digest>`, `key` being the SHA-256 of
/// the peer's key and the name, so two peers offering one name never interleave and a restart can
/// tell what it may resume. The partial is locked while this sink receives into it, so opening a
/// sink over the same directory never sweeps a live instance's partial; a partial that cannot be
/// locked (a filesystem without advisory locking) cannot be proven dead and is left in place, and
/// receiving still works there. A partial held toward another digest is discarded on an offer of
/// different content, so a stale partial never blocks that name, while one toward the offered
/// digest still resumes.
/// Publishing is a hard link that never replaces: FAT32 and exFAT cannot receive at all. The
/// partial is flushed before the link and the directory after it; a link whose directory flush
/// fails is removed rather than reported in place.
pub struct Directory {
    dir: PathBuf,
    unfinished_dir: PathBuf,
    policy: Unfinished,
    published: Mutex<Published>,
    writing: Mutex<PartialHandles>,
}

impl fmt::Debug for Directory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Directory")
            .field("dir", &self.dir)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl Directory {
    /// Creates one level only, private; a missing parent is refused rather than created.
    /// The path is resolved once here, so a later change of the working directory cannot move
    /// where files land. [`SinkError`] when the directory cannot be created or read, when another
    /// account can read or write it, when it is a link, or when it is not a directory.
    pub fn open(dir: &Path, policy: Unfinished) -> Result<Self, SinkError> {
        private::create_private_dir(dir).map_err(|error| sink_error(dir, error))?;
        let dir = fs::canonicalize(dir).map_err(|source| SinkError::Io {
            path: dir.to_owned(),
            source,
        })?;
        let unfinished_dir = dir.join(UNFINISHED_DIR);
        private::create_private_dir(&unfinished_dir)
            .map_err(|error| sink_error(&unfinished_dir, error))?;
        if policy == Unfinished::Remove {
            sweep(&unfinished_dir).map_err(|source| SinkError::Io {
                path: unfinished_dir.clone(),
                source,
            })?;
        }
        Ok(Self {
            dir,
            unfinished_dir,
            policy,
            published: Mutex::new(Published::default()),
            writing: Mutex::new(BTreeMap::new()),
        })
    }

    fn path_of(&self, name: Bare<'_>) -> PathBuf {
        self.dir.join(name.transfer().as_str())
    }

    fn partial_path(&self, peer: &Fingerprint, name: &TransferName, toward: &Digest) -> PathBuf {
        self.unfinished_dir
            .join(format!("{}.{toward}", key(peer, name)))
    }

    /// The digest is in the file's name, so the key alone finds the partial — what lets a restart
    /// resume instead of conflict. The total rides the same walk: the bound is on what it adds.
    /// With `toward`, a dead partial for `name` held toward another digest is discarded on the
    /// way, so a stale partial never blocks a fresh offer; one a live instance holds stays and is
    /// answered as a conflict.
    fn place_of(
        &self,
        peer: &Fingerprint,
        name: &TransferName,
        toward: Option<&Digest>,
    ) -> Option<Place> {
        let key = key(peer, name);
        let mut partial: Option<(PathBuf, Digest, u64)> = None;
        let mut bytes = 0u64;
        for entry in fs::read_dir(&self.unfinished_dir).ok()?.flatten() {
            let path = entry.path();
            let Some(length) = file_length(&path) else {
                continue;
            };
            let digest = partial_digest(&key, &entry.file_name());
            if let (Some(toward), Some(digest)) = (toward, digest)
                && digest != *toward
            {
                self.release_path(&path);
                if discard_if_dead(&path).unwrap_or(false) {
                    continue;
                }
            }
            bytes = bytes.saturating_add(length);
            let Some(digest) = digest else {
                continue;
            };
            // The first by name, so the answer does not depend on the directory's order.
            if partial.as_ref().is_none_or(|(each, _, _)| path < *each) {
                partial = Some((path, digest, length));
            }
        }
        Some(Place { partial, bytes })
    }

    fn partial(&self, peer: &Fingerprint, name: &TransferName) -> Option<(PathBuf, Digest, u64)> {
        self.place_of(peer, name, None)?.partial
    }

    /// A hard link fails when the target exists, so the final name appears only once the whole file
    /// is there. A [`Unfinished::Keep`] sink keeps the partial, so a later offer can publish it.
    /// `file` is this sink's locked handle on `partial`, so the partial cannot be swept under it.
    fn put_in_place(
        &self,
        peer: &Fingerprint,
        name: Bare<'_>,
        partial: &Path,
        file: &File,
        digest: Digest,
    ) -> bool {
        let Some(length) = file.metadata().ok().map(|metadata| metadata.len()) else {
            return false;
        };
        // Durable before the name appears.
        if file.sync_all().is_err() {
            if self.policy == Unfinished::Remove {
                let _ = fs::remove_file(partial);
            }
            return false;
        }
        let target = self.path_of(name);
        let mut published = fs::hard_link(partial, &target).is_ok();
        if published && durable::sync_parent(&target).is_err() {
            // The link landed but could not be made durable: take it back rather than report a
            // file in place that a power loss can remove, and leave the partial for a later offer.
            let _ = fs::remove_file(&target);
            let _ = durable::sync_parent(&target);
            published = false;
        }
        if published || self.policy == Unfinished::Remove {
            let _ = fs::remove_file(partial);
        }
        if published {
            self.published()
                .remember(peer, name.transfer(), PublishedFile { digest, length });
        }
        published
    }

    fn published(&self) -> MutexGuard<'_, Published> {
        self.published
            .lock()
            .expect("a sink's published names are not poisoned")
    }

    fn writing(&self) -> MutexGuard<'_, PartialHandles> {
        self.writing
            .lock()
            .expect("a sink's partial handles are not poisoned")
    }

    /// Drops this sink's handle on `name`'s partial, releasing its lock so another instance's
    /// sweep can take it.
    fn release_name(&self, peer: &Fingerprint, name: &TransferName) {
        self.writing().remove(&(*peer, name.clone()));
    }

    /// Drops this sink's handle on the partial at `path`, releasing its lock.
    fn release_path(&self, path: &Path) {
        self.writing().retain(|_, (held, _)| held.as_path() != path);
    }

    /// The locked handle on `path`: reused from this sink's map, or taken now; `None` when another
    /// live instance holds the partial or it cannot be opened.
    fn take_partial(
        &self,
        peer: &Fingerprint,
        name: &TransferName,
        path: &Path,
    ) -> Option<Arc<File>> {
        if let Some((held, file)) = self.writing().remove(&(*peer, name.clone()))
            && held == path
        {
            return Some(file);
        }
        let file = private::open_or_create_private(path).ok()?;
        if lock_partial(&file) == PartialLock::Live {
            return None;
        }
        Some(Arc::new(file))
    }

    /// A name moved, deleted or replaced is forgotten here, so both questions heal alike.
    fn published_file(&self, peer: &Fingerprint, name: Bare<'_>) -> Option<PublishedFile> {
        let mut published = self.published();
        let known = published.get(peer, name.transfer())?;
        if file_length(&self.path_of(name)) == Some(known.length) {
            return Some(known);
        }
        published.forget(peer, name.transfer());
        None
    }
}

const NOTHING: Held = Held {
    bytes: 0,
    toward: None,
    taken: false,
    full: false,
};

impl Sink for Directory {
    fn held(&self, peer: &Fingerprint, name: &TransferName, length: u64, toward: &Digest) -> Held {
        let Some(name) = bare(name) else {
            return NOTHING;
        };
        if let Some(known) = self.published_file(peer, name) {
            return Held {
                bytes: known.length,
                toward: Some(known.digest),
                ..NOTHING
            };
        }
        if fs::symlink_metadata(self.path_of(name)).is_ok() {
            let published = self.published();
            // Never published here: only a sink that published and forgot it accepts the offer.
            return if published.ever && !published.named(name.transfer()) {
                NOTHING
            } else {
                Held {
                    taken: true,
                    ..NOTHING
                }
            };
        }
        let Some(place) = self.place_of(peer, name.transfer(), Some(toward)) else {
            return NOTHING;
        };
        // A full place is still reported with what the name holds: conflict is answered first.
        let already = place.partial.as_ref().map_or(0, |(_, _, held)| *held);
        let full =
            place.bytes.saturating_sub(already).saturating_add(length) > MAX_UNFINISHED_BYTES;
        match place.partial {
            Some((_, toward, held)) => Held {
                bytes: held,
                toward: Some(toward),
                full,
                ..NOTHING
            },
            None if full => Held {
                full: true,
                ..NOTHING
            },
            None => NOTHING,
        }
    }

    fn write(
        &self,
        peer: &Fingerprint,
        name: &TransferName,
        toward: &Digest,
        offset: u64,
        bytes: &[u8],
    ) -> Stored {
        let Some(name) = bare(name) else {
            return Stored::Failed;
        };
        // From the handle, not the path: a partial discarded between check and open would land at
        // offset 0 of a fresh file. The handle stays locked while this sink receives into the
        // partial, so another instance opening the same directory leaves it alone.
        let path = self.partial_path(peer, name.transfer(), toward);
        let Some(file) = self.take_partial(peer, name.transfer(), &path) else {
            return Stored::Failed;
        };
        self.writing()
            .insert((*peer, name.transfer().clone()), (path, Arc::clone(&file)));
        if file.metadata().map(|metadata| metadata.len()).ok() != Some(offset) {
            return Stored::Failed;
        }
        let mut writer = &*file;
        match writer.write_all(bytes) {
            Ok(()) => Stored::Accepted,
            Err(_) => Stored::Failed,
        }
    }

    fn assembled(&self, peer: &Fingerprint, name: &TransferName) -> Option<Digest> {
        let name = bare(name)?;
        if let Some(known) = self.published_file(peer, name) {
            return Some(known.digest);
        }
        let (path, toward, _) = self.partial(peer, name.transfer())?;
        // Keep the partial locked through the digest and the publish, so an open-time sweep cannot
        // take it between the two.
        let file = self.take_partial(peer, name.transfer(), &path)?;
        let digest = digest_of(&file)?;
        if digest != toward {
            // Never publishable, so discarded rather than a conflict forever; the digest is still
            // answered, which makes it a mismatch and not a store failure.
            let _ = fs::remove_file(&path);
            return Some(digest);
        }
        // The one path a full file a crash left takes: such an offer is answered already complete.
        self.put_in_place(peer, name, &path, &file, digest)
            .then_some(digest)
    }

    fn ended(&self, peer: &Fingerprint, name: &TransferName, outcome: TransferOutcome) -> Settled {
        self.release_name(peer, name);
        // `assembled` carried out both verdicts; bytes are left only for a transfer with none.
        if outcome == TransferOutcome::Unfinished
            && self.policy == Unfinished::Remove
            && let Some((path, _, _)) = self.partial(peer, name)
        {
            let _ = discard_if_dead(&path);
        }
        Settled::Done
    }
}

#[derive(Clone, Copy)]
struct Bare<'a>(&'a TransferName);

impl<'a> Bare<'a> {
    fn transfer(self) -> &'a TransferName {
        self.0
    }
}

struct Place {
    partial: Option<(PathBuf, Digest, u64)>,
    bytes: u64,
}

/// Adds what a filesystem adds to [`TransferName`]'s rule: the place's own name, a trailing dot or
/// space, Windows' refused characters and device names — the same verdict on every target.
fn bare(name: &TransferName) -> Option<Bare<'_>> {
    let text = name.as_str();
    // In any case: a case-insensitive filesystem would let `.UNFINISHED` be both. A trailing dot
    // also covers `.` and `..`.
    if text.eq_ignore_ascii_case(UNFINISHED_DIR) || text.ends_with('.') || text.ends_with(' ') {
        return None;
    }
    if text
        .chars()
        .any(|letter| matches!(letter, '<' | '>' | '"' | '|' | '?' | '*'))
    {
        return None;
    }
    // Trimmed, so a space before the extension does not hide the device: `CON .txt` is refused.
    let stem = text
        .split_once('.')
        .map_or(text, |(stem, _)| stem)
        .trim_end_matches(' ');
    if DEVICE_NAMES
        .iter()
        .any(|device| stem.eq_ignore_ascii_case(device))
    {
        return None;
    }
    Some(Bare(name))
}

const DEVICE_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$", "COM1", "COM2", "COM3", "COM4",
    "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7",
    "LPT8", "LPT9", "COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³",
];

fn key(peer: &Fingerprint, name: &TransferName) -> String {
    let mut context = Context::new(&SHA256);
    context.update(peer.as_bytes());
    context.update(name.as_str().as_bytes());
    hex::encode(context.finish().as_ref())
}

/// The digest of a `<key>.<digest>` partial name, when the entry belongs to `key`.
fn partial_digest(key: &str, file_name: &OsStr) -> Option<Digest> {
    let (each, digest) = file_name.to_str()?.split_once('.')?;
    if each != key {
        return None;
    }
    Digest::from_slice(&hex::decode(digest)?)
}

fn file_length(path: &Path) -> Option<u64> {
    fs::symlink_metadata(path)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .map(|metadata| metadata.len())
}

fn digest_of(file: &File) -> Option<Digest> {
    let mut reader = file;
    reader.seek(io::SeekFrom::Start(0)).ok()?;
    let mut context = Context::new(&SHA256);
    let mut buffer = vec![0u8; TRANSFER_CHUNK];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => context.update(&buffer[..count]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    Digest::from_slice(context.finish().as_ref())
}

/// Remove a partial unless another live instance holds its lock or the platform cannot lock it —
/// a partial that cannot be proven dead is left in place, and an entry that cannot be opened is
/// left the same way. `Ok(false)` reports it left, and one already gone counts as removed.
fn discard_if_dead(path: &Path) -> io::Result<bool> {
    let file = match OpenOptions::new().read(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(_) => return Ok(false),
    };
    if lock_partial(&file) != PartialLock::Held {
        return Ok(false);
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PartialLock {
    /// This handle holds the exclusive lock.
    Held,
    /// Another live instance holds it.
    Live,
    /// The platform cannot lock this file, so nothing is proven either way.
    Unavailable,
}

/// Takes the exclusive lock on a partial. Only [`PartialLock::Live`] stops a caller: receiving
/// proceeds unlocked where locking is unavailable, while a discard leaves the partial in place.
fn lock_partial(file: &File) -> PartialLock {
    match file.try_lock() {
        Ok(()) => PartialLock::Held,
        Err(TryLockError::WouldBlock) => PartialLock::Live,
        Err(TryLockError::Error(_)) => PartialLock::Unavailable,
    }
}

/// Only files are removed: a directory a product put in the place is left alone, and a partial a
/// live instance is receiving into (its lock is held) or that cannot be proven dead is skipped.
fn sweep(dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.is_dir() {
            continue;
        }
        if metadata.is_file() {
            discard_if_dead(&path)?;
        } else {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

fn sink_error(path: &Path, error: private::PrivateFileError) -> SinkError {
    match error {
        private::PrivateFileError::Io(source) => SinkError::Io {
            path: path.to_owned(),
            source,
        },
        private::PrivateFileError::Insecure(reason) => SinkError::Insecure {
            path: path.to_owned(),
            reason,
        },
    }
}

impl SinkError {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::Io { source, .. } => io_retry(source),
            Self::Insecure { reason, .. } => reason.retry(),
        }
    }

    /// A destination a person chose is a person's to repair; an I/O fault a person can repair —
    /// permission, a read-only filesystem, a full disk, a path of the wrong kind — is too, while a
    /// busy or temporary one is not.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Io { source, .. } => matches!(io_retry(source), Retry::Never),
            Self::Insecure { reason, .. } => reason.person_can_help(),
        }
    }
}
