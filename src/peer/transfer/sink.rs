//! The sink this crate ships; its public contract is on [`crate::peer::Directory`].

use std::collections::VecDeque;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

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
    /// Keep it, so a later offer of that name with the same digest resumes from where it stopped.
    Keep,
    /// Remove it, so the next offer starts from zero. The default.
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

/// The one place a transfer's name becomes a path; nothing but a bare name gets here.
/// A receive is assembled in `<dir>/.unfinished/` as `<key>.<digest>`, `key` being the SHA-256 of
/// the peer's key and the name, so two peers offering one name never interleave and a restart can
/// tell what it may resume.
/// Publishing is a hard link that never replaces: FAT32 and exFAT cannot receive at all. The
/// partial is flushed before the link and the directory after it; a link whose directory flush
/// fails is removed rather than reported in place.
pub struct Directory {
    dir: PathBuf,
    unfinished_dir: PathBuf,
    policy: Unfinished,
    published: Mutex<Published>,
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
    fn place_of(&self, peer: &Fingerprint, name: &TransferName) -> Option<Place> {
        let key = key(peer, name);
        let mut partial: Option<(PathBuf, Digest, u64)> = None;
        let mut bytes = 0u64;
        for entry in fs::read_dir(&self.unfinished_dir).ok()?.flatten() {
            let path = entry.path();
            let Some(length) = file_length(&path) else {
                continue;
            };
            bytes = bytes.saturating_add(length);
            let text = entry.file_name();
            let Some(text) = text.to_str() else {
                continue;
            };
            let Some((each, digest)) = text.split_once('.') else {
                continue;
            };
            if each != key {
                continue;
            }
            let Some(digest) = hex::decode(digest).and_then(|bytes| Digest::from_slice(&bytes))
            else {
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
        self.place_of(peer, name)?.partial
    }

    /// A hard link fails when the target exists, so the final name appears only once the whole file
    /// is there. A [`Unfinished::Keep`] sink keeps the partial, so a later offer can publish it.
    fn put_in_place(
        &self,
        peer: &Fingerprint,
        name: Bare<'_>,
        partial: &Path,
        digest: Digest,
    ) -> bool {
        let Some(length) = file_length(partial) else {
            return false;
        };
        // Durable before the name appears; write-opened, as a read-only handle cannot flush.
        if OpenOptions::new()
            .write(true)
            .open(partial)
            .and_then(|file| file.sync_all())
            .is_err()
        {
            if self.policy == Unfinished::Remove {
                discard(partial);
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
            discard(partial);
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
    fn held(&self, peer: &Fingerprint, name: &TransferName, length: u64) -> Held {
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
        let Some(place) = self.place_of(peer, name.transfer()) else {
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
        // offset 0 of a fresh file.
        let Ok(mut file) =
            private::open_or_create_private(&self.partial_path(peer, name.transfer(), toward))
        else {
            return Stored::Failed;
        };
        if file.metadata().map(|metadata| metadata.len()).ok() != Some(offset) {
            return Stored::Failed;
        }
        match file.write_all(bytes) {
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
        let digest = digest_of(&path)?;
        if digest != toward {
            // Never publishable, so discarded rather than a conflict forever; the digest is still
            // answered, which makes it a mismatch and not a store failure.
            discard(&path);
            return Some(digest);
        }
        // The one path a full file a crash left takes: such an offer is answered already complete.
        self.put_in_place(peer, name, &path, digest)
            .then_some(digest)
    }

    fn ended(&self, peer: &Fingerprint, name: &TransferName, outcome: TransferOutcome) -> Settled {
        // `assembled` carried out both verdicts; bytes are left only for a transfer with none.
        if outcome == TransferOutcome::Unfinished
            && self.policy == Unfinished::Remove
            && let Some((path, _, _)) = self.partial(peer, name)
        {
            discard(&path);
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

fn file_length(path: &Path) -> Option<u64> {
    fs::symlink_metadata(path)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .map(|metadata| metadata.len())
}

fn digest_of(path: &Path) -> Option<Digest> {
    let mut file = File::open(path).ok()?;
    let mut context = Context::new(&SHA256);
    let mut buffer = vec![0u8; TRANSFER_CHUNK];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => context.update(&buffer[..count]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    Digest::from_slice(context.finish().as_ref())
}

/// Remove a partial; one already gone counts as removed and a removal that fails is ignored,
/// leaving the partial in place. Such a leftover is reported as held: a later offer for the same
/// digest resumes it, one for a different digest is answered as a conflict, and it counts toward
/// [`MAX_UNFINISHED_BYTES`] until removed.
fn discard(path: &Path) {
    let _ = fs::remove_file(path);
}

/// Only files are removed: a directory a product put in the place is left alone.
fn sweep(dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if !fs::symlink_metadata(&path)?.file_type().is_dir() {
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
    /// A destination a person chose is a person's to repair; an I/O fault at it is the moment's.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Io { .. } => false,
            Self::Insecure { reason, .. } => reason.person_can_help(),
        }
    }
}
