//! The sink this crate ships. Its contract is on [`crate::peer::Directory`], which is the public name.

use std::collections::VecDeque;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use aws_lc_rs::digest::{Context, SHA256};

use crate::hex;
use crate::identity::Fingerprint;
use crate::identity::access::Insecurity;
use crate::peer::transfer::{
    Digest, Held, MAX_RUNNING_TRANSFERS, MAX_TRANSFER_BYTES, Settled, Sink, Stored, TRANSFER_CHUNK,
    TransferName, TransferOutcome,
};
use crate::private;

/// The name of the directory an unfinished file lives in, inside the product's directory.
pub const UNFINISHED_DIR: &str = ".unfinished";

/// How many published names the sink remembers: enough that a peer repeating a file it just sent
/// is answered already complete, and bounded like every other memory this crate keeps.
pub const MAX_PUBLISHED_NAMES: usize = 64;

/// The most bytes the unfinished place may hold: four gibibytes.
///
/// [`Unfinished::Keep`] has no other bound, so this is the one that keeps a peer — or a product
/// that keeps everything — from filling the disk with partials. It is the total of the files in
/// the place, whoever's transfer each one is, and it is checked when an offer arrives: a file that
/// would take the place past it is answered
/// [`TransferLimit::Unfinished`](super::TransferLimit::Unfinished) before a byte moves, and the
/// sender is told the same class. A person clears the place; nothing already kept is evicted to
/// make room, because a partial is another transfer's bytes and this sink does not throw work away
/// behind the product's back.
pub const MAX_UNFINISHED_BYTES: u64 = 4 * 1024 * 1024 * 1024;

// The bound must never make an allowed transfer impossible: the place has to hold every transfer
// this machine may run at once, each at the largest size a transfer may carry. A bound below that
// would refuse an offer the transfer layer itself allows, which is a machine that cannot receive.
const _: () = assert!(
    MAX_UNFINISHED_BYTES >= MAX_TRANSFER_BYTES * MAX_RUNNING_TRANSFERS as u64,
    "the unfinished place cannot hold the transfers this machine may run at once"
);

/// What a [`crate::peer::Directory`] sink does with a file whose transfer ended before a verdict.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unfinished {
    /// Keep it, so a later offer of that name with the same digest resumes from where it stopped.
    ///
    /// A name the receiving person stopped is answered `stopped` for the existing hold before it
    /// can be resumed, and one offered with a different digest is a conflict: those bytes are the
    /// product's to remove from the unfinished place. The place is bounded at
    /// [`MAX_UNFINISHED_BYTES`], counted over every file in it: an offer that would take it past
    /// the bound is refused at the offer and a person clears the place, and nothing already kept
    /// is evicted to make room.
    Keep,
    /// Remove it, so the next offer starts from zero. The default.
    #[default]
    Remove,
}

/// Why a [`crate::peer::Directory`] sink could not be built.
#[derive(Debug)]
#[non_exhaustive]
pub enum SinkError {
    /// The directory could not be created, read or checked.
    Io {
        /// The directory that failed.
        path: PathBuf,
        /// The operating system's refusal.
        source: io::Error,
    },
    /// The directory another account can read or write, or is a link.
    Insecure {
        /// The directory that was refused.
        path: PathBuf,
        /// The rule's reason, in the words `identity::access` states.
        reason: Insecurity,
    },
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

/// What one published name holds.
#[derive(Clone, Copy)]
struct PublishedFile {
    digest: Digest,
    length: u64,
}

/// The names this sink published in this process, oldest first so the bound drops the oldest.
struct Published {
    known: VecDeque<((Fingerprint, TransferName), PublishedFile)>,
    /// Whether this process published anything at all, which a restart resets.
    ever: bool,
}

impl Published {
    fn new() -> Self {
        Self {
            known: VecDeque::new(),
            ever: false,
        }
    }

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

    /// Whether any peer's published name under `name` is still remembered.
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

/// A sink that writes received files into one directory the product names.
///
/// # What it does
///
/// [`crate::peer::Directory`] writes a received file into the directory it was built over, under the name the
/// sending peer sent, and never over a file that is already there. It is the only place in this
/// crate where a transfer's name becomes a path, and it accepts nothing but a bare name: it starts
/// from the crate-wide rule — [`TransferName::new`] has already refused a path separator, a drive
/// designator, a NUL and every other control character, and the names `.` and `..` — and adds what
/// a filesystem adds on top of it. The result is one path component that every target platform
/// could hold, so the same name is accepted or refused everywhere. Nothing a peer sends can create
/// a file outside the directory, and a name that is not a bare name is refused when the sink is
/// first asked to write, before a byte reaches the directory.
///
/// # The unfinished place
///
/// A file being received is not written under its final name: it is assembled in
/// `<dir>/.unfinished/`, a directory of its own, so an incomplete file never looks complete. Each
/// transfer writes its own unfinished file, named `<key>.<digest>`, where `key` is the SHA-256 of
/// the peer's key and the transfer's name, and `<digest>` is the digest the bytes are being
/// assembled toward. Two peers offering one name therefore never interleave into one file, and a
/// restart can tell what a crash left behind and what it was for. `UNFINISHED_DIR` is that
/// place's name, and the sink refuses it as a final name: it costs exactly one legal name.
///
/// # Keep or remove
///
/// [`Unfinished`] is the product's one choice about an unfinished file, and [`Unfinished::Keep`]
/// states what keeping costs. [`Unfinished::Remove`], the default, sweeps what a crash left when
/// the sink is built and drops a transfer that ended before a verdict: the next offer of that name
/// starts from zero. A transfer whose digest did not match is discarded under both choices, so no
/// name is left permanently unusable.
///
/// A keeping sink's place is bounded at [`MAX_UNFINISHED_BYTES`], counted over the files it holds:
/// an offer whose file would take it past the bound is answered
/// [`TransferLimit::Unfinished`](super::TransferLimit::Unfinished) before a byte moves, and a
/// person clears the place. Nothing already kept is evicted to make room — a partial is another
/// transfer's bytes — so the answer is a limit, not a quiet eviction.
///
/// # What a repeat is answered
///
/// The sink remembers the last `MAX_PUBLISHED_NAMES` files it published and answers a repeat of
/// one of them already complete without hashing it again, but only while the file is still in the
/// directory with the length it published. A product that deletes or moves a received file gets
/// the next offer delivered instead; one that rewrites it with the same length is not detected,
/// and one that rewrites it with another length is: the name is forgotten, and the file is then
/// treated like any other the sink did not publish.
///
/// A name the sink does not remember, whose file is in the directory, has three cases, and only
/// the first lets the upload happen:
///
/// - The sink has published something in this process and does not remember this name: the offer
///   is accepted, the far side uploads, and [`Sink::assembled`] finds the file in the way, so the
///   transfer ends `store failed`. The sink cannot tell this file from one the product put there.
/// - Another peer published the name: the offer is refused as `conflict` at once, because the
///   file is that peer's and this sink never replaces one.
/// - The sink has published nothing in this process — what a restart leaves: the offer is refused
///   as `conflict` at once, because the sink cannot vouch for a file it did not write.
///
/// Removing the file lets the name be accepted again in all three.
///
/// # The directory
///
/// The directory is created private if it is missing — one level, so a missing parent is refused
/// rather than created — and an existing one another account can read or write, or that is a
/// link, is refused when the sink is built, never repaired. One directory belongs to one sink: a
/// second sink over it with [`Unfinished::Remove`] sweeps what the first is still receiving, and
/// removing the unfinished place while the sink lives fails every later transfer until the sink is
/// rebuilt. It must not be the storage root: every durable file this crate keeps is already there,
/// so a received file named after one of them is refused rather than written, but the directory is
/// the product's to choose and this crate cannot tell which it named. Received files are private
/// to the account, like the directory.
///
/// # How a transfer ends
///
/// The crate tells the sink how every transfer it wrote into ended, and this one does what the
/// outcome requires: [`TransferOutcome::Matched`] puts the file in place,
/// [`TransferOutcome::Mismatched`] discards it, and [`TransferOutcome::Unfinished`] keeps or
/// removes it as the product chose. Both verdicts are carried out by [`Sink::assembled`], which
/// the crate asks before it decides the transfer is complete — that is also where a full
/// unfinished file a crash left is put in place, by the first offer that asks. A file is put in
/// place by a hard link that never replaces, and only when its bytes are proved complete; a
/// put-in-place that fails is a failed transfer. A filesystem that cannot make a hard link —
/// FAT32 and exFAT cannot — cannot receive files into this sink, and the product learns it as a
/// failed transfer rather than as a replaced file.
///
/// The write is synchronous file work, like every other durable write in this crate: it holds no
/// lock while writing, so a slow disk holds up the transfer it is writing for, and the crate does
/// not pretend to move disk work off the runtime. Each chunk opens the unfinished file and re-runs
/// the access rule on it — a receive costs one open per `TRANSFER_CHUNK`, which is the price of
/// never writing through a handle the rule has not checked.
pub struct Directory {
    /// The directory as [`Directory::open`] resolved it, not as the product spelled it.
    dir: PathBuf,
    /// The unfinished place, `<dir>/.unfinished`.
    place: PathBuf,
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
    /// A sink over `dir`, which is created private if it is missing.
    ///
    /// One level is created: a parent that does not exist is refused rather than created, because
    /// this crate will not make a directory it does not harden.
    ///
    /// The path is resolved once, here, and kept: a relative one is taken against the process's
    /// working directory as it stands now, so a later change of that directory cannot move where
    /// files land.
    ///
    /// # Errors
    ///
    /// [`SinkError`] when the directory cannot be created or read, or when another account can
    /// read or write it, when it is a link, or when it is not a directory. Nothing is repaired.
    pub fn open(dir: &Path, policy: Unfinished) -> Result<Self, SinkError> {
        private::create_private_dir(dir).map_err(|error| sink_error(dir, error))?;
        // Resolved once, so a later change of the working directory cannot move the sink.
        let dir = fs::canonicalize(dir).map_err(|source| SinkError::Io {
            path: dir.to_owned(),
            source,
        })?;
        let place = dir.join(UNFINISHED_DIR);
        private::create_private_dir(&place).map_err(|error| sink_error(&place, error))?;
        if policy == Unfinished::Remove {
            sweep(&place).map_err(|source| SinkError::Io {
                path: place.clone(),
                source,
            })?;
        }
        Ok(Self {
            dir,
            place,
            policy,
            published: Mutex::new(Published::new()),
        })
    }

    /// The final path of `name`, built only from a [`Bare`].
    fn path_of(&self, name: Bare<'_>) -> PathBuf {
        self.dir.join(name.transfer().as_str())
    }

    /// The unfinished file one transfer writes, named after its key and its digest.
    fn partial_path(&self, peer: &Fingerprint, name: &TransferName, toward: &Digest) -> PathBuf {
        self.place.join(format!("{}.{toward}", key(peer, name)))
    }

    /// One walk of the unfinished place: the partial this peer holds for this name, and how many
    /// bytes the place holds in total.
    ///
    /// The digest is in the file's name, so finding the partial needs nothing but the key: that is
    /// what lets a restart answer an offer with the digest the bytes were assembled toward, which
    /// is what makes a kept unfinished file resumable instead of a conflict. The total is counted
    /// on the same walk, because the bound on the place is a bound on what an offer would add to
    /// it, and one walk is all an offer should cost.
    fn place(&self, peer: &Fingerprint, name: &TransferName) -> Option<Place> {
        let key = key(peer, name);
        let mut partial: Option<(PathBuf, Digest, u64)> = None;
        let mut bytes = 0u64;
        for entry in fs::read_dir(&self.place).ok()?.flatten() {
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
            // The first by name when a leftover toward another digest exists, so the answer does
            // not depend on the directory's order.
            if partial.as_ref().is_none_or(|(each, _, _)| path < *each) {
                partial = Some((path, digest, length));
            }
        }
        Some(Place { partial, bytes })
    }

    /// The unfinished file this peer holds for this name: its path, the digest it was assembled
    /// toward, and how many bytes it holds.
    fn partial(&self, peer: &Fingerprint, name: &TransferName) -> Option<(PathBuf, Digest, u64)> {
        self.place(peer, name)?.partial
    }

    /// Put a finished file in place under its final name, never over one that is there.
    ///
    /// The link is what makes the final name appear only once the whole file is there, and what
    /// makes it never replace: a hard link fails when the target exists, so two peers publishing
    /// one name at the same time cannot overwrite each other. A [`Unfinished::Remove`] sink drops
    /// the unfinished file whether or not it could be published, since it keeps nothing; a
    /// [`Unfinished::Keep`] sink keeps it, so removing whatever holds the name — or repairing the
    /// disk — lets the next offer publish the bytes it already has.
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
        // The bytes are made durable before the name appears, as every other publish in this crate
        // does. Opened for writing because a read-only handle cannot flush on Windows.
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
        let published = fs::hard_link(partial, self.path_of(name)).is_ok();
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

    /// The file this sink published under `name`, while it is still there with the length it
    /// published. A name the product moved, deleted or replaced is forgotten here, so both
    /// questions the crate asks about a published file heal the same way.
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

/// A `Held` that says nothing is held and nothing is known about the name.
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
            // A name this sink never published: only a sink that has published and forgotten it
            // accepts the offer, as `Directory`'s "What a repeat is answered" states.
            return if published.ever && !published.named(name.transfer()) {
                NOTHING
            } else {
                Held {
                    taken: true,
                    ..NOTHING
                }
            };
        }
        let Some(place) = self.place(peer, name.transfer()) else {
            return NOTHING;
        };
        // What the offer would leave in the place: everything it holds now, less the bytes this
        // name already holds of it — which the offer does not add a second time — plus the whole
        // file the offer would fill it to. A full place is still reported with what the name
        // holds, so the layer can answer a conflict first: a name held toward another digest is
        // not this machine's room to argue about.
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
            return Stored::Refused;
        };
        // The length is read from the handle this chunk is written through, not from the path: a
        // partial another task discarded between a check and the open would otherwise take the
        // chunk at offset 0 of a fresh file.
        let Ok(mut file) =
            private::open_or_create_private(&self.partial_path(peer, name.transfer(), toward))
        else {
            return Stored::Refused;
        };
        if file.metadata().map(|metadata| metadata.len()).ok() != Some(offset) {
            return Stored::Refused;
        }
        match file.write_all(bytes) {
            Ok(()) => Stored::Accepted,
            Err(_) => Stored::Refused,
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
            // What the sink holds is not the file it was assembling toward, so it can never be
            // published: it is discarded here rather than answering every later offer of the name
            // a conflict or a mismatch. The digest is still answered, because the crate asks this
            // only for a name whose held digest is the offer's, so a different answer is exactly
            // what makes the transfer a digest mismatch rather than a store failure.
            discard(&path);
            return Some(digest);
        }
        // Every byte is here and they are the file the transfer was assembling toward: put it in
        // place now. This is the one path a full unfinished file a crash left takes, and it has
        // to publish here because the crate answers such an offer already complete without
        // asking the sink to end anything.
        self.put_in_place(peer, name, &path, digest)
            .then_some(digest)
    }

    fn ended(&self, peer: &Fingerprint, name: &TransferName, outcome: TransferOutcome) -> Settled {
        // `assembled` already carried out the two verdicts — published a matched file or
        // discarded a mismatched one — so a `Remove` sink has bytes left here only for a transfer
        // that ended without a verdict.
        if outcome == TransferOutcome::Unfinished
            && self.policy == Unfinished::Remove
            && let Some((path, _, _)) = self.partial(peer, name)
        {
            discard(&path);
        }
        Settled::Done
    }
}

/// A name [`bare`] proved is one path component.
#[derive(Clone, Copy)]
struct Bare<'a>(&'a TransferName);

impl<'a> Bare<'a> {
    fn transfer(self) -> &'a TransferName {
        self.0
    }
}

/// What one walk of the unfinished place found.
struct Place {
    /// The unfinished file this peer holds for this name: its path, the digest it was assembled
    /// toward, and how many bytes it holds.
    partial: Option<(PathBuf, Digest, u64)>,
    /// Every file in the place, whoever's transfer each one is.
    bytes: u64,
}

/// Whether `name` is one path component every target platform can hold.
///
/// [`TransferName::new`] has already refused a path separator, a drive designator, a NUL and every
/// other control character, and the names `.` and `..`, so this starts from the crate-wide rule and
/// adds what a filesystem adds: the unfinished place's own name, a trailing dot or space, the
/// characters Windows refuses, and the device names it reserves. The list below is its whole
/// content.
fn bare(name: &TransferName) -> Option<Bare<'_>> {
    let text = name.as_str();
    // The unfinished place is refused in any case: a case-insensitive filesystem would otherwise
    // let `.UNFINISHED` be both a final name and the place, and the rule is the same everywhere.
    if text.is_empty() || text == "." || text == ".." || text.eq_ignore_ascii_case(UNFINISHED_DIR) {
        return None;
    }
    if text.ends_with('.') || text.ends_with(' ') {
        return None;
    }
    if text.chars().any(|letter| {
        letter.is_control()
            || matches!(letter, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
    }) {
        return None;
    }
    // The stem is trimmed, so a space before the extension does not hide the device: `CON .txt`
    // is refused too.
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

/// The device names Windows reserves, refused in any case and before any extension.
const DEVICE_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$", "COM1", "COM2", "COM3", "COM4",
    "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7",
    "LPT8", "LPT9", "COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³",
];

/// The key an unfinished file is named after: the peer's key and the transfer's name, hashed.
fn key(peer: &Fingerprint, name: &TransferName) -> String {
    let mut context = Context::new(&SHA256);
    context.update(peer.as_bytes());
    context.update(name.as_str().as_bytes());
    hex::encode(context.finish().as_ref())
}

/// How many bytes a regular file at `path` has, or `None` when nothing regular is there.
fn file_length(path: &Path) -> Option<u64> {
    fs::symlink_metadata(path)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .map(|metadata| metadata.len())
}

/// SHA-256 over the whole of `path`.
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

/// Remove a file, treating one that is already gone as removed.
///
/// A file that cannot be removed is the product's directory to repair; no transfer's own answer
/// depends on it, because a name whose bytes could not be discarded is refused as a conflict
/// rather than overwritten.
fn discard(path: &Path) {
    let _ = fs::remove_file(path);
}

/// Empty the unfinished place, as [`Unfinished::Remove`] does when the sink is built.
///
/// Only files are removed: the place holds unfinished files and nothing else, and a directory a
/// product put there is left alone rather than removed with whatever it holds.
fn sweep(dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if !fs::symlink_metadata(&path)?.file_type().is_dir() {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

/// The sink's error for a refusal [`crate::private`] answered.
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
    /// Whether a person's act can change this: the one question every failure answers the same way.
    ///
    /// A destination a person chose and whose access another account can change is a person's to
    /// repair, and so is a reason the [`Insecurity`] itself calls a person's; an I/O fault at that
    /// destination is the moment's.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Io { .. } => false,
            Self::Insecure { reason, .. } => reason.person_can_help(),
        }
    }
}
