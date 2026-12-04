//! One spelling for the per-peer private files a layer keeps under a root.
//!
//! The message queues and the action memories are the same shape: a directory under the
//! storage root, one file per peer named by the peer's hex, one lock file beside it, one
//! writer in this process, and a read and a publish that both go through [`crate::private`].
//! Only the name and the bytes differ, so the plumbing is here once and each layer keeps
//! its own format. The peer record is the third layer that takes the lock — it keeps its own
//! bytes and its own merge, and [`Lock`] is what stops the second process a self-update leaves
//! on the root from losing its write.
//!
//! # What it guarantees
//!
//! - **Atomic publish.** A file is written beside its own path, flushed, and published by
//!   one rename, so a reader never sees a half-written file and a crash leaves the previous
//!   one in place.
//! - **One writer at a time, on this machine and on the root.** This process writes one
//!   file at a time: a mutex is held across the whole read-modify-publish, so two tasks
//!   cannot lose each other's work. A lock file is held for the same span, so the
//!   self-update window's second process cannot lose a write either. The queues and the
//!   action memories take one lock per peer, so a second process writing another peer's file
//!   never waits for this one; the peer record takes the directory's one [`LOCK`], because a
//!   record is removed when a ceremony with a stranger ends and a per-peer lock file left beside
//!   it would be one file per invented identity. A record's writer chooses what it does with a
//!   held lock: a person's act — and the pairing ceremony a person's comparison drives — tries it
//!   for a bounded time, because an act that cannot land is one a person has to repeat, and every
//!   other write answers [`Fault::Busy`] rather than stalling a reactor behind another writer
//!   ([`Locking`]). A fact that must not be lost is not waited for either: a write that does not
//!   land hands it to the record store's held set and answers the refusal it met, and
//!   `RecordStore::hold` states the bound on that set and when a held fact is dropped.
//! - **The files are private.** The directory and every file are held to the key file's
//!   rule, and a file reachable by another account is refused rather than read.

use std::fs::{File, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::thread;

use crate::hex;
use crate::identity::PeerId;
use crate::identity::access::Insecurity;
use crate::private::{self, PrivateFileError};

/// The name of a lock file under a layer's directory.
///
/// A queue and an action memory have one per peer, named `<64 hex>.lock`, so a second process
/// writing another peer's file never waits for this one. A layer whose files are removed takes one
/// for the whole directory instead — a record is removed when a ceremony with a stranger ends, and
/// a lock file per peer would then be a file per invented identity, the very thing removing the
/// record prevents. One lock for the directory cannot be left behind by any removal, and it
/// serialises the record writes of a root at the same width the in-process writer already does.
/// It is never published or replaced, and it is not one of the layer's files: [`Files`]'s name is
/// their extension.
const LOCK: &str = "lock";

/// Why one peer's file could not be opened, read, locked or published.
pub(crate) enum Fault {
    /// The storage root is not a directory.
    RootMissing(PathBuf),
    /// The operating system refused.
    Io { path: PathBuf, source: io::Error },
    /// The file, or the directory holding it, is reachable by another account.
    Insecure { path: PathBuf, reason: Insecurity },
    /// Another writer holds the lock: this peer's own lock file, or the directory's one [`LOCK`]
    /// for a layer whose files are removed, so the writer may be publishing another peer's file.
    /// For a person's act — and the pairing ceremony a person's comparison drives — it is the
    /// answer after the bounded attempt, so the act is refused rather than written without its
    /// lock; for every other write it is the answer at once.
    Busy(PeerId),
}

/// A file the layer refuses before it decodes it: empty, or past the layer's cap.
pub(crate) enum Malformed {
    /// The file is empty.
    Empty,
    /// The file is longer than the layer's cap.
    TooLarge { bytes: u64 },
}

/// A layer's per-peer file: its cap, its error and its own bytes.
pub(crate) trait Coded: Sized {
    /// The most bytes the file may have.
    const CAP: u64;
    /// The layer's error.
    type Error;
    /// The empty file an absent one reads as.
    fn absent() -> Self;
    /// The file's bytes.
    fn encode(&self, path: &Path) -> Result<Vec<u8>, Self::Error>;
    /// One file, from its bytes.
    fn decode(path: &Path, bytes: &[u8]) -> Result<Self, Self::Error>;
    /// An empty or oversized file, in the layer's words.
    fn malformed(path: &Path, reason: Malformed) -> Self::Error;
    /// A file that would pass the cap, in the layer's words.
    fn too_large(path: &Path, bytes: u64) -> Self::Error;
    /// A fault this module met, in the layer's words.
    fn fault(fault: Fault) -> Self::Error;
    /// Drop what this layer may forget to get under [`Self::CAP`], given `over` bytes of
    /// overflow: answers whether anything was dropped.
    ///
    /// A layer with nothing to forget answers `false`, and [`Files::write_coded`] then refuses the
    /// file; `over` is a bound, so dropping more is allowed and the loop repeats only when a
    /// layer's estimate was short.
    fn shed(&mut self, _over: u64) -> bool {
        false
    }
}

/// The directory one layer keeps under a storage root, and this process's writer for it.
pub(crate) struct Files {
    dir: PathBuf,
    /// The layer's name: the directory's, and the extension of every file in it.
    name: &'static str,
    /// This process's one writer, held across a read-modify-publish so two files are never
    /// written at once.
    writer: Mutex<()>,
}

impl Files {
    /// Open `name` under `root`, creating it on the first start.
    pub(crate) fn open(root: &Path, name: &'static str) -> Result<Self, Fault> {
        if !root.is_dir() {
            return Err(Fault::RootMissing(root.to_owned()));
        }
        let dir = dir_in(root, name);
        private::create_private_dir(&dir).map_err(|error| mapped(error, &dir))?;
        Ok(Self {
            dir,
            name,
            writer: Mutex::new(()),
        })
    }

    /// The directory these files live in.
    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    /// One peer's file.
    pub(crate) fn path(&self, peer: &PeerId) -> PathBuf {
        path_in(&self.dir, peer, self.name)
    }

    /// One peer's lock file.
    fn lock_path(&self, peer: &PeerId) -> PathBuf {
        lock_in(&self.dir, peer)
    }

    /// Take this process's writer and one peer's lock file, or answer [`Fault::Busy`].
    pub(crate) fn lock(&self, peer: &PeerId) -> Result<Held<'_>, Fault> {
        // This process's writer first: a second task waits here for the few file operations
        // the holder is doing, never for a caller's own code.
        let writer = self
            .writer
            .lock()
            .expect("a store's writer is not poisoned");
        let path = self.lock_path(peer);
        // Another writer — the second process a self-update leaves on the root, or a second
        // store in this one — is publishing this peer's file this instant. That wait is not
        // this layer's to make: the caller is told and tries again.
        let Some(lock) = Lock::take(&path, ONE_ATTEMPT)? else {
            return Err(Fault::Busy(*peer));
        };
        Ok(Held::new(lock, writer))
    }

    /// Publish one peer's file atomically.
    fn write(&self, peer: &PeerId, bytes: &[u8]) -> Result<(), Fault> {
        let path = self.path(peer);
        let prefix = format!(".{}.", self.name);
        let mut temp =
            private::private_temp(&path, &prefix).map_err(|error| mapped(error, &path))?;
        temp.write_all(bytes).map_err(|source| Fault::Io {
            path: path.clone(),
            source,
        })?;
        temp.as_file().sync_all().map_err(|source| Fault::Io {
            path: path.clone(),
            source,
        })?;
        temp.persist(&path).map_err(|error| Fault::Io {
            path,
            source: error.error,
        })?;
        Ok(())
    }

    /// Publish one coded file, shedding what the layer may forget to stay under its cap and
    /// refusing one still past it before anything is written.
    ///
    /// Shedding happens in `file` itself, so what is published is what the caller's value holds
    /// when this returns.
    pub(crate) fn write_coded<T: Coded>(
        &self,
        peer: &PeerId,
        file: &mut T,
    ) -> Result<(), T::Error> {
        let path = self.path(peer);
        let mut bytes = file.encode(&path)?;
        while bytes.len() as u64 > T::CAP && file.shed(bytes.len() as u64 - T::CAP) {
            bytes = file.encode(&path)?;
        }
        if bytes.len() as u64 > T::CAP {
            return Err(T::too_large(&path, bytes.len() as u64));
        }
        self.write(peer, &bytes).map_err(T::fault)
    }
}

/// One writer's hold on a file: the lock and this process's guard, held for the whole
/// read-modify-publish.
///
/// The lock is declared first so it is released first: fields drop in declaration order, and
/// a second task must not take the writer and `try_lock` a file whose lock this one has not
/// let go yet — a spurious [`Fault::Busy`] for a file nobody holds. Releasing the lock before
/// the writer also means a panic between the read and the publish does not leave the file
/// locked.
pub(crate) struct Held<'a> {
    _lock: Lock,
    _writer: MutexGuard<'a, ()>,
}

impl<'a> Held<'a> {
    /// Hold `lock` and `writer` together, in that order.
    pub(crate) const fn new(lock: Lock, writer: MutexGuard<'a, ()>) -> Self {
        Self {
            _lock: lock,
            _writer: writer,
        }
    }
}

/// One lock file, taken for the span of a read-modify-publish.
///
/// One implementation of "take a lock file, or answer that another writer holds it", shared by
/// the message and action layers — one lock per peer, so a second process writing another peer's
/// file never waits for this one — and by the peer record, which takes the directory's one
/// [`LOCK`]. Either way the second process a self-update leaves on the root cannot lose a write to
/// any of them.
pub(crate) struct Lock {
    file: File,
}

impl Lock {
    /// Take `path`'s lock, trying `attempts` times before answering `None`.
    ///
    /// One attempt is the plain `try_lock`: what a background write does — [`ONE_ATTEMPT`] names
    /// them — so such a path never stalls a reactor behind another writer. More attempts are what a
    /// write a person has to make does: an act that cannot land is one a person repeats, and the
    /// holder is publishing one small file. The bound is a count and not a duration because a
    /// synchronous call has no timer to pause on and no clock of its own to measure a wait with;
    /// each attempt yields the processor, which is what lets the holder — in this process or the
    /// other one — finish its publish between two attempts. A holder that never lets go costs the
    /// attempts and no more, and the caller answers that the records are held instead of freezing
    /// on a lock nobody may ever release.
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

/// The one attempt a background write makes: a claim, the start-up prune, an ending, a proof or a
/// disproof of an address, and a message queue's or action memory's publish.
pub(crate) const ONE_ATTEMPT: u32 = 1;

/// How many times a person's act — and the pairing ceremony a person's comparison drives — tries
/// the lock before it answers that the records are held.
///
/// The holder is publishing one small file, so this is a bound on how long that publish is waited
/// for, not a retry policy: an attempt is a scheduler round trip, so a publish that is making
/// progress is over within the first few, and the rest are the room a host with one processor
/// needs. It ends, which is the property the number is here for.
pub(crate) const LOCK_ATTEMPTS: u32 = 1 << 14;

/// What a writer does when another process holds the lock.
///
/// The choice is the caller's, and it is about what the write is: a person's act — and the pairing
/// ceremony a person's comparison drives, whose writes are one step of that act — tries the lock
/// for a bounded time, and every other write takes the one attempt that is not a wait
/// ([`ONE_ATTEMPT`] names them), so a background path never stalls a reactor behind another
/// writer. A fact about an address the attempt does not win is held by the record store, which
/// states the bound and the ways a held fact is lost.
///
/// A layer that chooses here takes the lock file before this process's writer, so the bounded
/// attempt holds nothing of the store. [`Files::lock`] is the other order — its one writer for the
/// whole layer comes first — because its files are one per peer, and a second task must not wait
/// behind a file another peer holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Locking {
    /// Try for a bounded time, then answer [`Fault::Busy`].
    Bounded,
    /// Answer [`Fault::Busy`] and let the caller decide when to try again.
    Try,
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// What a read answered: the bytes, and the length the file's own metadata claimed beside
/// them, which is more than was read when the file is past the cap.
type Bytes = (Vec<u8>, Option<u64>);

/// Read one peer's file, or `None` when nothing is there.
///
/// At most `max` bytes are read, and the length the file claimed comes back beside them: a
/// caller that refuses an oversized file names it.
fn read(path: &Path, max: u64) -> Result<Option<Bytes>, Fault> {
    let Some(file) = private::open_private(path).map_err(|error| mapped(error, path))? else {
        return Ok(None);
    };
    let (bytes, length) = private::read_capped(file, max).map_err(|source| Fault::Io {
        path: path.to_owned(),
        source,
    })?;
    Ok(Some((bytes, length)))
}

/// Read one peer's coded file, or its empty value when nothing is there.
///
/// At most one byte past the cap is read, so an oversized file is refused by its own length
/// rather than read whole; an empty one is refused too, because a write that never landed is
/// not an empty file.
pub(crate) fn read_coded<T: Coded>(path: &Path) -> Result<T, T::Error> {
    let Some((bytes, length)) = read(path, T::CAP + 1).map_err(T::fault)? else {
        return Ok(T::absent());
    };
    if let Some(length) = length
        && length > T::CAP
    {
        return Err(T::malformed(path, Malformed::TooLarge { bytes: length }));
    }
    if bytes.is_empty() {
        return Err(T::malformed(path, Malformed::Empty));
    }
    if bytes.len() as u64 > T::CAP {
        return Err(T::malformed(
            path,
            Malformed::TooLarge {
                bytes: bytes.len() as u64,
            },
        ));
    }
    T::decode(path, &bytes)
}

/// The directory under `root` that holds one layer's files.
pub(crate) fn dir_in(root: &Path, name: &str) -> PathBuf {
    root.join(name)
}

/// One peer's file path inside `dir`.
pub(crate) fn path_in(dir: &Path, peer: &PeerId, name: &str) -> PathBuf {
    dir.join(format!("{}.{name}", hex::encode(peer.key_bytes())))
}

/// One peer's lock file path inside `dir`.
pub(crate) fn lock_in(dir: &Path, peer: &PeerId) -> PathBuf {
    dir.join(format!("{}.{LOCK}", hex::encode(peer.key_bytes())))
}

/// The directory's one lock file, for a layer whose files are removed.
pub(crate) fn shared_lock_in(dir: &Path) -> PathBuf {
    dir.join(LOCK)
}

/// The lock file for one peer, created on the first write.
fn lock_file(path: &Path) -> Result<File, Fault> {
    if let Some(file) = private::open_private(path).map_err(|error| mapped(error, path))? {
        return Ok(file);
    }
    private::create_private(path, ".lock.", b"").map_err(|error| mapped(error, path))?;
    private::open_private(path)
        .map_err(|error| mapped(error, path))?
        .ok_or_else(|| Fault::Io {
            path: path.to_owned(),
            source: io::Error::other("the lock file vanished after it was created"),
        })
}

/// A private-file refusal, named with the file it is about.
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
