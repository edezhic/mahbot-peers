//! One spelling for the per-peer private files a layer keeps under a root.
//!
//! A directory under the root, one file per peer named by its hex, one lock file beside it,
//! and one writer in this process; only the name and the bytes differ, so each layer keeps
//! its own format. A layer whose files are removed takes one `lock` for the directory.
//!
//! A self-update can leave two processes on one root. The locks keep every write whole: nothing
//! durable is lost, a pairing is never dropped, an action never runs twice, a message is never
//! taken twice or lost from the queue, and the key is never replaced. Not promised: that a live
//! connection survives, that the machine is continuously findable, that the two do not displace
//! each other's beacon registration, or that both accept at once.

use std::fs::{File, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::thread;

use crate::hex;
use crate::identity::PeerId;
use crate::identity::access::Insecurity;
use crate::private::{self, PrivateFileError};

/// `<64 hex>.lock` per peer, or one `lock` for a directory whose files a removal takes away.
const LOCK: &str = "lock";

pub(crate) enum Fault {
    RootMissing(PathBuf),
    Io { path: PathBuf, source: io::Error },
    Insecure { path: PathBuf, reason: Insecurity },
    Busy(PeerId),
}

pub(crate) enum Malformed {
    Empty,
    TooLarge { bytes: u64 },
}

pub(crate) trait Coded: Sized {
    const CAP: u64;
    type Error;
    fn absent() -> Self;
    fn encode(&self, path: &Path) -> Result<Vec<u8>, Self::Error>;
    fn decode(path: &Path, bytes: &[u8]) -> Result<Self, Self::Error>;
    fn malformed(path: &Path, reason: Malformed) -> Self::Error;
    fn too_large(path: &Path, bytes: u64) -> Self::Error;
    fn fault(fault: Fault) -> Self::Error;
    fn shed(&mut self, _over: u64) -> bool {
        false
    }
}

pub(crate) struct Files {
    dir: PathBuf,
    /// The layer's name: the directory's, and the extension of every file in it.
    name: &'static str,
    writer: Mutex<()>,
}

impl Files {
    pub(crate) fn open(root: &Path, name: &'static str) -> Result<Self, Fault> {
        if !root.is_dir() {
            return Err(Fault::RootMissing(root.to_owned()));
        }
        let dir = root.join(name);
        private::create_private_dir(&dir).map_err(|error| mapped(error, &dir))?;
        Ok(Self {
            dir,
            name,
            writer: Mutex::new(()),
        })
    }

    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    pub(crate) fn path(&self, peer: &PeerId) -> PathBuf {
        path_in(&self.dir, peer, self.name)
    }

    fn lock_path(&self, peer: &PeerId) -> PathBuf {
        lock_in(&self.dir, peer)
    }

    pub(crate) fn lock(&self, peer: &PeerId) -> Result<Held<'_>, Fault> {
        // This process's writer first: a second task waits for the holder's few file
        // operations, never for a caller's own code.
        let writer = self
            .writer
            .lock()
            .expect("a store's writer is not poisoned");
        let path = self.lock_path(peer);
        // Another writer is publishing this peer's file this instant: not this layer's
        // wait to make.
        let Some(lock) = Lock::take(&path, ONE_ATTEMPT)? else {
            return Err(Fault::Busy(*peer));
        };
        Ok(Held::new(lock, writer))
    }

    pub(crate) fn publish(&self, peer: &PeerId, bytes: &[u8]) -> Result<(), Fault> {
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
        self.publish(peer, &bytes).map_err(T::fault)
    }
}

/// The lock is declared first so it drops first: fields drop in declaration order, and a
/// second task must not take the writer and then find the file still locked.
pub(crate) struct Held<'a> {
    _lock: Lock,
    _writer: MutexGuard<'a, ()>,
}

impl<'a> Held<'a> {
    pub(crate) const fn new(lock: Lock, writer: MutexGuard<'a, ()>) -> Self {
        Self {
            _lock: lock,
            _writer: writer,
        }
    }
}

pub(crate) struct Lock {
    file: File,
}

impl Lock {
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

type Bytes = (Vec<u8>, Option<u64>);

/// At most `max` bytes are read, and the length the file claimed comes back beside them.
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

/// One byte past the cap is read, so an oversized file is refused by its length; an empty
/// file is refused too, because a write that never landed is not an empty file.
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

pub(crate) fn path_in(dir: &Path, peer: &PeerId, name: &str) -> PathBuf {
    dir.join(format!("{}.{name}", hex::encode(peer.as_bytes())))
}

pub(crate) fn lock_in(dir: &Path, peer: &PeerId) -> PathBuf {
    path_in(dir, peer, LOCK)
}

pub(crate) fn shared_lock_in(dir: &Path) -> PathBuf {
    dir.join(LOCK)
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
