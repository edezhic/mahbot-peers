//! One machine's storage root: a private temporary directory and its id.
//!
//! Everything that touches a filesystem path lives here, and nothing here is public; the handle a
//! test is given names no path at all.

use std::fs::{self, File};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use mahbot_peers::identity::{Identity, PeerId};
use mahbot_peers::internals::keyfile;
use mahbot_peers::internals::peer::RecordStore;
use mahbot_peers::internals::peer::keys;
use mahbot_peers::peer::{
    Actions, Deliveries, Executor, FileStorage, Floor, Limits, Messages, Moment, RecordError,
    Storage,
};
use tempfile::TempDir;

use crate::machine::RootId;
use crate::memory::{Faults, MemoryStorage, faulted};
use crate::threaded::ThreadedStorage;

/// The handle is shareable, so a case can keep the root while the machine keeps using it.
#[derive(Clone)]
pub(crate) struct Root {
    id: RootId,
    dir: Arc<TempDir>,
    storage: Arc<dyn Storage>,
    faults: Arc<Faults>,
    memory: Option<Arc<MemoryStorage>>,
    threaded: Option<Arc<ThreadedStorage>>,
}

const RECORDS_ELSEWHERE: &str = "peers-elsewhere";

impl Root {
    pub(crate) fn path(&self) -> &Path {
        self.dir.path()
    }

    pub(crate) fn create(id: RootId, parent: &Path) -> io::Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix("root-")
            .tempdir_in(parent)?;
        let storage = FileStorage::open(dir.path()).map_err(io::Error::other)?;
        let faults = Arc::new(Faults::default());
        let inner: Arc<dyn Storage> = Arc::new(storage);
        let storage = faulted(inner, Arc::clone(&faults));
        Ok(Self {
            id,
            dir: Arc::new(dir),
            storage,
            faults,
            memory: None,
            threaded: None,
        })
    }

    pub(crate) fn create_memory(id: RootId, parent: &Path) -> io::Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix("root-")
            .tempdir_in(parent)?;
        let memory = Arc::new(MemoryStorage::new());
        let faults = Arc::new(Faults::default());
        let inner: Arc<dyn Storage> = memory.clone();
        let storage = faulted(inner, Arc::clone(&faults));
        Ok(Self {
            id,
            dir: Arc::new(dir),
            storage,
            faults,
            memory: Some(memory),
            threaded: None,
        })
    }

    pub(crate) fn create_threaded_memory(id: RootId, parent: &Path) -> io::Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix("root-")
            .tempdir_in(parent)?;
        let memory = Arc::new(MemoryStorage::new());
        let faults = Arc::new(Faults::default());
        let inner: Arc<dyn Storage> = faulted(memory.clone(), Arc::clone(&faults));
        let threaded = Arc::new(ThreadedStorage::new(inner));
        let storage: Arc<dyn Storage> = threaded.clone();
        Ok(Self {
            id,
            dir: Arc::new(dir),
            storage,
            faults,
            memory: Some(memory),
            threaded: Some(threaded),
        })
    }

    pub(crate) fn id(&self) -> RootId {
        self.id
    }

    pub(crate) fn storage(&self) -> Arc<dyn Storage> {
        Arc::clone(&self.storage)
    }

    pub(crate) fn memory_storage(&self) -> Option<Arc<MemoryStorage>> {
        self.memory.as_ref().map(Arc::clone)
    }

    pub(crate) fn threaded_storage(&self) -> Option<Arc<ThreadedStorage>> {
        self.threaded.as_ref().map(Arc::clone)
    }

    pub(crate) fn faults(&self) -> Arc<Faults> {
        Arc::clone(&self.faults)
    }

    fn no_path(&self) -> io::Error {
        invalid("memory storage has no file path")
    }

    /// Machines get their identity the way an installation does, so no case runs on a key that
    /// could not exist here.
    pub(crate) fn load_identity(&self) -> io::Result<Identity> {
        keyfile::load_or_create(&*self.storage).map_err(io::Error::other)
    }

    pub(crate) fn copy_key_into(&self, target: &Self) -> io::Result<()> {
        let key = self
            .storage
            .read(keyfile::IDENTITY_KEY)
            .map_err(io::Error::other)?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "the source root has no identity record",
                )
            })?;
        target
            .storage
            .write(keyfile::IDENTITY_KEY, &key)
            .map_err(io::Error::other)
    }

    pub(crate) fn records(&self) -> Result<RecordStore, String> {
        self.records_with(Limits::default())
    }

    pub(crate) fn records_with(&self, limits: Limits) -> Result<RecordStore, String> {
        self.ensure_alive().map_err(|error| error.to_string())?;
        RecordStore::open(self.storage(), limits).map_err(|error| error.to_string())
    }

    pub(crate) fn records_typed(&self) -> Result<RecordStore, RecordError> {
        RecordStore::open(self.storage(), Limits::default())
    }

    pub(crate) fn read_key(&self, key: &str) -> io::Result<Option<Vec<u8>>> {
        self.storage.read(key).map_err(io::Error::other)
    }

    pub(crate) fn write_key(&self, key: &str, bytes: &[u8]) -> io::Result<()> {
        if let Some(memory) = &self.memory {
            memory.put(key, bytes);
            return Ok(());
        }
        let path = FileStorage::record_file(self.dir.path(), key);
        self.write_at(&path, bytes)
    }

    pub(crate) fn delete_key(&self, key: &str) -> io::Result<()> {
        self.storage.delete(key).map_err(io::Error::other)
    }

    pub(crate) fn list_keys(&self, prefix: &str) -> io::Result<Vec<String>> {
        self.storage.list(prefix).map_err(io::Error::other)
    }

    pub(crate) fn key_path(&self, key: &str) -> io::Result<PathBuf> {
        if self.memory.is_some() {
            return Err(self.no_path());
        }
        Ok(FileStorage::record_file(self.dir.path(), key))
    }

    /// The record's own module names the file, so this works on a record the store would refuse.
    #[cfg(unix)]
    pub(crate) fn set_key_mode(&self, key: &str, mode: u32) -> io::Result<()> {
        let path = self.key_path(key)?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }

    #[cfg(unix)]
    pub(crate) fn set_record_mode(&self, peer: &PeerId, mode: u32) -> io::Result<()> {
        self.set_key_mode(&keys::peer(peer), mode)
    }

    pub(crate) fn read_record(&self, peer: &PeerId) -> io::Result<Vec<u8>> {
        let key = keys::peer(peer);
        self.read_key(&key)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("the record `{key}` is not there"),
            )
        })
    }

    pub(crate) fn write_record(&self, peer: &PeerId, bytes: &[u8]) -> io::Result<()> {
        self.write_key(&keys::peer(peer), bytes)
    }

    pub(crate) fn remove_record(&self, peer: &PeerId) -> io::Result<()> {
        self.delete_key(&keys::peer(peer))
    }

    pub(crate) fn record_exists(&self, peer: &PeerId) -> io::Result<bool> {
        self.ensure_alive()?;
        Ok(self.read_key(&keys::peer(peer))?.is_some())
    }

    /// Whether any stored key names this peer: a ceremony with a stranger must leave nothing in
    /// this peer's name.
    pub(crate) fn names_record_file(&self, peer: &PeerId) -> io::Result<bool> {
        self.ensure_alive()?;
        let key = keys::peer(peer);
        for stored in self.list_keys("")? {
            if keys::peer_of(&stored) == Some(*peer) || stored == key {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn records_dir_path(&self) -> io::Result<PathBuf> {
        if self.memory.is_some() {
            return Err(self.no_path());
        }
        self.ensure_alive()?;
        Ok(FileStorage::records_dir(self.dir.path()))
    }

    #[cfg(unix)]
    pub(crate) fn records_dir_mode(&self) -> io::Result<u32> {
        Ok(fs::metadata(self.records_dir_path()?)?.permissions().mode() & 0o777)
    }

    #[cfg(unix)]
    pub(crate) fn set_records_dir_mode(&self, mode: u32) -> io::Result<()> {
        fs::set_permissions(self.records_dir_path()?, fs::Permissions::from_mode(mode))
    }

    #[cfg(unix)]
    pub(crate) fn replace_records_dir_with_a_link(&self) -> io::Result<()> {
        let dir = self.records_dir_path()?;
        let elsewhere = dir.with_file_name(RECORDS_ELSEWHERE);
        fs::rename(&dir, &elsewhere)?;
        std::os::unix::fs::symlink(&elsewhere, &dir)
    }

    /// Every record read under this root then fails the way an operating-system fault does. Whether
    /// a Windows host answers it the same is unverified, so those cases are unix-only.
    #[cfg(unix)]
    pub(crate) fn hide_records_dir(&self) -> io::Result<Hidden<'_>> {
        let dir = self.records_dir_path()?;
        fs::rename(&dir, dir.with_file_name(RECORDS_ELSEWHERE))?;
        // The guard exists before the placeholder does, so a failed write puts the directory back.
        let guard = Hidden {
            root: self,
            restored: false,
        };
        fs::create_dir(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o000))?;
        Ok(guard)
    }

    /// Nothing recreates it; [`Hidden`]'s guard puts the records back on drop.
    pub(crate) fn remove_records_dir(&self) -> io::Result<Hidden<'_>> {
        let dir = self.records_dir_path()?;
        fs::rename(&dir, dir.with_file_name(RECORDS_ELSEWHERE))?;
        Ok(Hidden {
            root: self,
            restored: false,
        })
    }

    fn restore_records_dir(&self) -> io::Result<()> {
        let dir = self.records_dir_path()?;
        match fs::remove_dir(&dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        fs::rename(dir.with_file_name(RECORDS_ELSEWHERE), &dir)
    }

    pub(crate) fn record_name(&self, peer: &PeerId) -> io::Result<String> {
        self.ensure_alive()?;
        Ok(keys::peer(peer))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "one supply per layer product surface, as the library's open has"
    )]
    pub(crate) fn messages(
        &self,
        records: RecordStore,
        floor: Arc<dyn Floor>,
        moment: Arc<dyn Moment>,
        deliveries: Arc<dyn Deliveries>,
        outcomes: Option<Arc<dyn mahbot_peers::peer::Outcomes>>,
        provider: Option<Arc<dyn mahbot_peers::peer::MessageProvider>>,
        attachments_dir: Option<PathBuf>,
        runtime: Arc<dyn quinn::Runtime>,
        rights: mahbot_peers::peer::RightsConfig,
    ) -> Result<Messages, String> {
        self.ensure_alive().map_err(|error| error.to_string())?;
        mahbot_peers::internals::peer::messages::open(
            self.storage(),
            records,
            floor,
            moment,
            Some(deliveries),
            outcomes,
            provider,
            attachments_dir,
            runtime,
            rights,
        )
        .map_err(|error| error.to_string())
    }

    /// The root's one lock file; the crate takes the same file for every record write.
    pub(crate) fn lock_storage(&self) -> io::Result<File> {
        self.ensure_alive()?;
        let path = FileStorage::lock_file(self.dir.path());
        if !path.exists() {
            write_private(&path, b"")?;
        }
        let file = File::options().read(true).write(true).open(&path)?;
        file.lock()?;
        Ok(file)
    }

    pub(crate) fn lock_record(&self) -> io::Result<File> {
        self.lock_storage()
    }

    pub(crate) fn actions(
        &self,
        records: RecordStore,
        floor: Arc<dyn Floor>,
        moment: Arc<dyn Moment>,
        executor: Arc<dyn Executor>,
        runtime: Arc<dyn quinn::Runtime>,
        rights: mahbot_peers::peer::RightsConfig,
    ) -> Result<Actions, String> {
        self.ensure_alive().map_err(|error| error.to_string())?;
        mahbot_peers::internals::peer::actions::open(
            self.storage(),
            records,
            floor,
            moment,
            executor,
            runtime,
            rights,
        )
        .map_err(|error| error.to_string())
    }

    /// Published by one rename, so a crafted record is judged by its bytes, not its mode.
    pub(crate) fn write(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let path = self.resolve(name)?;
        self.write_at(&path, bytes)
    }

    fn write_at(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        self.ensure_alive()?;
        if let Some(dir) = path.parent()
            && !dir.is_dir()
        {
            fs::create_dir_all(dir)?;
            make_private(dir)?;
        }
        write_private(path, bytes)
    }

    pub(crate) fn read(&self, name: &str) -> io::Result<Vec<u8>> {
        let path = self.resolve(name)?;
        self.ensure_alive()?;
        fs::read(path)
    }

    /// A root whose directory is gone is never recreated: it must fail loudly instead of answering
    /// "no such file" for a root that vanished.
    fn ensure_alive(&self) -> io::Result<()> {
        if self.dir.path().is_dir() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                crate::machine::GONE_ROOT,
            ))
        }
    }

    fn resolve(&self, name: &str) -> io::Result<PathBuf> {
        if name.is_empty() {
            return Err(invalid("a storage name cannot be empty"));
        }
        let relative = Path::new(name);
        if relative.is_absolute() {
            return Err(invalid(
                "a storage name is relative to the machine's own root",
            ));
        }
        if relative
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
        {
            return Err(invalid(
                "a storage name cannot contain `.`, `..` or a path prefix",
            ));
        }
        Ok(self.dir.path().join(relative))
    }
}

/// The records directory put back on drop, so a case that ends on an error leaves nothing hidden.
#[must_use = "dropping the guard puts the directory back at once"]
pub struct Hidden<'a> {
    root: &'a Root,
    restored: bool,
}

impl Hidden<'_> {
    pub fn restore(mut self) -> io::Result<()> {
        self.root.restore_records_dir()?;
        self.restored = true;
        Ok(())
    }
}

impl Drop for Hidden<'_> {
    fn drop(&mut self) {
        if !self.restored {
            let _ = self.root.restore_records_dir();
        }
    }
}

fn invalid(detail: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, detail.to_owned())
}

/// Through a private temporary file beside it and one rename, so a crafted record is judged by
/// its bytes.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write as _;

    let dir = path
        .parent()
        .ok_or_else(|| invalid("a written file has a directory"))?;
    let mut temp = tempfile::Builder::new().prefix(".case.").tempfile_in(dir)?;
    temp.write_all(bytes)?;
    temp.persist(path).map_err(|error| error.error)?;
    Ok(())
}

fn make_private(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

pub(crate) fn identity_dir() -> io::Result<tempfile::TempDir> {
    tempfile::Builder::new().prefix("identity-").tempdir()
}

/// Created through the real key-file path over a fresh memory store, so the harness never mints a
/// key in a way an installation cannot.
pub(crate) fn detached_identity() -> io::Result<Identity> {
    let storage = MemoryStorage::new();
    keyfile::load_or_create(&storage).map_err(io::Error::other)
}
