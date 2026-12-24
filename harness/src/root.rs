//! One machine's storage root: a private temporary directory and its id.
//!
//! Everything that touches a filesystem path lives here, and nothing here is public; the handle a
//! test is given names no path at all.

use std::fs::{self, File};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use mahbot_peers::identity::{Identity, PeerId};
use mahbot_peers::internals::keyfile;
use mahbot_peers::internals::peer::RecordStore;
use mahbot_peers::peer::paths;
use mahbot_peers::peer::{
    Actions, AuditError, AuditLog, Catalogue, Deliveries, Executor, Floor, Limits, Messages,
    Moment, RecordError,
};
use tempfile::TempDir;

use crate::machine::RootId;

/// The handle is shareable, so a case can keep the root while the machine keeps using it.
#[derive(Clone)]
pub(crate) struct Root {
    id: RootId,
    dir: Arc<TempDir>,
}

struct Store {
    dir_in: fn(&Path) -> PathBuf,
    path_for: fn(&Path, &PeerId) -> PathBuf,
    lock_path_for: fn(&Path, &PeerId) -> PathBuf,
}

const MESSAGES_STORE: Store = Store {
    dir_in: paths::messages,
    path_for: paths::message_queue,
    lock_path_for: paths::message_lock,
};

const ACTIONS_STORE: Store = Store {
    dir_in: paths::actions,
    path_for: paths::action_memory,
    lock_path_for: paths::action_lock,
};

const RECORDS_ELSEWHERE: &str = "peers-elsewhere";

impl Root {
    pub(crate) fn path(&self) -> &Path {
        self.dir.path()
    }

    pub(crate) fn create(id: RootId, parent: &Path) -> io::Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix("root-")
            .tempdir_in(parent)?;
        Ok(Self {
            id,
            dir: Arc::new(dir),
        })
    }

    pub(crate) fn id(&self) -> RootId {
        self.id
    }

    /// Machines get their identity the way an installation does, so no case runs on a key that
    /// could not exist here.
    pub(crate) fn load_identity(&self) -> io::Result<Identity> {
        keyfile::load_or_create(self.dir.path()).map_err(io::Error::other)
    }

    pub(crate) fn copy_key_into(&self, target: &Self) -> io::Result<()> {
        copy_key(self.dir.path(), target.dir.path())
    }

    pub(crate) fn records(&self) -> Result<RecordStore, String> {
        self.records_with(Limits::default())
    }

    pub(crate) fn records_with(&self, limits: Limits) -> Result<RecordStore, String> {
        self.ensure_alive().map_err(|error| error.to_string())?;
        RecordStore::open(self.dir.path(), limits).map_err(|error| error.to_string())
    }

    pub(crate) fn records_typed(&self) -> Result<RecordStore, RecordError> {
        self.ensure_alive().map_err(|_| RecordError::RootMissing {
            path: self.dir.path().to_owned(),
        })?;
        RecordStore::open(self.dir.path(), Limits::default())
    }

    pub(crate) fn audit(&self) -> Result<AuditLog, String> {
        self.audit_typed().map_err(|error| error.to_string())
    }

    pub(crate) fn audit_typed(&self) -> Result<AuditLog, AuditError> {
        self.ensure_alive().map_err(|_| AuditError::RootMissing {
            path: self.dir.path().to_owned(),
        })?;
        mahbot_peers::internals::peer::audit::open(self.dir.path())
    }

    /// The record's own module names the file, so this works on a record the store would refuse.
    #[cfg(unix)]
    pub(crate) fn set_record_mode(&self, peer: &PeerId, mode: u32) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let path = self.resolve(&self.record_name(peer)?)?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }

    pub(crate) fn read_record(&self, peer: &PeerId) -> io::Result<Vec<u8>> {
        self.read(&self.record_name(peer)?)
    }

    pub(crate) fn write_record(&self, peer: &PeerId, bytes: &[u8]) -> io::Result<()> {
        self.write(&self.record_name(peer)?, bytes)
    }

    pub(crate) fn remove_record(&self, peer: &PeerId) -> io::Result<()> {
        self.ensure_alive()?;
        fs::remove_file(self.resolve(&self.record_name(peer)?)?)
    }

    pub(crate) fn record_exists(&self, peer: &PeerId) -> io::Result<bool> {
        self.ensure_alive()?;
        Ok(self.resolve(&self.record_name(peer)?)?.is_file())
    }

    /// Its record, and nothing else: the records' lock is one file for the directory, so a
    /// ceremony with a stranger must leave nothing in this peer's name.
    pub(crate) fn names_record_file(&self, peer: &PeerId) -> io::Result<bool> {
        self.ensure_alive()?;
        let record = paths::record(self.dir.path(), peer);
        let Some(named) = record.file_stem() else {
            return Ok(false);
        };
        for entry in fs::read_dir(paths::records(self.dir.path()))? {
            if entry?.path().file_stem() == Some(named) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn records_dir(&self) -> io::Result<PathBuf> {
        self.ensure_alive()?;
        Ok(paths::records(self.dir.path()))
    }

    #[cfg(unix)]
    pub(crate) fn records_dir_mode(&self) -> io::Result<u32> {
        use std::os::unix::fs::PermissionsExt;
        Ok(fs::metadata(self.records_dir()?)?.permissions().mode() & 0o777)
    }

    #[cfg(unix)]
    pub(crate) fn set_records_dir_mode(&self, mode: u32) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(self.records_dir()?, fs::Permissions::from_mode(mode))
    }

    #[cfg(unix)]
    pub(crate) fn replace_records_dir_with_a_link(&self) -> io::Result<()> {
        let dir = self.records_dir()?;
        let elsewhere = dir.with_file_name(RECORDS_ELSEWHERE);
        fs::rename(&dir, &elsewhere)?;
        std::os::unix::fs::symlink(&elsewhere, &dir)
    }

    /// Every record read under this root then fails the way an operating-system fault does. Whether
    /// a Windows host answers it the same is unverified, so those cases are unix-only.
    #[cfg(unix)]
    pub(crate) fn hide_records_dir(&self) -> io::Result<Hidden<'_>> {
        use std::os::unix::fs::PermissionsExt;
        let dir = self.records_dir()?;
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
        let dir = self.records_dir()?;
        fs::rename(&dir, dir.with_file_name(RECORDS_ELSEWHERE))?;
        Ok(Hidden {
            root: self,
            restored: false,
        })
    }

    fn restore_records_dir(&self) -> io::Result<()> {
        let dir = self.records_dir()?;
        match fs::remove_dir(&dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        fs::rename(dir.with_file_name(RECORDS_ELSEWHERE), &dir)
    }

    pub(crate) fn record_name(&self, peer: &PeerId) -> io::Result<String> {
        self.ensure_alive()?;
        self.relative(&paths::record(self.dir.path(), peer))
    }

    pub(crate) fn messages(
        &self,
        records: RecordStore,
        audit: AuditLog,
        floor: Arc<dyn Floor>,
        moment: Arc<dyn Moment>,
        deliveries: Arc<dyn Deliveries>,
        runtime: Arc<dyn quinn::Runtime>,
    ) -> Result<Messages, String> {
        self.ensure_alive().map_err(|error| error.to_string())?;
        mahbot_peers::internals::peer::messages::open(
            self.dir.path(),
            records,
            audit,
            floor,
            moment,
            Some(deliveries),
            runtime,
        )
        .map_err(|error| error.to_string())
    }

    fn store_name(&self, store: &Store, peer: &PeerId) -> io::Result<String> {
        self.ensure_alive()?;
        self.relative(&(store.path_for)(self.dir.path(), peer))
    }

    fn read_store(&self, store: &Store, peer: &PeerId) -> io::Result<Vec<u8>> {
        self.read(&self.store_name(store, peer)?)
    }

    fn write_store(&self, store: &Store, peer: &PeerId, bytes: &[u8]) -> io::Result<()> {
        self.write(&self.store_name(store, peer)?, bytes)
    }

    fn remove_store(&self, store: &Store, peer: &PeerId) -> io::Result<()> {
        self.ensure_alive()?;
        fs::remove_file(self.resolve(&self.store_name(store, peer)?)?)
    }

    fn store_lock_name(&self, store: &Store, peer: &PeerId) -> io::Result<String> {
        self.ensure_alive()?;
        self.relative(&(store.lock_path_for)(self.dir.path(), peer))
    }

    fn lock_store(&self, store: &Store, peer: &PeerId) -> io::Result<File> {
        self.lock_named(&self.store_lock_name(store, peer)?)
    }

    /// Created privately, so the lock the case holds is one the crate would take itself.
    fn lock_named(&self, name: &str) -> io::Result<File> {
        self.write(name, b"")?;
        let file = File::options()
            .read(true)
            .write(true)
            .open(self.resolve(name)?)?;
        file.lock()?;
        Ok(file)
    }

    fn store_dir(&self, store: &Store) -> io::Result<PathBuf> {
        self.ensure_alive()?;
        Ok((store.dir_in)(self.dir.path()))
    }

    #[cfg(unix)]
    fn store_dir_mode(&self, store: &Store) -> io::Result<u32> {
        use std::os::unix::fs::PermissionsExt;
        Ok(fs::metadata(self.store_dir(store)?)?.permissions().mode() & 0o777)
    }

    #[cfg(unix)]
    fn set_store_dir_mode(&self, store: &Store, mode: u32) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(self.store_dir(store)?, fs::Permissions::from_mode(mode))
    }

    #[cfg(unix)]
    fn set_store_file_mode(&self, store: &Store, peer: &PeerId, mode: u32) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let path = self.resolve(&self.store_name(store, peer)?)?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }

    #[cfg(unix)]
    fn replace_store_dir_with_a_link(&self, store: &Store) -> io::Result<()> {
        let dir = self.store_dir(store)?;
        let name = dir.file_name().map_or_else(
            || "store".to_owned(),
            |name| name.to_string_lossy().into_owned(),
        );
        let elsewhere = dir.with_file_name(format!("{name}-elsewhere"));
        fs::rename(&dir, &elsewhere)?;
        std::os::unix::fs::symlink(&elsewhere, &dir)
    }

    pub(crate) fn message_name(&self, peer: &PeerId) -> io::Result<String> {
        self.store_name(&MESSAGES_STORE, peer)
    }

    pub(crate) fn read_message(&self, peer: &PeerId) -> io::Result<Vec<u8>> {
        self.read_store(&MESSAGES_STORE, peer)
    }

    pub(crate) fn write_message(&self, peer: &PeerId, bytes: &[u8]) -> io::Result<()> {
        self.write_store(&MESSAGES_STORE, peer, bytes)
    }

    pub(crate) fn remove_message(&self, peer: &PeerId) -> io::Result<()> {
        self.remove_store(&MESSAGES_STORE, peer)
    }

    pub(crate) fn lock_message(&self, peer: &PeerId) -> io::Result<File> {
        self.lock_store(&MESSAGES_STORE, peer)
    }

    /// The record's lock is one file for the directory, not one per peer.
    pub(crate) fn lock_record(&self) -> io::Result<File> {
        self.ensure_alive()?;
        self.lock_named(&self.relative(&paths::record_lock(self.dir.path()))?)
    }

    #[cfg(unix)]
    pub(crate) fn message_dir_mode(&self) -> io::Result<u32> {
        self.store_dir_mode(&MESSAGES_STORE)
    }

    #[cfg(unix)]
    pub(crate) fn set_message_dir_mode(&self, mode: u32) -> io::Result<()> {
        self.set_store_dir_mode(&MESSAGES_STORE, mode)
    }

    #[cfg(unix)]
    pub(crate) fn set_message_file_mode(&self, peer: &PeerId, mode: u32) -> io::Result<()> {
        self.set_store_file_mode(&MESSAGES_STORE, peer, mode)
    }

    #[cfg(unix)]
    pub(crate) fn replace_message_dir_with_a_link(&self) -> io::Result<()> {
        self.replace_store_dir_with_a_link(&MESSAGES_STORE)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the rig wires one supply per product surface, as the machine runner does"
    )]
    pub(crate) fn actions(
        &self,
        records: RecordStore,
        audit: AuditLog,
        floor: Arc<dyn Floor>,
        moment: Arc<dyn Moment>,
        executor: Arc<dyn Executor>,
        catalogue: Arc<Catalogue>,
        runtime: Arc<dyn quinn::Runtime>,
    ) -> Result<Actions, String> {
        self.ensure_alive().map_err(|error| error.to_string())?;
        mahbot_peers::internals::peer::actions::open(
            self.dir.path(),
            records,
            audit,
            floor,
            moment,
            executor,
            catalogue,
            runtime,
        )
        .map_err(|error| error.to_string())
    }

    pub(crate) fn action_name(&self, peer: &PeerId) -> io::Result<String> {
        self.store_name(&ACTIONS_STORE, peer)
    }

    pub(crate) fn read_action(&self, peer: &PeerId) -> io::Result<Vec<u8>> {
        self.read_store(&ACTIONS_STORE, peer)
    }

    pub(crate) fn write_action(&self, peer: &PeerId, bytes: &[u8]) -> io::Result<()> {
        self.write_store(&ACTIONS_STORE, peer, bytes)
    }

    #[cfg(unix)]
    pub(crate) fn action_dir_mode(&self) -> io::Result<u32> {
        self.store_dir_mode(&ACTIONS_STORE)
    }

    #[cfg(unix)]
    pub(crate) fn set_action_dir_mode(&self, mode: u32) -> io::Result<()> {
        self.set_store_dir_mode(&ACTIONS_STORE, mode)
    }

    #[cfg(unix)]
    pub(crate) fn set_action_file_mode(&self, peer: &PeerId, mode: u32) -> io::Result<()> {
        self.set_store_file_mode(&ACTIONS_STORE, peer, mode)
    }

    #[cfg(unix)]
    pub(crate) fn replace_action_dir_with_a_link(&self) -> io::Result<()> {
        self.replace_store_dir_with_a_link(&ACTIONS_STORE)
    }

    pub(crate) fn read_audit(&self) -> io::Result<Vec<u8>> {
        self.read(&self.audit_name()?)
    }

    pub(crate) fn write_audit(&self, bytes: &[u8]) -> io::Result<()> {
        self.write(&self.audit_name()?, bytes)
    }

    pub(crate) fn replace_audit_with_a_directory(&self) -> io::Result<()> {
        self.replace_with_a_directory(&self.audit_name()?)
    }

    pub(crate) fn remove_audit(&self) -> io::Result<()> {
        self.ensure_alive()?;
        fs::remove_file(self.resolve(&self.audit_name()?)?)
    }
    #[cfg(unix)]
    pub(crate) fn set_audit_mode(&self, mode: u32) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let path = self.resolve(&self.audit_name()?)?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }

    pub(crate) fn restore_audit(&self, bytes: &[u8]) -> io::Result<()> {
        let path = self.resolve(&self.audit_name()?)?;
        self.ensure_alive()?;
        fs::remove_dir(path)?;
        self.write_audit(bytes)
    }

    fn replace_with_a_directory(&self, name: &str) -> io::Result<()> {
        let path = self.resolve(name)?;
        self.ensure_alive()?;
        fs::remove_file(&path)?;
        fs::create_dir(&path)
    }

    pub(crate) fn audit_name(&self) -> io::Result<String> {
        self.ensure_alive()?;
        self.relative(&paths::audit(self.dir.path()))
    }

    fn relative(&self, path: &Path) -> io::Result<String> {
        path.strip_prefix(self.dir.path())
            .ok()
            .and_then(Path::to_str)
            .map(str::to_owned)
            .ok_or_else(|| invalid("a crate-named path is not a name under this root"))
    }

    /// Published by one rename, so a crafted record is judged by its bytes, not its mode.
    pub(crate) fn write(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let path = self.resolve(name)?;
        self.ensure_alive()?;
        if let Some(dir) = path.parent()
            && !dir.is_dir()
        {
            fs::create_dir_all(dir)?;
            make_private(dir)?;
        }
        write_private(&path, bytes)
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
        self.restored = true;
        self.root.restore_records_dir()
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
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

pub(crate) fn identity_dir() -> io::Result<tempfile::TempDir> {
    tempfile::Builder::new().prefix("identity-").tempdir()
}

/// Created through the real key-file path in a root this helper throws away, so the harness never
/// mints a key in a way an installation cannot.
pub(crate) fn detached_identity() -> io::Result<Identity> {
    let dir = identity_dir()?;
    keyfile::load_or_create(dir.path()).map_err(io::Error::other)
}

/// The key is written through the crate's own create and then given `from`'s bytes, not copied with
/// `fs::copy`: what a restored backup restores is the file *and its access*, and a copy API's
/// Windows DACL is not something this rig should bet a suite on.
pub(crate) fn copy_key(from: &Path, to: &Path) -> io::Result<()> {
    let key = fs::read(paths::identity(from))?;
    keyfile::load_or_create(to).map_err(io::Error::other)?;
    fs::write(paths::identity(to), key)
}
