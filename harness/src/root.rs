//! One machine's storage root: a private temporary directory and its id.
//!
//! Everything that touches a filesystem path lives here, and nothing here is
//! public. `machine.rs` holds the handle a test is given, and that file does not
//! name a path at all — the invariant table checks it.

use std::collections::BTreeMap;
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

use crate::machine::{Machine, RootId};

/// A root directory owned by exactly one machine, removed when the last handle is dropped.
///
/// The handle is shareable, so a case can keep the root, or hand a clone to a hook the machine's
/// own code runs, while the machine keeps using it.
#[derive(Clone)]
pub(crate) struct Root {
    id: RootId,
    dir: Arc<TempDir>,
}

/// One service's files under a root, named by the module that owns them.
///
/// The message and action stores share one shape — a directory, one file per peer and one lock
/// file beside it — so the plumbing is written once here and each service's methods are one-line
/// wrappers over it.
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

/// Where the records directory is moved while a case hides it or links to it.
const RECORDS_ELSEWHERE: &str = "peers-elsewhere";

impl Root {
    /// The directory this root occupies.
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

    /// The machine's identity: the key file under this root, created if this is
    /// the first start. Machines get their identity the way an installation does,
    /// so no case runs on a key that could not exist here.
    pub(crate) fn load_identity(&self) -> io::Result<Identity> {
        keyfile::load_or_create(self.dir.path()).map_err(io::Error::other)
    }

    /// Copy this root's key into another root, as restoring a backup onto a second
    /// machine does. The copy is the same identity: that is what a clone is.
    pub(crate) fn copy_key_into(&self, target: &Self) -> io::Result<()> {
        copy_key(self.dir.path(), target.dir.path())
    }

    /// This root's peer records, opened over the real directory.
    ///
    /// The store's refusal is text because every case that reads one treats it as
    /// the failure it is about: a record that cannot be read is never a record to
    /// trust.
    pub(crate) fn records(&self) -> Result<RecordStore, String> {
        self.records_with(Limits::default())
    }

    /// This root's peer records under explicit limits, for a case that has to make
    /// an attempt expire without spending the default lifetime.
    pub(crate) fn records_with(&self, limits: Limits) -> Result<RecordStore, String> {
        self.ensure_alive().map_err(|error| error.to_string())?;
        RecordStore::open(self.dir.path(), limits).map_err(|error| error.to_string())
    }

    /// This root's records, answering the store's own refusal: the typed error a case
    /// that asserts *why* an open failed needs.
    pub(crate) fn records_typed(&self) -> Result<RecordStore, RecordError> {
        self.ensure_alive().map_err(|_| RecordError::RootMissing {
            path: self.dir.path().to_owned(),
        })?;
        RecordStore::open(self.dir.path(), Limits::default())
    }

    /// This root's audit log, opened over the real file.
    pub(crate) fn audit(&self) -> Result<AuditLog, String> {
        self.audit_typed().map_err(|error| error.to_string())
    }

    /// This root's audit log, answering the log's own refusal: the typed error a case
    /// that asserts *why* an open failed needs.
    pub(crate) fn audit_typed(&self) -> Result<AuditLog, AuditError> {
        self.ensure_alive().map_err(|_| AuditError::RootMissing {
            path: self.dir.path().to_owned(),
        })?;
        mahbot_peers::internals::peer::audit::open(self.dir.path())
    }

    /// Give `peer`'s record a mode, as an installation whose root was never hardened
    /// leaves it reachable by another account. The record's own module names the file,
    /// so this works on a record the store itself would refuse.
    #[cfg(unix)]
    pub(crate) fn set_record_mode(&self, peer: &PeerId, mode: u32) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let path = self.resolve(&self.record_name(peer)?)?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }

    /// `peer`'s record, read as this root's bytes.
    pub(crate) fn read_record(&self, peer: &PeerId) -> io::Result<Vec<u8>> {
        self.read(&self.record_name(peer)?)
    }

    /// `peer`'s record, replaced as this root's bytes.
    pub(crate) fn write_record(&self, peer: &PeerId, bytes: &[u8]) -> io::Result<()> {
        self.write(&self.record_name(peer)?, bytes)
    }

    /// `peer`'s record, removed as a restored backup or a deleted file removes it.
    pub(crate) fn remove_record(&self, peer: &PeerId) -> io::Result<()> {
        self.ensure_alive()?;
        fs::remove_file(self.resolve(&self.record_name(peer)?)?)
    }

    /// Whether `peer`'s record is a file under this root, for a case that asserts a file
    /// was created or removed without reading it.
    pub(crate) fn record_exists(&self, peer: &PeerId) -> io::Result<bool> {
        self.ensure_alive()?;
        Ok(self.resolve(&self.record_name(peer)?)?.is_file())
    }

    /// Whether anything in `peers/` is named by `peer` — its record, and nothing else: the
    /// records' lock is one file for the directory, so no write of this peer's can leave one
    /// behind in its name. A ceremony with a stranger must leave nothing.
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

    /// The directory holding this root's records, as the record module spells it.
    fn records_dir(&self) -> io::Result<PathBuf> {
        self.ensure_alive()?;
        Ok(paths::records(self.dir.path()))
    }

    /// The mode of the records directory.
    #[cfg(unix)]
    pub(crate) fn records_dir_mode(&self) -> io::Result<u32> {
        use std::os::unix::fs::PermissionsExt;
        Ok(fs::metadata(self.records_dir()?)?.permissions().mode() & 0o777)
    }

    /// Give the records directory a mode, as a root that was never hardened leaves it.
    #[cfg(unix)]
    pub(crate) fn set_records_dir_mode(&self, mode: u32) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(self.records_dir()?, fs::Permissions::from_mode(mode))
    }

    /// Turn the records directory into a symbolic link to a directory beside it, as a
    /// backup tool that moved it leaves it.
    #[cfg(unix)]
    pub(crate) fn replace_records_dir_with_a_link(&self) -> io::Result<()> {
        let dir = self.records_dir()?;
        let elsewhere = dir.with_file_name(RECORDS_ELSEWHERE);
        fs::rename(&dir, &elsewhere)?;
        std::os::unix::fs::symlink(&elsewhere, &dir)
    }

    /// Replace the records directory with an empty directory of the same name that no account
    /// may enter, so every record read under this root fails the way an operating-system fault
    /// does — the bytes are not seen at all, while `peers/` is still a directory and not a
    /// missing one. A unix host answers that read as an I/O fault; whether a Windows host does
    /// the same is unverified, which is why the cases built on it are unix-only.
    #[cfg(unix)]
    pub(crate) fn hide_records_dir(&self) -> io::Result<Hidden<'_>> {
        use std::os::unix::fs::PermissionsExt;
        let dir = self.records_dir()?;
        fs::rename(&dir, dir.with_file_name(RECORDS_ELSEWHERE))?;
        // The guard exists before the placeholder does, so a write that fails puts the directory
        // back instead of leaving the root without one.
        let guard = Hidden {
            root: self,
            restored: false,
        };
        fs::create_dir(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o000))?;
        Ok(guard)
    }

    /// Move the records directory away and leave nothing in its place, as a mount that went
    /// away leaves it: the path is not a directory at this instant, and nothing recreates it.
    /// [`Hidden`]'s guard puts the records back on drop.
    pub(crate) fn remove_records_dir(&self) -> io::Result<Hidden<'_>> {
        let dir = self.records_dir()?;
        fs::rename(&dir, dir.with_file_name(RECORDS_ELSEWHERE))?;
        Ok(Hidden {
            root: self,
            restored: false,
        })
    }

    /// Put the records directory back, with the records it held. [`Hidden`]'s operation.
    fn restore_records_dir(&self) -> io::Result<()> {
        let dir = self.records_dir()?;
        // A write that failed left no placeholder to remove, and a removed directory left none
        // either; the rename is what puts the records back, so a missing one is not a reason to
        // leave them elsewhere. A hidden directory's placeholder is empty, so it comes out here.
        match fs::remove_dir(&dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        fs::rename(dir.with_file_name(RECORDS_ELSEWHERE), &dir)
    }

    /// The name `peer`'s record has under this root, as the record module spells it, so
    /// a case never writes a record's name itself.
    pub(crate) fn record_name(&self, peer: &PeerId) -> io::Result<String> {
        self.ensure_alive()?;
        self.relative(&paths::record(self.dir.path(), peer))
    }

    /// This root's message layer, opened over the real directory.
    ///
    /// The records and the log are the machine's own handles, so the queues, the
    /// decision and the record of it come from one root.
    pub(crate) fn messages(
        &self,
        records: RecordStore,
        audit: AuditLog,
        floor: Arc<dyn Floor + Send + Sync>,
        moment: Arc<dyn Moment + Send + Sync>,
        deliveries: Arc<dyn Deliveries + Send + Sync>,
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

    /// The name `peer`'s file in `store` has under this root, as the owning module spells it.
    fn store_name(&self, store: &Store, peer: &PeerId) -> io::Result<String> {
        self.ensure_alive()?;
        self.relative(&(store.path_for)(self.dir.path(), peer))
    }

    /// `peer`'s file in `store`, read as this root's bytes.
    fn read_store(&self, store: &Store, peer: &PeerId) -> io::Result<Vec<u8>> {
        self.read(&self.store_name(store, peer)?)
    }

    /// `peer`'s file in `store`, replaced as this root's bytes.
    fn write_store(&self, store: &Store, peer: &PeerId, bytes: &[u8]) -> io::Result<()> {
        self.write(&self.store_name(store, peer)?, bytes)
    }

    /// `peer`'s file in `store`, removed as a deleted file or a restored backup removes it.
    fn remove_store(&self, store: &Store, peer: &PeerId) -> io::Result<()> {
        self.ensure_alive()?;
        fs::remove_file(self.resolve(&self.store_name(store, peer)?)?)
    }

    /// The name of the file a writer locks for `peer`'s file in `store`.
    fn store_lock_name(&self, store: &Store, peer: &PeerId) -> io::Result<String> {
        self.ensure_alive()?;
        self.relative(&(store.lock_path_for)(self.dir.path(), peer))
    }

    /// Hold `peer`'s lock in `store`, as the self-update window's second process does.
    fn lock_store(&self, store: &Store, peer: &PeerId) -> io::Result<File> {
        self.lock_named(&self.store_lock_name(store, peer)?)
    }

    /// Hold the lock file `name`, as the self-update window's second process does. The file is
    /// created privately, by the crate's own rule, so the lock the case holds is one the crate
    /// would take itself.
    fn lock_named(&self, name: &str) -> io::Result<File> {
        self.write(name, b"")?;
        let file = File::options()
            .read(true)
            .write(true)
            .open(self.resolve(name)?)?;
        file.lock()?;
        Ok(file)
    }

    /// The directory `store` keeps its files in.
    fn store_dir(&self, store: &Store) -> io::Result<PathBuf> {
        self.ensure_alive()?;
        Ok((store.dir_in)(self.dir.path()))
    }

    /// The mode of `store`'s directory.
    #[cfg(unix)]
    fn store_dir_mode(&self, store: &Store) -> io::Result<u32> {
        use std::os::unix::fs::PermissionsExt;
        Ok(fs::metadata(self.store_dir(store)?)?.permissions().mode() & 0o777)
    }

    /// Give `store`'s directory a mode, as a root that was never hardened leaves it.
    #[cfg(unix)]
    fn set_store_dir_mode(&self, store: &Store, mode: u32) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(self.store_dir(store)?, fs::Permissions::from_mode(mode))
    }

    /// Give `peer`'s file in `store` a mode, as an installation whose root was never hardened
    /// leaves it reachable by another account.
    #[cfg(unix)]
    fn set_store_file_mode(&self, store: &Store, peer: &PeerId, mode: u32) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let path = self.resolve(&self.store_name(store, peer)?)?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }

    /// Turn `store`'s directory into a symbolic link to a directory beside it, as a backup tool
    /// that moved it leaves it.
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

    /// The name `peer`'s queue has under this root, as the message module spells it.
    pub(crate) fn message_name(&self, peer: &PeerId) -> io::Result<String> {
        self.store_name(&MESSAGES_STORE, peer)
    }

    /// `peer`'s queue file, read as this root's bytes.
    pub(crate) fn read_message(&self, peer: &PeerId) -> io::Result<Vec<u8>> {
        self.read_store(&MESSAGES_STORE, peer)
    }

    /// `peer`'s queue file, replaced as this root's bytes.
    pub(crate) fn write_message(&self, peer: &PeerId, bytes: &[u8]) -> io::Result<()> {
        self.write_store(&MESSAGES_STORE, peer, bytes)
    }

    /// `peer`'s queue file, removed as a deleted file or a restored backup removes it.
    pub(crate) fn remove_message(&self, peer: &PeerId) -> io::Result<()> {
        self.remove_store(&MESSAGES_STORE, peer)
    }

    /// The name of the file a writer locks for `peer`'s queue: beside the queue, as the
    /// message module spells it.
    pub(crate) fn message_lock_name(&self, peer: &PeerId) -> io::Result<String> {
        self.store_lock_name(&MESSAGES_STORE, peer)
    }

    /// Hold `peer`'s queue lock, as the self-update window's second process does for the span
    /// of one read-modify-publish.
    pub(crate) fn lock_message(&self, peer: &PeerId) -> io::Result<File> {
        self.lock_store(&MESSAGES_STORE, peer)
    }

    /// Hold the records' lock, as the self-update window's second process does for the span of
    /// one read-modify-publish. The record's lock is one file for the directory, not one per peer.
    pub(crate) fn lock_record(&self) -> io::Result<File> {
        self.ensure_alive()?;
        self.lock_named(&self.relative(&paths::record_lock(self.dir.path()))?)
    }

    /// The directory holding this root's queues, removed whole, as a cleaner or a botched
    /// restore removes it.
    pub(crate) fn remove_message_dir(&self) -> io::Result<()> {
        fs::remove_dir_all(self.store_dir(&MESSAGES_STORE)?)
    }

    /// The mode of the messages directory.
    #[cfg(unix)]
    pub(crate) fn message_dir_mode(&self) -> io::Result<u32> {
        self.store_dir_mode(&MESSAGES_STORE)
    }

    /// Give the messages directory a mode, as a root that was never hardened leaves it.
    #[cfg(unix)]
    pub(crate) fn set_message_dir_mode(&self, mode: u32) -> io::Result<()> {
        self.set_store_dir_mode(&MESSAGES_STORE, mode)
    }

    /// Give `peer`'s queue file a mode, as an installation whose root was never hardened
    /// leaves it reachable by another account.
    #[cfg(unix)]
    pub(crate) fn set_message_file_mode(&self, peer: &PeerId, mode: u32) -> io::Result<()> {
        self.set_store_file_mode(&MESSAGES_STORE, peer, mode)
    }

    /// Turn the messages directory into a symbolic link to a directory beside it, as a
    /// backup tool that moved it leaves it.
    #[cfg(unix)]
    pub(crate) fn replace_message_dir_with_a_link(&self) -> io::Result<()> {
        self.replace_store_dir_with_a_link(&MESSAGES_STORE)
    }

    /// This root's action layer, opened over the real directory.
    ///
    /// The records and the log are the machine's own handles, so the memory, the decision and
    /// the record of it come from one root.
    #[expect(
        clippy::too_many_arguments,
        reason = "the rig wires one supply per product surface, as the machine runner does"
    )]
    pub(crate) fn actions(
        &self,
        records: RecordStore,
        audit: AuditLog,
        floor: Arc<dyn Floor + Send + Sync>,
        moment: Arc<dyn Moment + Send + Sync>,
        executor: Arc<dyn Executor + Send + Sync>,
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

    /// The name `peer`'s action memory has under this root, as the action module spells it.
    pub(crate) fn action_name(&self, peer: &PeerId) -> io::Result<String> {
        self.store_name(&ACTIONS_STORE, peer)
    }

    /// `peer`'s action memory, read as this root's bytes.
    pub(crate) fn read_action(&self, peer: &PeerId) -> io::Result<Vec<u8>> {
        self.read_store(&ACTIONS_STORE, peer)
    }

    /// `peer`'s action memory, replaced as this root's bytes.
    pub(crate) fn write_action(&self, peer: &PeerId, bytes: &[u8]) -> io::Result<()> {
        self.write_store(&ACTIONS_STORE, peer, bytes)
    }

    /// Hold `peer`'s action-memory lock, as the self-update window's second process does.
    pub(crate) fn lock_action(&self, peer: &PeerId) -> io::Result<File> {
        self.lock_store(&ACTIONS_STORE, peer)
    }

    /// The mode of the actions directory.
    #[cfg(unix)]
    pub(crate) fn action_dir_mode(&self) -> io::Result<u32> {
        self.store_dir_mode(&ACTIONS_STORE)
    }

    /// Give the actions directory a mode, as a root that was never hardened leaves it.
    #[cfg(unix)]
    pub(crate) fn set_action_dir_mode(&self, mode: u32) -> io::Result<()> {
        self.set_store_dir_mode(&ACTIONS_STORE, mode)
    }

    /// Give `peer`'s action memory a mode, as an installation whose root was never hardened
    /// leaves it reachable by another account.
    #[cfg(unix)]
    pub(crate) fn set_action_file_mode(&self, peer: &PeerId, mode: u32) -> io::Result<()> {
        self.set_store_file_mode(&ACTIONS_STORE, peer, mode)
    }

    /// Turn the actions directory into a symbolic link to a directory beside it.
    #[cfg(unix)]
    pub(crate) fn replace_action_dir_with_a_link(&self) -> io::Result<()> {
        self.replace_store_dir_with_a_link(&ACTIONS_STORE)
    }

    /// The audit log's bytes, as this root's file.
    pub(crate) fn read_audit(&self) -> io::Result<Vec<u8>> {
        self.read(&self.audit_name()?)
    }

    /// Replace the audit log's bytes, as a torn write or a damaged file leaves them.
    pub(crate) fn write_audit(&self, bytes: &[u8]) -> io::Result<()> {
        self.write(&self.audit_name()?, bytes)
    }

    /// Turn the audit log into a directory, so the next append is refused: a hard fault rather
    /// than the cap's refusal.
    pub(crate) fn replace_audit_with_a_directory(&self) -> io::Result<()> {
        self.replace_with_a_directory(&self.audit_name()?)
    }

    /// Remove the audit log, as a person deleting the file under a running machine does.
    pub(crate) fn remove_audit(&self) -> io::Result<()> {
        self.ensure_alive()?;
        fs::remove_file(self.resolve(&self.audit_name()?)?)
    }

    /// Put the audit log back after [`Self::replace_audit_with_a_directory`].
    pub(crate) fn restore_audit(&self, bytes: &[u8]) -> io::Result<()> {
        let path = self.resolve(&self.audit_name()?)?;
        self.ensure_alive()?;
        fs::remove_dir(path)?;
        self.write_audit(bytes)
    }

    /// Turn `peer`'s action memory into a directory, so the next read is refused: a hard fault
    /// rather than the journal's own refusals.
    pub(crate) fn replace_action_with_a_directory(&self, peer: &PeerId) -> io::Result<()> {
        self.replace_with_a_directory(&self.action_name(peer)?)
    }

    /// Replace one of this root's files with a directory of the same name.
    fn replace_with_a_directory(&self, name: &str) -> io::Result<()> {
        let path = self.resolve(name)?;
        self.ensure_alive()?;
        fs::remove_file(&path)?;
        fs::create_dir(&path)
    }

    /// The name the audit log has under this root, as the audit module spells it.
    pub(crate) fn audit_name(&self) -> io::Result<String> {
        self.ensure_alive()?;
        self.relative(&paths::audit(self.dir.path()))
    }

    /// A path the crate named under this root, as the storage name `resolve` takes.
    fn relative(&self, path: &Path) -> io::Result<String> {
        path.strip_prefix(self.dir.path())
            .ok()
            .and_then(Path::to_str)
            .map(str::to_owned)
            .ok_or_else(|| invalid("a crate-named path is not a name under this root"))
    }

    /// Write `bytes` to `name`, privately: the file is a temporary one carrying the
    /// crate's rule and is published by one rename, so a record a case crafts by hand is
    /// judged by its bytes and not refused for the mode this rig left it with.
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

    /// A root whose directory is gone is never recreated: a machine whose
    /// simulation is gone must fail loudly instead of quietly leaving a
    /// directory behind or answering "no such file" for a root that vanished.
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

    /// Resolve a relative name under this root, refusing everything that could
    /// leave it: an absolute path, a parent component, a prefix or a root.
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

/// The records directory put back when this value is dropped, so a case that ends on an error
/// return does not leave it hidden.
#[must_use = "dropping the guard puts the directory back at once"]
pub struct Hidden<'a> {
    root: &'a Root,
    restored: bool,
}

impl Hidden<'_> {
    /// Put the records directory back now.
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

/// Write `bytes` to `path` through a private temporary file beside it and one rename: a
/// file a case creates carries the crate's rule before its first byte, and a record a
/// case crafts is judged by its bytes rather than refused for the mode a plain write
/// would leave.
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

/// Give a directory this rig created the rule the crate gives one it creates: another
/// account must not be able to write into it.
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

/// A throwaway storage root: the directory a case that needs an identity and no
/// machine behind it creates one in.
pub(crate) fn identity_dir() -> io::Result<tempfile::TempDir> {
    tempfile::Builder::new().prefix("identity-").tempdir()
}

/// Every file under `machine`'s root, with what it holds, keyed by its name within the root.
///
/// The machine handle exposes no path, so this is the rig's one look at a root from outside: a
/// case that claims a service wrote nothing has to see everything the root holds, including the
/// files that service must not have made.
///
/// # Errors
///
/// The filesystem's refusal, as text.
pub(crate) fn files(machine: &Machine) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let root = machine.root.path();
    let mut found = BTreeMap::new();
    let mut directories = vec![root.to_owned()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(&directory).map_err(|error| error.to_string())? {
            let entry = entry.map_err(|error| error.to_string())?;
            let path = entry.path();
            let kind = entry.file_type().map_err(|error| error.to_string())?;
            if kind.is_dir() {
                directories.push(path);
                continue;
            }
            let name = path
                .strip_prefix(root)
                .map_err(|error| error.to_string())?
                .to_string_lossy()
                .into_owned();
            found.insert(name, fs::read(&path).map_err(|error| error.to_string())?);
        }
    }
    Ok(found)
}

/// An identity with no machine behind it, for a case that needs a key and not a
/// machine: a beacon's own identity, an impostor's, an endpoint built over a raw
/// socket.
///
/// It is created through the real key-file path in a root this helper throws away,
/// so the harness never mints a key in any way an installation cannot.
pub(crate) fn detached_identity() -> io::Result<Identity> {
    let dir = identity_dir()?;
    keyfile::load_or_create(dir.path()).map_err(io::Error::other)
}

/// Put `from`'s key into the root at `to`: what restoring a backup onto a second
/// machine leaves behind.
///
/// The key is written through the crate's own create and then given `from`'s bytes,
/// not copied with `fs::copy`: what a restored backup restores is the file *and its
/// access*, and whether a copy API carries a Windows DACL is not something this rig
/// should be betting a suite on. The destination is private before the bytes land.
pub(crate) fn copy_key(from: &Path, to: &Path) -> io::Result<()> {
    let key = fs::read(paths::identity(from))?;
    keyfile::load_or_create(to).map_err(io::Error::other)?;
    fs::write(paths::identity(to), key)
}
