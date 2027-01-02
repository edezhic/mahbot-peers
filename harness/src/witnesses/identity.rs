//! Identity cases: the fingerprint, two roots, the key record created once and who may read it.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::internals::beacon::Introduction;
use mahbot_peers::internals::identity::{
    ENCRYPTION_SECRET_LEN, Identity, PUBLIC_KEY_LEN, PeerId, PublicKey, SEED_LEN,
};
use mahbot_peers::internals::keyfile::{self, IDENTITY_KEY, KeyFileError, Malformed};
use mahbot_peers::internals::peer::{RecordStore, keys, staging_scope};
use mahbot_peers::peer::{
    Binding, DirectoryError, FileStorage, FileStorageError, Label, Limits, Machine, MachineError,
    Retry, Storage, Timestamp, Transport,
};

use crate::clock::block_on;
use crate::machine::RootId;
use crate::root;
use crate::runner::{Runner, Supplies};
use crate::sim::Sim;
use crate::witnesses::support::{PAIR_SECRET, StrErr, io_error, temp_root, test_sealed_key};

/// The key record's permanent length: the magic, one tag byte, the signing seed, the encryption
/// secret and the composite public key.
const KEY_FILE_BYTES: usize =
    KEY_FILE_MAGIC.len() + 1 + SEED_LEN + ENCRYPTION_SECRET_LEN + PUBLIC_KEY_LEN;

const KEY_FILE_MAGIC: &[u8] = b"mahbot-peer-identity";

/// The digest is recomputed from the public key the file carries, which makes the name a fact
/// about the key.
fn key_file_name(bytes: &[u8]) -> Option<Fingerprint> {
    let rest = bytes.strip_prefix(KEY_FILE_MAGIC)?;
    let (tag, rest) = rest.split_first()?;
    if *tag != 2 || rest.len() != SEED_LEN + ENCRYPTION_SECRET_LEN + PUBLIC_KEY_LEN {
        return None;
    }
    PublicKey::from_bytes(&rest[SEED_LEN + ENCRYPTION_SECRET_LEN..]).map(|key| key.fingerprint())
}

fn resolved(path: &Path) -> Result<PathBuf, String> {
    fs::canonicalize(path).str_err()
}

/// One machine opened over a supplied storage, with the default supplies.
fn open_machine_on(
    sim: &Sim,
    template: &crate::machine::Machine,
    storage: Arc<dyn Storage>,
) -> Result<Arc<Machine>, MachineError> {
    let config = Runner::config(
        sim,
        None,
        template,
        storage,
        Supplies::default(),
        None,
        None,
        Limits::default(),
        Transport::default(),
        sim.clock().runtime(),
    );
    block_on(async { Machine::open(config) })
}

pub(crate) fn identity_fingerprint_is_the_digest() -> Result<(), String> {
    let identity = root::detached_identity().str_err()?;
    let fingerprint = identity.fingerprint();
    let key = identity.public_key();
    if key.as_bytes().len() != PUBLIC_KEY_LEN {
        return Err(format!(
            "the public key is {} bytes, not the {PUBLIC_KEY_LEN} of the composite encoding",
            key.as_bytes().len()
        ));
    }
    let parsed = PublicKey::from_bytes(key.as_bytes())
        .ok_or("the machine's own public key does not parse as this build's encoding")?;
    if parsed.fingerprint() != fingerprint {
        return Err("the key's digest is not the machine's name".to_owned());
    }
    if parsed.as_bytes() != key.as_bytes() {
        return Err("the key did not survive its own parse".to_owned());
    }
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, key.as_bytes());
    if digest.as_ref() != &fingerprint.as_bytes()[..] {
        return Err("the machine's name is not the SHA-256 of the key it presents".to_owned());
    }
    if PublicKey::from_bytes(&key.as_bytes()[..PUBLIC_KEY_LEN - 1]).is_some() {
        return Err("a truncated key was accepted".to_owned());
    }
    if key.as_bytes()[0] != 1 {
        return Err(format!(
            "the composite public key's encoding tag is {}, not 1",
            key.as_bytes()[0]
        ));
    }
    let mut tampered = key.as_bytes().to_vec();
    tampered[0] ^= 0xff;
    if PublicKey::from_bytes(&tampered).is_some() {
        return Err("a key with another encoding tag was accepted".to_owned());
    }
    let blob = test_sealed_key(key).ok_or("the public key did not seal")?;
    if blob[0] != 1 {
        return Err(format!("the key blob's tag is {}, not 1", blob[0]));
    }
    let sealed =
        Introduction::sealed(&identity, fingerprint, key, b"payload".to_vec()).str_err()?;
    if sealed[0] != 1 {
        return Err(format!("the sealed envelope's tag is {}, not 1", sealed[0]));
    }
    let mut broken = key.as_bytes().to_vec();
    broken[1] ^= 0xff;
    if PublicKey::from_bytes(&broken).is_some() {
        return Err("a key with a broken signing SPKI was accepted".to_owned());
    }
    Ok(())
}

pub(crate) fn key_file_is_one_identity_per_root() -> Result<(), String> {
    let parent = temp_root()?;
    let first_root = root::Root::create(RootId::new(0, 0), parent.path()).str_err()?;
    let second_root = root::Root::create(RootId::new(0, 1), parent.path()).str_err()?;
    let first = first_root.load_identity().str_err()?;
    if first_root.load_identity().str_err()?.fingerprint() != first.fingerprint() {
        return Err("loading one root twice gave two identities".to_owned());
    }
    if second_root.load_identity().str_err()?.fingerprint() == first.fingerprint() {
        return Err("two roots gave one identity".to_owned());
    }
    let copy_root = root::Root::create(RootId::new(0, 2), parent.path()).str_err()?;
    first_root.copy_key_into(&copy_root).str_err()?;
    if copy_root.load_identity().str_err()?.fingerprint() != first.fingerprint() {
        return Err("a copy of a root did not give back the same identity".to_owned());
    }
    let original = copy_root
        .read_key(IDENTITY_KEY)
        .str_err()?
        .ok_or("the copied root has no identity record")?;
    let loaded = keyfile::load_or_create(&*copy_root.storage()).str_err()?;
    if loaded.fingerprint() != first.fingerprint()
        || copy_root.read_key(IDENTITY_KEY).str_err()?.as_deref() != Some(original.as_slice())
    {
        return Err("load_or_create replaced an existing identity record".to_owned());
    }
    if copy_root.read_key(IDENTITY_KEY).str_err()? != Some(original) {
        return Err("refusing to replace the identity record rewrote it".to_owned());
    }
    if copy_root.load_identity().str_err()?.fingerprint() != first.fingerprint() {
        return Err("an identity record that refused replacement gave another machine".to_owned());
    }
    // Deleting the identity record and all other state is the one deliberate way to become a
    // new machine; it is the operator's act and a fresh record is minted only when nothing else
    // remains.
    first_root.delete_key(IDENTITY_KEY).str_err()?;
    let replaced = first_root.load_identity().str_err()?;
    if replaced.fingerprint() == first.fingerprint() {
        return Err("a re-created identity record kept its identity".to_owned());
    }
    let first_resolved = resolved(first_root.path())?;
    let bytes = fs::read(FileStorage::identity_file(&first_resolved)).str_err()?;
    // The format is the permanent contract: the 20-byte magic, one tag byte, the signing seed,
    // the encryption secret and the composite public key.
    if bytes.len() != KEY_FILE_BYTES {
        return Err(format!(
            "the key record is {} bytes, not the {KEY_FILE_BYTES} of the container",
            bytes.len()
        ));
    }
    if bytes.get(KEY_FILE_MAGIC.len()) != Some(&2) {
        return Err(format!(
            "the key record's tag byte is {:?}, not 2",
            bytes.get(KEY_FILE_MAGIC.len())
        ));
    }
    if key_file_name(&bytes) != Some(replaced.fingerprint()) {
        return Err("the record written for a new identity is not that identity's key".to_owned());
    }
    let missing = parent.path().join("no-such-root");
    match FileStorage::open(&missing) {
        Err(FileStorageError::RootMissing { path }) if path == missing => {}
        other => {
            return Err(format!(
                "a missing storage root was answered {other:?}, not as root-missing"
            ));
        }
    }
    if missing.exists() {
        return Err("the library created a storage root of its own".to_owned());
    }
    let helper_root = temp_root()?;
    let helper_resolved = resolved(helper_root.path())?;
    let helper_records = FileStorage::records_dir(&helper_resolved);
    let helper_record = FileStorage::record_file(&helper_resolved, IDENTITY_KEY);
    let helper_lock = FileStorage::lock_file(&helper_resolved);
    let helper_identity = FileStorage::identity_file(&helper_resolved);
    if helper_records != helper_resolved.join("records")
        || helper_record != helper_identity
        || helper_record.parent() != Some(helper_records.as_path())
        || FileStorage::record_key(&helper_record).as_deref() != Some(IDENTITY_KEY)
        || helper_lock != helper_resolved.join("lock")
        || helper_records.exists()
        || helper_record.exists()
        || helper_lock.exists()
        || fs::read_dir(helper_root.path()).str_err()?.next().is_some()
    {
        return Err(
            "the storage path helpers named the wrong files or created something".to_owned(),
        );
    }

    let sim = Sim::new().map_err(io_error)?;
    let template = sim.machine().map_err(io_error)?;
    let state_root = temp_root()?;
    let state_resolved = resolved(state_root.path())?;
    let state_storage: Arc<dyn Storage> = Arc::new(
        FileStorage::open(&state_resolved)
            .map_err(|error| format!("a state-without-key root did not open: {error}"))?,
    );
    let peer_hex = "1".repeat(64);
    let peer_id = PeerId::from_hex(&peer_hex).ok_or("a peer id is 64 hex digits")?;
    let state_records = [
        (keys::peer(&peer_id), b"a peer record".as_slice()),
        (keys::message_meta(&peer_id), b"a queued message".as_slice()),
        (
            keys::action_executed(&peer_id, 0),
            b"a remembered action".as_slice(),
        ),
        ("unknown-record".to_owned(), b"an unknown record".as_slice()),
    ];
    for (key, bytes) in &state_records {
        state_storage.write(key, bytes).str_err()?;
    }
    let refusal = match open_machine_on(&sim, &template, Arc::clone(&state_storage)) {
        Err(error) => error,
        Ok(_) => {
            return Err(
                "a root whose identity record was missing over existing state opened as a new \
                 machine"
                    .to_owned(),
            );
        }
    };
    let found = match &refusal {
        MachineError::Identity(KeyFileError::StateWithoutKey { found }) if found.len() == 4 => {
            found.clone()
        }
        other => {
            return Err(format!(
                "a missing identity record over existing state was refused as {other:?}, not as \
                 state without its identity"
            ));
        }
    };
    let message = refusal.to_string();
    if !message.contains(&format!("`{IDENTITY_KEY}`"))
        || !message.contains(&found.join("; "))
        || !message.contains("restore")
        || !message.contains("delete")
    {
        return Err(format!(
            "the missing-key refusal does not name the record key, the found state and the next \
             step: `{message}`"
        ));
    }
    if found
        .iter()
        .filter(|entry| entry.contains("record(s)"))
        .count()
        != 3
        || !found.iter().any(|entry| entry.contains("unknown-record"))
    {
        return Err(format!(
            "the missing-key refusal found `{found:?}`, not each kind of state"
        ));
    }
    if FileStorage::identity_file(&state_resolved).exists()
        || state_storage.read(IDENTITY_KEY).str_err()?.is_some()
    {
        return Err("a missing key over existing state still minted a second identity".to_owned());
    }
    for (key, _) in &state_records {
        state_storage.delete(key).str_err()?;
    }
    if FileStorage::identity_file(&state_resolved).exists() {
        return Err("deleting the other records minted a key before the open".to_owned());
    }
    if open_machine_on(&sim, &template, Arc::clone(&state_storage)).is_err() {
        return Err("a cleared storage did not mint its first identity".to_owned());
    }
    if !FileStorage::identity_file(&state_resolved).exists() {
        return Err("a cleared storage opened without minting an identity record".to_owned());
    }

    // A root left by the old journal layout is refused, naming what is there, and nothing is
    // migrated or created.
    let old_root = temp_root()?;
    let old_resolved = resolved(old_root.path())?;
    let old_peer = "2".repeat(64);
    for (dir, name, bytes) in [
        (
            "peers",
            format!("{old_peer}.record"),
            b"a peer record".as_slice(),
        ),
        (
            "messages",
            format!("{old_peer}.messages"),
            b"a queued message".as_slice(),
        ),
        (
            "actions",
            format!("{old_peer}.actions"),
            b"a remembered action".as_slice(),
        ),
    ] {
        fs::create_dir_all(old_root.path().join(dir)).str_err()?;
        root::write_private(&old_root.path().join(dir).join(name), bytes).str_err()?;
    }
    root::write_private(&old_root.path().join(keyfile::FILE_NAME), b"an old key").str_err()?;
    let old_refusal = match FileStorage::open(old_root.path()) {
        Err(error) => error,
        Ok(_) => {
            return Err("a root in the old journal layout was opened as this build's store".into());
        }
    };
    match &old_refusal {
        FileStorageError::OldLayout { root: named, found }
            if *named == old_resolved
                && found.len() == 4
                && found[0] == keyfile::FILE_NAME
                && found[1].contains("1 peer record file(s)")
                && found[2].contains("1 message queue file(s)")
                && found[3].contains("1 action memory file(s)") => {}
        other => {
            return Err(format!(
                "an old-layout root was refused as {other:?}, not naming its old records"
            ));
        }
    }
    let old_message = old_refusal.to_string();
    if !old_message.contains("old file layout")
        || !old_message.contains(&old_resolved.display().to_string())
        || !old_message.contains(keyfile::FILE_NAME)
        || !old_message.contains("Delete")
        || !old_refusal.person_can_help()
        || old_refusal.retry() != Retry::Never
    {
        return Err(format!(
            "the old-layout refusal does not name the root, what it found and the repair: \
             `{old_message}`"
        ));
    }
    if FileStorage::records_dir(old_root.path()).exists() {
        return Err("refusing an old-layout root created the records directory".to_owned());
    }

    // Empty old directories, old locks and temporaries and an audit log are inert.
    let inert_root = temp_root()?;
    let inert_resolved = resolved(inert_root.path())?;
    for dir in ["peers", "messages", "actions"] {
        fs::create_dir_all(inert_root.path().join(dir)).str_err()?;
    }
    for lock in ["peers/lock", "messages/lock", "actions/lock"] {
        root::write_private(&inert_root.path().join(lock), b"").str_err()?;
    }
    for temp in [
        "peers/.peer.a1B2c3",
        "messages/.messages.a1B2c3",
        "actions/.actions.a1B2c3",
    ] {
        root::write_private(&inert_root.path().join(temp), b"temporary").str_err()?;
    }
    root::write_private(&inert_root.path().join("audit.log"), b"an audit entry").str_err()?;
    let legacy_identity_temp = ".identity.key.a1B2c3";
    root::write_private(&inert_root.path().join(legacy_identity_temp), b"temporary").str_err()?;
    let inert_storage = match FileStorage::open(&inert_resolved) {
        Ok(storage) => storage,
        Err(error) => {
            return Err(format!(
                "a root with only inert old leftovers was refused: {error}"
            ));
        }
    };
    if open_machine_on(&sim, &template, Arc::new(inert_storage)).is_err() {
        return Err("a root with only inert old leftovers did not open".to_owned());
    }
    if !FileStorage::identity_file(&inert_resolved).exists() {
        return Err("an inert old root did not mint its identity record".to_owned());
    }
    if !inert_root.path().join(legacy_identity_temp).exists() {
        return Err("a leftover old identity temporary was swept".to_owned());
    }

    // Leftover record temporaries are swept in the records directory and, when configured, in
    // the shared temporary directory under this root's scope; another root's temporaries and
    // old identity temporaries are left alone.
    let swept_root = temp_root()?;
    let swept_resolved = resolved(swept_root.path())?;
    let swept_storage = FileStorage::open(&swept_resolved)
        .map_err(|error| format!("a root for the sweep did not open: {error}"))?;
    swept_storage
        .write("seed", b"seed")
        .map_err(|error| format!("seeding a root for the sweep failed: {error}"))?;
    swept_storage
        .delete("seed")
        .map_err(|error| format!("clearing a root for the sweep failed: {error}"))?;
    drop(swept_storage);
    let swept_records = FileStorage::records_dir(&swept_resolved);
    let own_sibling_temp = ".record.a1B2c3";
    root::write_private(&swept_records.join(own_sibling_temp), b"temporary").str_err()?;
    let temp_dir = temp_root()?;
    let other_root = temp_root()?;
    let other_resolved = resolved(other_root.path())?;
    let own_scope = staging_scope(&swept_resolved);
    let other_scope = staging_scope(&other_resolved);
    let own_scoped_temp = format!(".record.{own_scope}.d4E5f6");
    let foreign_scoped_temp = format!(".record.{other_scope}.x9Y8z7");
    let unscoped_in_temp = ".record.z9Y8x7".to_owned();
    for name in [&own_scoped_temp, &foreign_scoped_temp, &unscoped_in_temp] {
        root::write_private(&temp_dir.path().join(name), b"temporary").str_err()?;
    }
    let swept_legacy_temp = ".identity.key.a1B2c3";
    root::write_private(&swept_root.path().join(swept_legacy_temp), b"temporary").str_err()?;
    let _swept_storage = FileStorage::open_with_temp_dir(&swept_resolved, temp_dir.path())
        .map_err(|error| {
            format!("an open with a configured temporary directory failed: {error}")
        })?;
    if swept_records.join(own_sibling_temp).exists() {
        return Err("the open left a record temporary in the records directory".to_owned());
    }
    if temp_dir.path().join(&own_scoped_temp).exists() {
        return Err("the open left this root's temporary in the temporary directory".to_owned());
    }
    for kept in [
        temp_dir.path().join(&foreign_scoped_temp),
        temp_dir.path().join(&unscoped_in_temp),
        swept_root.path().join(swept_legacy_temp),
    ] {
        if !kept.exists() {
            return Err(format!(
                "the open swept {}, which is not this root's record temporary",
                kept.display()
            ));
        }
    }

    // A temporary that cannot be removed is a startup finding and reaches the machine's trouble.
    #[cfg(unix)]
    {
        let fault_root = temp_root()?;
        let fault_resolved = resolved(fault_root.path())?;
        {
            let storage = FileStorage::open(&fault_resolved)
                .map_err(|error| format!("a root for the sweep fault did not open: {error}"))?;
            keyfile::load_or_create(&storage).str_err()?;
        }
        let fault_records = FileStorage::records_dir(&fault_resolved);
        let fault_temp = ".record.q1W2e3";
        root::write_private(&fault_records.join(fault_temp), b"temporary").str_err()?;
        set_mode(&fault_records, 0o500)?;
        let fault_storage = match FileStorage::open(&fault_resolved) {
            Ok(storage) => storage,
            Err(error) => {
                set_mode(&fault_records, 0o700)?;
                return Err(format!(
                    "an open with an unsweepable temporary was refused: {error}"
                ));
            }
        };
        let fault_path = fault_records.join(fault_temp);
        let findings = fault_storage.findings();
        if findings.is_empty()
            || !findings.iter().any(|finding| {
                finding
                    .to_string()
                    .contains(&fault_path.display().to_string())
                    && finding.to_string().contains("could not be removed")
            })
        {
            set_mode(&fault_records, 0o700)?;
            return Err(format!(
                "an unsweepable temporary was not reported as a finding: {findings:?}"
            ));
        }
        set_mode(&fault_records, 0o700)?;
        let machine = match open_machine_on(&sim, &template, Arc::new(fault_storage)) {
            Ok(machine) => machine,
            Err(error) => {
                return Err(format!(
                    "a machine open with a startup finding was refused: {error}"
                ));
            }
        };
        let trouble = machine
            .state()
            .trouble
            .ok_or("the startup finding was not reported in the machine's trouble")?
            .to_string();
        if !trouble.contains(&fault_path.display().to_string())
            || !trouble.contains("could not be removed")
        {
            return Err(format!(
                "the startup finding reached trouble as `{trouble}`, not naming the temporary"
            ));
        }
    }

    // The temporary directory must exist, is judged like the root and must share its filesystem.
    let missing_root = temp_root()?;
    let missing_temp = missing_root.path().join("no-such-temp");
    match FileStorage::open_with_temp_dir(missing_root.path(), &missing_temp) {
        Err(FileStorageError::TempDir(DirectoryError::Missing { path }))
            if path == missing_temp => {}
        other => {
            return Err(format!(
                "a missing temporary directory was answered {other:?}, not as missing"
            ));
        }
    }
    if FileStorage::records_dir(missing_root.path()).exists()
        || fs::read_dir(missing_root.path())
            .str_err()?
            .next()
            .is_some()
    {
        return Err("a missing temporary directory left state or minted a key".to_owned());
    }
    let different = FileStorageError::TempDirDifferentFilesystem {
        root: Path::new("/state").to_owned(),
        temporary: Path::new("/elsewhere").to_owned(),
    };
    let message = different.to_string();
    if !message.contains("different filesystem")
        || !message.contains("/state")
        || !message.contains("/elsewhere")
        || different.person_can_help()
    {
        return Err(format!(
            "the cross-filesystem refusal does not name both directories clearly: `{message}`"
        ));
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::os::unix::fs::MetadataExt;
        let shm = Path::new("/dev/shm");
        if shm.is_dir() {
            let root = temp_root()?;
            let root_dev = fs::metadata(root.path())
                .map(|metadata| metadata.dev())
                .ok();
            let shm_dev = fs::metadata(shm).map(|metadata| metadata.dev()).ok();
            if root_dev.is_some() && root_dev != shm_dev {
                let other_fs = tempfile::Builder::new()
                    .prefix("mahbot-other-fs")
                    .tempdir_in(shm)
                    .map_err(io_error)?;
                let resolved_root = resolved(root.path())?;
                let resolved_other = resolved(other_fs.path())?;
                match FileStorage::open_with_temp_dir(root.path(), other_fs.path()) {
                    Err(FileStorageError::TempDirDifferentFilesystem {
                        root: got_root,
                        temporary,
                    }) if got_root == resolved_root && temporary == resolved_other => {}
                    Err(other) => {
                        return Err(format!(
                            "a temporary directory on another filesystem was refused as \
                             {other:?}"
                        ));
                    }
                    Ok(_) => {
                        return Err(
                            "a temporary directory on another filesystem was accepted".to_owned()
                        );
                    }
                }
                if FileStorage::records_dir(root.path()).exists()
                    || fs::read_dir(root.path()).str_err()?.next().is_some()
                {
                    return Err(
                        "a cross-filesystem temporary refusal left state or minted a key"
                            .to_owned(),
                    );
                }
            }
        }
    }

    // A staged write lands in the configured temporary directory.
    let write_root = temp_root()?;
    let write_temp = temp_root()?;
    let write_storage: Arc<dyn Storage> = Arc::new(
        FileStorage::open_with_temp_dir(write_root.path(), write_temp.path())
            .map_err(|error| format!("a staged-write storage did not open: {error}"))?,
    );
    let machine = open_machine_on(&sim, &template, Arc::clone(&write_storage))
        .map_err(|error| format!("an open for a staged write failed: {error}"))?;
    let detached = root::detached_identity().str_err()?;
    let peer_key = detached.public_key();
    let staged_peer_id = peer_key.fingerprint();
    let records = RecordStore::open(Arc::clone(&write_storage), Limits::default())
        .map_err(|error| format!("a record store for a staged write did not open: {error}"))?;
    records
        .record_pairing(
            peer_key,
            Timestamp::from_unix_seconds(1),
            &PAIR_SECRET,
            &records.epoch(&(peer_key).fingerprint()),
        )
        .map_err(|error| format!("a record store did not write a pairing: {error}"))?;
    let binding =
        |label: &str| -> Result<Binding, String> { Ok(Binding::new(Label::new(label).str_err()?)) };
    if let Err(error) = machine.rights().bind(&staged_peer_id, binding("one")?) {
        return Err(format!(
            "a record write with the temporary directory present failed: {error}"
        ));
    }
    fs::remove_dir_all(write_temp.path()).str_err()?;
    if machine
        .rights()
        .bind(&staged_peer_id, binding("two")?)
        .is_ok()
    {
        return Err(
            "a record write succeeded after the configured temporary directory was gone; the \
             write did not stage there"
                .to_owned(),
        );
    }

    #[cfg(unix)]
    {
        let private_root = temp_root()?;
        let sharing_temp = temp_root()?;
        set_mode(sharing_temp.path(), 0o775)?;
        let refusal =
            match FileStorage::open_with_temp_dir(private_root.path(), sharing_temp.path()) {
                Err(error) => error,
                Ok(_) => {
                    return Err(
                        "a temporary directory other accounts can write in was accepted".to_owned(),
                    );
                }
            };
        match &refusal {
            FileStorageError::TempDir(DirectoryError::Refused(inner))
                if inner.path() == resolved(sharing_temp.path())?
                    && inner
                        .reason()
                        .fact()
                        .contains("group or other permission bits") => {}
            other => {
                return Err(format!(
                    "a writable temporary directory was refused as {other:?}"
                ));
            }
        }
        let message = refusal.to_string();
        if !message.starts_with("the temporary directory ") || !message.contains("is not private") {
            return Err(format!(
                "the temporary-directory refusal does not name it as the temporary directory: \
                 `{message}`"
            ));
        }
        if FileStorage::records_dir(private_root.path()).exists()
            || fs::read_dir(private_root.path())
                .str_err()?
                .next()
                .is_some()
        {
            return Err("a refused temporary directory left state or minted a key".to_owned());
        }
        set_mode(sharing_temp.path(), 0o700)?;

        // The storage root is resolved once at open; retargeting the link does not move it.
        let target = temp_root()?;
        let elsewhere = temp_root()?;
        let holder = temp_root()?;
        let link = holder.path().join("machine");
        std::os::unix::fs::symlink(target.path(), &link).str_err()?;
        let link_storage = match FileStorage::open(&link) {
            Ok(storage) => storage,
            Err(error) => {
                return Err(format!(
                    "a storage opened through a symlinked root was refused: {error}"
                ));
            }
        };
        let machine = match open_machine_on(&sim, &template, Arc::new(link_storage)) {
            Ok(machine) => machine,
            Err(error) => {
                return Err(format!(
                    "a machine opened through a symlinked root was refused: {error}"
                ));
            }
        };
        let fingerprint = machine.identity();
        let target_resolved = resolved(target.path())?;
        let elsewhere_resolved = resolved(elsewhere.path())?;
        if !FileStorage::identity_file(&target_resolved).exists() {
            return Err(
                "opening through a symlinked root did not mint the key in the target".to_owned(),
            );
        }
        if FileStorage::identity_file(&elsewhere_resolved).exists() {
            return Err("opening through a symlinked root wrote elsewhere".to_owned());
        }
        fs::remove_file(&link).str_err()?;
        std::os::unix::fs::symlink(elsewhere.path(), &link).str_err()?;
        // The running machine keeps the target it resolved at open: a damaged peer record in that
        // target is seen, not the retargeted link's fresh root.
        let probe_hex = "1".repeat(64);
        let probe_id = PeerId::from_hex(&probe_hex).ok_or("a peer id is 64 hex digits")?;
        let probe = Fingerprint::from_hex(&probe_hex).ok_or("a fingerprint is 64 hex digits")?;
        let record_at = FileStorage::record_file(&target_resolved, &keys::peer(&probe_id));
        root::write_private(&record_at, b"not a record").str_err()?;
        if machine.claim(&probe).is_ok() {
            return Err(
                "the machine read the retargeted link's record store, not its resolved target"
                    .to_owned(),
            );
        }
        fs::remove_file(&record_at).str_err()?;
        if machine.identity() != fingerprint {
            return Err("retargeting the link changed the running machine's identity".to_owned());
        }
        let second_storage = match FileStorage::open(&link) {
            Ok(storage) => storage,
            Err(error) => {
                return Err(format!(
                    "a storage opened through a retargeted symlink was refused: {error}"
                ));
            }
        };
        let second = match open_machine_on(&sim, &template, Arc::new(second_storage)) {
            Ok(machine) => machine,
            Err(error) => {
                return Err(format!(
                    "a machine opened through a retargeted symlink was refused: {error}"
                ));
            }
        };
        if second.identity() == fingerprint {
            return Err(
                "a second open through the retargeted link reused the first target's identity"
                    .to_owned(),
            );
        }
        if !FileStorage::identity_file(&elsewhere_resolved).exists()
            || !FileStorage::identity_file(&target_resolved).exists()
        {
            return Err(
                "retargeting the link moved the key instead of resolving the new target".to_owned(),
            );
        }
    }
    attachments_directory_is_judged(&sim, &template)?;
    Ok(())
}

/// A configured attachments directory is resolved and judged at open like the storage root: it
/// must exist, it is never created or written into at open, and another account's write bit is
/// refused naming the attachments directory or its holder.
fn attachments_directory_is_judged(
    sim: &Sim,
    template: &crate::machine::Machine,
) -> Result<(), String> {
    let parent = temp_root()?;
    let mut next = 0u64;
    let mut fresh_storage = || -> Result<Arc<dyn Storage>, String> {
        let root = root::Root::create_memory(RootId::new(0, next), parent.path()).str_err()?;
        next += 1;
        Ok(root.storage())
    };
    let open_with_attachments = |storage: Arc<dyn Storage>, attachments: &Path| {
        let config = Runner::config(
            sim,
            None,
            template,
            storage,
            Supplies::default(),
            None,
            None,
            Limits::default(),
            Transport::default(),
            sim.clock().runtime(),
        )
        .attachments(attachments.to_owned());
        block_on(async { Machine::open(config) })
    };
    let untouched = |storage: &Arc<dyn Storage>| -> Result<bool, String> {
        Ok(storage.list("").str_err()?.is_empty()
            && storage.read(IDENTITY_KEY).str_err()?.is_none())
    };
    let missing_attachments_root = fresh_storage()?;
    let missing_attachments = parent.path().join("no-such-attachments");
    match open_with_attachments(Arc::clone(&missing_attachments_root), &missing_attachments) {
        Err(MachineError::Attachments(DirectoryError::Missing { path }))
            if path == missing_attachments => {}
        Err(other) => {
            return Err(format!(
                "a missing attachments directory was answered {other:?}, not as missing"
            ));
        }
        Ok(_) => return Err("a missing attachments directory was accepted".to_owned()),
    }
    if !untouched(&missing_attachments_root)? {
        return Err("a missing attachments directory left state or minted a key".to_owned());
    }
    let file_attachments_root = fresh_storage()?;
    let file_attachments = parent.path().join("not-a-directory");
    fs::write(&file_attachments, b"not a directory").str_err()?;
    match open_with_attachments(file_attachments_root, &file_attachments) {
        Err(MachineError::Attachments(DirectoryError::Missing { path }))
            if path == file_attachments => {}
        Err(other) => {
            return Err(format!(
                "a file configured as the attachments directory was answered {other:?}"
            ));
        }
        Ok(_) => {
            return Err("a file configured as the attachments directory was accepted".to_owned());
        }
    }
    let valid_attachments_storage = fresh_storage()?;
    let valid_attachments = temp_root()?;
    match open_with_attachments(
        Arc::clone(&valid_attachments_storage),
        valid_attachments.path(),
    ) {
        Ok(_) => {}
        Err(error) => {
            return Err(format!(
                "an open with a valid attachments directory failed: {error}"
            ));
        }
    }
    if valid_attachments_storage
        .read(IDENTITY_KEY)
        .str_err()?
        .is_none()
        || fs::read_dir(valid_attachments.path())
            .str_err()?
            .next()
            .is_some()
    {
        return Err(
            "a valid attachments directory was not accepted or was written into at open".to_owned(),
        );
    }
    #[cfg(unix)]
    {
        let sharing_storage = fresh_storage()?;
        let sharing_attachments = temp_root()?;
        set_mode(sharing_attachments.path(), 0o775)?;
        let refusal =
            match open_with_attachments(Arc::clone(&sharing_storage), sharing_attachments.path()) {
                Err(error) => error,
                Ok(_) => {
                    return Err(
                        "an attachments directory other accounts can write in was accepted"
                            .to_owned(),
                    );
                }
            };
        match &refusal {
            MachineError::Attachments(DirectoryError::Refused(inner))
                if inner.path() == resolved(sharing_attachments.path())?
                    && inner
                        .reason()
                        .fact()
                        .contains("group or other permission bits") => {}
            other => {
                return Err(format!(
                    "a writable attachments directory was refused as {other:?}"
                ));
            }
        }
        let message = refusal.to_string();
        if !message.starts_with("the attachments directory ") || !message.contains("is not private")
        {
            return Err(format!(
                "the attachments-directory refusal does not name it as the attachments \
                 directory: `{message}`"
            ));
        }
        if !untouched(&sharing_storage)? {
            return Err("a refused attachments directory left state or minted a key".to_owned());
        }
        set_mode(sharing_attachments.path(), 0o700)?;

        let holder_storage = fresh_storage()?;
        let holder = temp_root()?;
        let shared_parent = holder.path().join("shared");
        fs::create_dir(&shared_parent).str_err()?;
        set_mode(&shared_parent, 0o777)?;
        let held_attachments = shared_parent.join("attachments");
        fs::create_dir(&held_attachments).str_err()?;
        set_mode(&held_attachments, 0o700)?;
        let refusal = match open_with_attachments(Arc::clone(&holder_storage), &held_attachments) {
            Err(error) => error,
            Ok(_) => {
                return Err(
                    "an attachments directory under a parent others can write in was accepted"
                        .to_owned(),
                );
            }
        };
        match &refusal {
            MachineError::Attachments(DirectoryError::Refused(inner))
                if inner.path() == resolved(&shared_parent)? => {}
            other => {
                return Err(format!(
                    "an attachments directory under a writable parent was refused as {other:?}"
                ));
            }
        }
        let message = refusal.to_string();
        if !message.starts_with("the directory that holds the attachments directory ")
            || !message.contains("is not private")
        {
            return Err(format!(
                "the attachments-holder refusal does not name the holder directory: `{message}`"
            ));
        }
        if !untouched(&holder_storage)? {
            return Err("a refused attachments holder left state or minted a key".to_owned());
        }
    }
    Ok(())
}

pub(crate) fn key_file_is_created_once_under_race() -> Result<(), String> {
    for round in 0..8 {
        let root = temp_root()?;
        let resolved_root = resolved(root.path())?;
        let storage = FileStorage::open(&resolved_root)
            .map_err(|error| format!("round {round}: the storage root did not open: {error}"))?;
        let record_path = FileStorage::identity_file(&resolved_root);
        let finished = AtomicBool::new(false);
        let (outcomes, seen) = std::thread::scope(|scope| {
            let observer = scope.spawn(|| {
                let mut seen: Option<Vec<u8>> = None;
                let sample = |seen: &mut Option<Vec<u8>>| match storage.read(IDENTITY_KEY) {
                    Ok(Some(bytes)) => match seen {
                        Some(first) if *first != bytes => Err(format!(
                            "round {round}: the record at the key's path changed while it was \
                             watched"
                        )),
                        Some(_) => Ok(()),
                        None => {
                            *seen = Some(bytes);
                            Ok(())
                        }
                    },
                    Ok(None) => Ok(()),
                    Err(error) => Err(error.to_string()),
                };
                while !finished.load(Ordering::Acquire) {
                    sample(&mut seen)?;
                    std::thread::yield_now();
                }
                sample(&mut seen)?;
                Ok(seen)
            });
            let creators: Vec<_> = (0..2)
                .map(|_| scope.spawn(|| keyfile::load_or_create(&storage).str_err()))
                .collect();
            let outcomes: Vec<Result<Identity, String>> = creators
                .into_iter()
                .map(|creator| match creator.join() {
                    Ok(outcome) => outcome,
                    Err(_) => Err(format!("round {round}: a creator thread panicked")),
                })
                .collect();
            finished.store(true, Ordering::Release);
            let seen = match observer.join() {
                Ok(seen) => seen,
                Err(_) => Err(format!("round {round}: the observer thread panicked")),
            };
            (outcomes, seen)
        });
        let mut fingerprints = Vec::new();
        for outcome in outcomes {
            fingerprints.push(outcome?.fingerprint());
        }
        let Some(observed) = seen? else {
            return Err(format!(
                "round {round}: no key was ever observed during the creation"
            ));
        };
        if fingerprints[0] != fingerprints[1] {
            return Err(format!(
                "round {round}: two racing creators minted two identities"
            ));
        }
        if keyfile::load_or_create(&storage).str_err()?.fingerprint() != fingerprints[0] {
            return Err(format!(
                "round {round}: the published key is not the one the creators hold"
            ));
        }
        if key_file_name(&observed) != Some(fingerprints[0]) {
            return Err(format!(
                "round {round}: a reader observed something that is not the published key ({} \
                 bytes)",
                observed.len()
            ));
        }
        if storage.list("").str_err()? != vec![IDENTITY_KEY.to_owned()] {
            return Err(format!(
                "round {round}: the storage holds {:?}, not one identity record",
                storage.list("").str_err()?
            ));
        }
        let left: Vec<String> = fs::read_dir(FileStorage::records_dir(&resolved_root))
            .str_err()?
            .map(|entry| {
                entry
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .str_err()
            })
            .collect::<Result<_, _>>()?;
        let key_name = record_path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .ok_or("the identity record's path has no file name")?;
        if left != [key_name] {
            return Err(format!(
                "round {round}: the records directory holds {left:?}, not one identity record"
            ));
        }
        if storage.read(IDENTITY_KEY).str_err()?.as_deref() != Some(observed.as_slice()) {
            return Err(format!(
                "round {round}: the stored identity record is not the bytes a reader observed"
            ));
        }
        if keyfile::load_or_create(&storage).str_err()?.fingerprint() != fingerprints[0]
            || storage.read(IDENTITY_KEY).str_err()?.as_deref() != Some(observed.as_slice())
        {
            return Err(format!(
                "round {round}: minting again replaced the existing identity record"
            ));
        }
    }
    Ok(())
}

/// Unix only: the states are a mode, a link and a directory; a Windows host has none of them in
/// these terms.
#[cfg(unix)]
pub(crate) fn key_file_refuses_other_readers() -> Result<(), String> {
    let root = temp_root()?;
    let resolved_root = resolved(root.path())?;
    let path = FileStorage::identity_file(&resolved_root);
    let storage = FileStorage::open(&resolved_root)
        .map_err(|error| format!("the storage root did not open: {error}"))?;
    let identity = keyfile::load_or_create(&storage).str_err()?;
    let key = fs::read(&path).str_err()?;
    if let Some(mode) = insecure_mode(&path) {
        return Err(format!(
            "a fresh identity record is readable by others (mode {mode:03o})"
        ));
    }
    let original_mode = {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(&path).str_err()?.permissions().mode() & 0o777
    };
    let sim = Sim::new().map_err(io_error)?;
    let template = sim.machine().map_err(io_error)?;
    let path_text = path.display().to_string();
    for mode in [0o644, 0o640, 0o604, 0o700, 0o400] {
        set_mode(&path, mode)?;
        // Opening the storage does not inspect an existing record's mode; reading it does.
        let reopened = match FileStorage::open(&resolved_root) {
            Ok(reopened) => reopened,
            Err(error) => {
                return Err(format!(
                    "opening a storage beside a record of mode {mode:03o} failed: {error}"
                ));
            }
        };
        let expected_refusal = mode & 0o077 != 0;
        match (expected_refusal, keyfile::load_or_create(&reopened)) {
            (true, Err(KeyFileError::Store { key: at, source })) if at == IDENTITY_KEY => {
                if !source.detail().contains(&path_text)
                    || !source.detail().contains("group or other permission bits")
                {
                    return Err(format!(
                        "mode {mode:03o} was refused without naming the path and fact: `{}`",
                        source.detail()
                    ));
                }
                if fs::read(&path).str_err()? != key {
                    return Err(format!(
                        "refusing mode {mode:03o} rewrote the identity record; a refusal must \
                         never re-key"
                    ));
                }
                let storage_arc: Arc<dyn Storage> = Arc::new(reopened.clone());
                match open_machine_on(&sim, &template, storage_arc) {
                    Err(MachineError::Identity(KeyFileError::Store { key: at, source }))
                        if at == IDENTITY_KEY =>
                    {
                        if !source.detail().contains(&path_text)
                            || !source.detail().contains("group or other permission bits")
                        {
                            return Err(format!(
                                "a machine open over mode {mode:03o} was refused without naming \
                                 the path and fact: `{}`",
                                source.detail()
                            ));
                        }
                    }
                    Err(error) => {
                        return Err(format!(
                            "a machine opened over an identity record of mode {mode:03o} answered \
                             {error}, not a store refusal"
                        ));
                    }
                    Ok(_) => {
                        return Err(format!(
                            "a machine opened over an identity record of mode {mode:03o}"
                        ));
                    }
                }
                if fs::read(&path).str_err()? != key {
                    return Err(format!(
                        "a machine refusing mode {mode:03o} minted or replaced the identity"
                    ));
                }
            }
            (false, Ok(found)) if found.fingerprint() == identity.fingerprint() => {}
            (false, other) => {
                return Err(format!(
                    "the stricter mode {mode:03o} was refused: {other:?}"
                ));
            }
            (true, other) => {
                return Err(format!(
                    "mode {mode:03o} was not refused as a store failure: {other:?}"
                ));
            }
        }
    }
    set_mode(&path, original_mode)?;

    let elsewhere = temp_root()?;
    let target = elsewhere.path().join("identity-record.backup");
    fs::copy(&path, &target).str_err()?;
    fs::remove_file(&path).str_err()?;
    symlink(&target, &path)?;
    match keyfile::load_or_create(&storage) {
        Err(KeyFileError::Store { key: at, source })
            if at == IDENTITY_KEY
                && source
                    .detail()
                    .contains("it is a symbolic link, which is never followed") => {}
        other => {
            return Err(format!(
                "a symbolic link at the identity record was answered {other:?}, not a store \
                 refusal naming the link"
            ));
        }
    }
    fs::remove_file(&path).str_err()?;

    let never_written = elsewhere.path().join("never-written");
    symlink(&never_written, &path)?;
    match keyfile::load_or_create(&storage) {
        Err(KeyFileError::Store { key: at, source })
            if at == IDENTITY_KEY
                && source
                    .detail()
                    .contains("it is a symbolic link, which is never followed")
                && !never_written.exists() => {}
        other => {
            return Err(format!(
                "a record was written through a link, or the link was read as a record: {other:?}"
            ));
        }
    }
    fs::remove_file(&path).str_err()?;

    fs::create_dir(&path).str_err()?;
    match keyfile::load_or_create(&storage) {
        Err(KeyFileError::Store { key: at, source })
            if at == IDENTITY_KEY && source.detail().contains("it is not a regular file") => {}
        other => {
            return Err(format!(
                "a directory at the identity record was answered {other:?}, not a store refusal"
            ));
        }
    }
    fs::remove_dir(&path).str_err()?;
    Ok(())
}

/// Writing is what lets another account delete the key or a record; reading takes no pair away.
#[cfg(unix)]
pub(crate) fn a_root_others_can_write_is_refused() -> Result<(), String> {
    let holder = temp_root()?;
    set_mode(holder.path(), 0o700)?;
    let root = holder.path().join("root");
    fs::create_dir(&root).str_err()?;
    set_mode(&root, 0o775)?;
    let resolved_root = resolved(&root)?;
    let refusal = match FileStorage::open(&root) {
        Err(error @ FileStorageError::Root(_)) => error,
        other => {
            return Err(format!(
                "a root group or other accounts can write in was not refused: {other:?}"
            ));
        }
    };
    match &refusal {
        FileStorageError::Root(inner)
            if inner.path() == resolved_root
                && inner.reason().fact()
                    == "group or other permission bits let another account write in it (mode 0775)" =>
            {}
        other => {
            return Err(format!(
                "a root group or other accounts can write in was refused as {other:?}"
            ));
        }
    }
    let message = refusal.to_string();
    let command = format!("chmod 700 '{}'", resolved_root.display());
    if !message.starts_with(&format!(
        "the storage root {} is not private: ",
        resolved_root.display()
    )) || !message
        .contains("group or other permission bits let another account write in it (mode 0775)")
        || !message.contains(&command)
    {
        return Err(format!(
            "the refusal about a writable root does not name it, the fact and `{command}`: \
             `{message}`"
        ));
    }
    let left = fs::read_dir(&root).str_err()?.count();
    if left != 0 {
        return Err(format!(
            "a refused root holds {left} entries; nothing may be created in it"
        ));
    }
    set_mode(&root, 0o755)?;
    let storage = FileStorage::open(&root)
        .map_err(|error| format!("an accepted root did not open: {error}"))?;
    let identity = keyfile::load_or_create(&storage).str_err()?;
    if storage.list("").str_err()? != vec![IDENTITY_KEY.to_owned()]
        || !FileStorage::identity_file(&resolved_root).exists()
    {
        return Err("an accepted root did not gain exactly the identity record".to_owned());
    }

    // A records directory that another account can write in is refused at open.
    let insecure_holder = temp_root()?;
    let insecure_root = insecure_holder.path().join("root");
    fs::create_dir(&insecure_root).str_err()?;
    set_mode(&insecure_root, 0o700)?;
    let insecure_root_resolved = resolved(&insecure_root)?;
    let insecure_records = FileStorage::records_dir(&insecure_root_resolved);
    fs::create_dir(&insecure_records).str_err()?;
    set_mode(&insecure_records, 0o775)?;
    let refusal = match FileStorage::open(&insecure_root) {
        Err(error @ FileStorageError::Insecure { .. }) => error,
        other => {
            return Err(format!(
                "a records directory other accounts can write in was not refused: {other:?}"
            ));
        }
    };
    match &refusal {
        FileStorageError::Insecure { path, reason }
            if *path == insecure_records
                && reason.fact()
                    == "group or other permission bits let another account write in it (mode 0775)" =>
            {}
        other => {
            return Err(format!(
                "a writable records directory was refused as {other:?}"
            ));
        }
    }
    let message = refusal.to_string();
    if !message.contains(&insecure_records.display().to_string())
        || !message.contains("is not private")
        || !message.contains("group or other permission bits")
    {
        return Err(format!(
            "the records-directory refusal does not name it and the fact: `{message}`"
        ));
    }
    set_mode(&insecure_records, 0o700)?;
    if FileStorage::open(&insecure_root).is_err() {
        return Err("a records directory made private again was still refused".to_owned());
    }

    set_mode(&root, 0o700)?;
    let holder_resolved = resolved(holder.path())?;
    set_mode(holder.path(), 0o777)?;
    let refusal = match FileStorage::open(&root) {
        Err(error @ FileStorageError::Root(_)) => error,
        other => {
            return Err(format!(
                "a root held by a directory any account can write in was not refused: {other:?}"
            ));
        }
    };
    match &refusal {
        FileStorageError::Root(inner)
            if inner.path() == holder_resolved
                && inner.reason().fact()
                    == "an account other than its owner may create, remove or rename what is \
                        inside it (mode 0777)" => {}
        other => {
            return Err(format!(
                "a writable holder was refused as {other:?}, not as the directory that holds it"
            ));
        }
    }
    let message = refusal.to_string();
    let command = format!("chmod go-w '{}'", holder_resolved.display());
    if !message.starts_with(&format!(
        "the directory that holds the storage root {} is not private: ",
        holder_resolved.display()
    )) || !message.contains("an account other than its owner may create, remove or rename")
        || !message.contains(&command)
    {
        return Err(format!(
            "the refusal about a writable holder does not name it, the fact and `{command}`: \
             `{message}`"
        ));
    }
    set_mode(holder.path(), 0o1777)?;
    let unchanged = FileStorage::open(&root)
        .map_err(|error| format!("a root under a sticky holder did not open: {error}"))?;
    if keyfile::load_or_create(&unchanged).str_err()?.fingerprint() != identity.fingerprint() {
        return Err(
            "a root under a sticky holder did not read back as the same machine".to_owned(),
        );
    }
    Ok(())
}

pub(crate) fn key_file_refuses_a_broken_key() -> Result<(), String> {
    let root = temp_root()?;
    let resolved_root = resolved(root.path())?;
    let path = FileStorage::identity_file(&resolved_root);
    let storage = FileStorage::open(&resolved_root)
        .map_err(|error| format!("the storage root did not open: {error}"))?;
    let identity = keyfile::load_or_create(&storage).str_err()?;
    let intact = fs::read(&path).str_err()?;
    let sim = Sim::new().map_err(io_error)?;
    let template = sim.machine().map_err(io_error)?;
    let storage: Arc<dyn Storage> = Arc::new(storage);
    let check = |bytes: &[u8], expected: Malformed, what: &str| -> Result<(), String> {
        root::write_private(&path, bytes).str_err()?;
        match keyfile::load_or_create(&*storage) {
            Err(KeyFileError::Malformed { key, reason })
                if key == IDENTITY_KEY && reason == expected => {}
            other => {
                return Err(format!(
                    "{what} was answered {other:?}, not as malformed {expected:?}"
                ));
            }
        }
        if fs::read(&path).str_err()? != bytes {
            return Err(format!("refusing {what} rewrote the identity record"));
        }
        let refused = match open_machine_on(&sim, &template, Arc::clone(&storage)) {
            Err(error) => error,
            Ok(_) => return Err(format!("a machine opened over {what}")),
        };
        let text = refused.to_string();
        match refused {
            MachineError::Identity(KeyFileError::Malformed { key, reason })
                if key == IDENTITY_KEY && reason == expected => {}
            other => {
                return Err(format!(
                    "a machine open over {what} answered {other:?}, not a malformed identity"
                ));
            }
        }
        if !text.contains(&format!("`{IDENTITY_KEY}`")) {
            return Err(format!(
                "the refusal of {what} does not name the identity record: `{text}`"
            ));
        }
        if fs::read(&path).str_err()? != bytes {
            return Err(format!(
                "a machine refusing {what} minted or replaced the identity"
            ));
        }
        Ok(())
    };
    check(&[], Malformed::Empty, "an empty identity record")?;
    check(
        &[0u8; 48],
        Malformed::NotAKey { bytes: 48 },
        "48 bytes of nonsense",
    )?;
    check(
        b"not a key",
        Malformed::NotAKey { bytes: 9 },
        "nine nonsense bytes",
    )?;
    if intact.len() != KEY_FILE_BYTES {
        return Err(format!(
            "the identity record is {} bytes, not the {KEY_FILE_BYTES} of the container",
            intact.len()
        ));
    }
    let mut trailing = intact.clone();
    trailing.extend_from_slice(b"and then some");
    check(
        &trailing,
        Malformed::NotAKey {
            bytes: trailing.len(),
        },
        "an identity record with bytes after the container",
    )?;
    let mut newer = intact.clone();
    newer[KEY_FILE_MAGIC.len()] = 3;
    check(
        &newer,
        Malformed::NotAKey { bytes: newer.len() },
        "an identity record with tag byte 3",
    )?;
    let short = intact[..intact.len() - 1].to_vec();
    check(
        &short,
        Malformed::Truncated { bytes: short.len() },
        "a truncated identity record",
    )?;
    let seed_at = KEY_FILE_MAGIC.len() + 1;
    for at in [seed_at, seed_at + SEED_LEN + 1, intact.len() - 1] {
        let mut damaged = intact.clone();
        damaged[at] ^= 0x01;
        check(
            &damaged,
            Malformed::Mismatched,
            &format!("an identity record damaged at byte {at}"),
        )?;
    }
    let key_at = seed_at + SEED_LEN + ENCRYPTION_SECRET_LEN;
    let mut damaged = intact.clone();
    damaged[key_at] ^= 0x01;
    check(
        &damaged,
        Malformed::DamagedKey,
        "an identity record whose public key does not parse",
    )?;
    root::write_private(&path, &intact).str_err()?;
    if keyfile::load_or_create(&*storage).str_err()?.fingerprint() != identity.fingerprint() {
        return Err("a restored identity record is not the machine it was".to_owned());
    }
    Ok(())
}

/// The macOS check reads the extended access list, not only the mode.
#[cfg(target_os = "macos")]
pub(crate) fn key_file_refuses_an_extended_entry() -> Result<(), String> {
    let root = temp_root()?;
    let resolved_root = resolved(root.path())?;
    let path = FileStorage::identity_file(&resolved_root);
    let storage = FileStorage::open(&resolved_root)
        .map_err(|error| format!("the storage root did not open: {error}"))?;
    let identity = keyfile::load_or_create(&storage).str_err()?;
    let key = fs::read(&path).str_err()?;

    acl::set(
        &path,
        acl::Entry {
            allows: true,
            everyone: false,
        },
    )?;
    if keyfile::load_or_create(&storage).str_err()?.fingerprint() != identity.fingerprint() {
        return Err("an access entry naming the owner was refused".to_owned());
    }
    acl::set(
        &path,
        acl::Entry {
            allows: false,
            everyone: true,
        },
    )?;
    if keyfile::load_or_create(&storage).str_err()?.fingerprint() != identity.fingerprint() {
        return Err("an access entry that denies everyone was refused".to_owned());
    }
    acl::set(
        &path,
        acl::Entry {
            allows: true,
            everyone: true,
        },
    )?;
    match keyfile::load_or_create(&storage) {
        Err(KeyFileError::Store { key: at, source })
            if at == IDENTITY_KEY
                && source.detail().contains(&path.display().to_string())
                && source
                    .detail()
                    .contains("extended access entries allow an account other than the owner") => {}
        other => {
            return Err(format!(
                "a 0600 identity record with an extended allow entry was not refused: {other:?}"
            ));
        }
    }
    if fs::read(&path).str_err()? != key {
        return Err("refusing an extended access entry rewrote the identity record".to_owned());
    }
    Ok(())
}

/// macOS only: an entry marked for inheritance, which no mode can express.
#[cfg(target_os = "macos")]
pub(crate) fn key_file_refuses_a_sharing_root() -> Result<(), String> {
    let parent = temp_root()?;
    acl::inherit_read_for_everyone(parent.path())?;
    let root = parent.path().join("sharing");
    fs::create_dir(&root).str_err()?;
    let resolved_root = resolved(&root)?;
    let refusal = match FileStorage::open(&root) {
        Err(error) => error.to_string(),
        Ok(storage) => match keyfile::load_or_create(&storage) {
            Err(error) => error.to_string(),
            Ok(_) => {
                return Err(
                    "a root that gives new files to another account was accepted".to_owned(),
                );
            }
        },
    };
    if !refusal.contains("extended access entries allow an account other than the owner")
        || !refusal.contains(&resolved_root.display().to_string())
    {
        return Err(format!(
            "a root that gives new files another account's access was refused as `{refusal}`, \
             not naming the root and the extended entry"
        ));
    }
    if FileStorage::identity_file(&resolved_root).exists() {
        return Err("a refused sharing root minted an identity".to_owned());
    }
    for path in [
        root.clone(),
        FileStorage::records_dir(&resolved_root),
        FileStorage::lock_file(&resolved_root),
    ] {
        if path.exists() {
            acl::clear(&path)?;
        }
    }
    acl::clear(parent.path())?;
    let storage = FileStorage::open(&resolved_root).map_err(|error| {
        format!("a sharing root did not open once its list was cleared: {error}")
    })?;
    let identity = keyfile::load_or_create(&storage).str_err()?;
    if keyfile::load_or_create(&storage).str_err()?.fingerprint() != identity.fingerprint() {
        return Err("the root gave two identities once its list was cleared".to_owned());
    }
    Ok(())
}

/// macOS only: an entry on the root that grants only read is accepted, one that lets another
/// account write is refused.
#[cfg(target_os = "macos")]
pub(crate) fn a_root_another_account_may_write_in_is_refused() -> Result<(), String> {
    let holder = temp_root()?;
    let root = holder.path().join("root");
    fs::create_dir(&root).str_err()?;
    set_mode(&root, 0o700)?;
    let resolved_root = resolved(&root)?;
    let storage = FileStorage::open(&root)
        .map_err(|error| format!("the storage root did not open: {error}"))?;
    let identity = keyfile::load_or_create(&storage).str_err()?;
    acl::set(
        &root,
        acl::Entry {
            allows: true,
            everyone: true,
        },
    )?;
    if keyfile::load_or_create(&storage).str_err()?.fingerprint() != identity.fingerprint() {
        return Err("a root with a read entry for another account was refused".to_owned());
    }
    acl::write_for_everyone(&root)?;
    let refusal = match FileStorage::open(&root) {
        Err(error @ FileStorageError::Root(_)) => error,
        other => {
            return Err(format!(
                "a root another account may write in was answered {other:?}"
            ));
        }
    };
    match &refusal {
        FileStorageError::Root(inner)
            if inner.path() == resolved_root
                && inner.reason().fact()
                    == "extended access entries let an account other than the owner write in the \
                        directory" => {}
        other => {
            return Err(format!(
                "the root's write entry was refused as {other:?}, not as the directory's own fact"
            ));
        }
    }
    let message = refusal.to_string();
    let command = format!("chmod -N '{}'", resolved_root.display());
    if !message.starts_with(&format!(
        "the storage root {} is not private: ",
        resolved_root.display()
    )) || !message.contains(&command)
    {
        return Err(format!(
            "the refusal does not name the root and its repair `{command}`: `{message}`"
        ));
    }
    acl::clear(&root)?;
    let reopened = FileStorage::open(&root)
        .map_err(|error| format!("the root did not open once its list was cleared: {error}"))?;
    if keyfile::load_or_create(&reopened).str_err()?.fingerprint() != identity.fingerprint() {
        return Err("the root gave another machine once its list was cleared".to_owned());
    }
    Ok(())
}

#[cfg(unix)]
fn insecure_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    let mode = fs::metadata(path).ok()?.mode() & 0o777;
    (mode & 0o077 != 0).then_some(mode)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).str_err()
}

#[cfg(unix)]
fn symlink(target: &Path, link: &Path) -> Result<(), String> {
    std::os::unix::fs::symlink(target, link).str_err()
}

/// It is the one place the harness writes an extended access list.
#[cfg(target_os = "macos")]
mod acl {
    use std::ffi::{CString, c_char, c_int, c_void};
    use std::path::Path;

    use crate::witnesses::support::StrErr;

    /// `ACL_TYPE_EXTENDED`, `ACL_EXTENDED_ALLOW`, `ACL_EXTENDED_DENY`, `ACL_READ_DATA`,
    /// `ACL_WRITE_DATA`, `ACL_ENTRY_FILE_INHERIT` and `ACL_ENTRY_DIRECTORY_INHERIT` from
    /// `sys/acl.h`.
    const ACL_TYPE_EXTENDED: u32 = 0x100;
    const ACL_EXTENDED_ALLOW: u32 = 1;
    const ACL_EXTENDED_DENY: u32 = 2;
    const ACL_READ_DATA: u32 = 1 << 1;
    const ACL_WRITE_DATA: u32 = 1 << 2;
    const ACL_ENTRY_FILE_INHERIT: u32 = 1 << 5;
    const ACL_ENTRY_DIRECTORY_INHERIT: u32 = 1 << 6;

    const EVERYONE_GID: u32 = 12;

    #[repr(C)]
    struct Acl {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct AclEntry {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct AclPermset {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct AclFlagset {
        _private: [u8; 0],
    }

    unsafe extern "C" {
        fn acl_init(count: c_int) -> *mut Acl;
        fn acl_create_entry(acl: *mut *mut Acl, entry: *mut *mut AclEntry) -> c_int;
        fn acl_set_tag_type(entry: *mut AclEntry, tag: u32) -> c_int;
        fn acl_get_permset(entry: *mut AclEntry, permset: *mut *mut AclPermset) -> c_int;
        fn acl_add_perm(permset: *mut AclPermset, perm: u32) -> c_int;
        fn acl_set_qualifier(entry: *mut AclEntry, qualifier: *const c_void) -> c_int;
        fn acl_get_flagset_np(entry: *mut AclEntry, flagset: *mut *mut AclFlagset) -> c_int;
        fn acl_add_flag_np(flagset: *mut AclFlagset, flag: u32) -> c_int;
        fn acl_set_flagset_np(entry: *mut AclEntry, flagset: *mut AclFlagset) -> c_int;
        fn acl_set_file(path: *const c_char, acl_type: u32, acl: *mut Acl) -> c_int;
        fn acl_free(object: *mut c_void) -> c_int;
        fn mbr_uid_to_uuid(id: u32, uuid: *mut u8) -> c_int;
        fn mbr_gid_to_uuid(id: u32, uuid: *mut u8) -> c_int;
        fn geteuid() -> u32;
    }

    pub(super) struct Entry {
        pub(super) allows: bool,
        pub(super) everyone: bool,
    }

    pub(super) fn set(path: &Path, entry: Entry) -> Result<(), String> {
        let (tag, permission) = if entry.allows {
            (ACL_EXTENDED_ALLOW, ACL_READ_DATA)
        } else {
            (ACL_EXTENDED_DENY, ACL_WRITE_DATA)
        };
        let qualifier = qualifier(entry.everyone)?;
        install(path, 1, "setting an extended access entry", |acl| {
            add_entry(acl, tag, permission, &qualifier, false)
        })
    }

    pub(super) fn inherit_read_for_everyone(path: &Path) -> Result<(), String> {
        let qualifier = qualifier(true)?;
        install(path, 1, "setting an inheritable access entry", |acl| {
            add_entry(acl, ACL_EXTENDED_ALLOW, ACL_READ_DATA, &qualifier, true)
        })
    }

    pub(super) fn write_for_everyone(path: &Path) -> Result<(), String> {
        let qualifier = qualifier(true)?;
        install(path, 1, "setting a write entry", |acl| {
            add_entry(acl, ACL_EXTENDED_ALLOW, ACL_WRITE_DATA, &qualifier, false)
        })
    }

    fn add_entry(
        acl: *mut *mut Acl,
        tag: u32,
        permission: u32,
        qualifier: &[u8; 16],
        inheritable: bool,
    ) -> bool {
        let mut created = std::ptr::null_mut();
        let mut permset = std::ptr::null_mut();
        let mut flagset = std::ptr::null_mut();
        unsafe {
            let entry = acl_create_entry(acl, &raw mut created) == 0
                && acl_set_tag_type(created, tag) == 0
                && acl_get_permset(created, &raw mut permset) == 0
                && acl_add_perm(permset, permission) == 0
                && acl_set_qualifier(created, qualifier.as_ptr().cast::<c_void>()) == 0;
            entry
                && (!inheritable
                    || (acl_get_flagset_np(created, &raw mut flagset) == 0
                        && acl_add_flag_np(flagset, ACL_ENTRY_FILE_INHERIT) == 0
                        && acl_add_flag_np(flagset, ACL_ENTRY_DIRECTORY_INHERIT) == 0
                        && acl_set_flagset_np(created, flagset) == 0))
        }
    }

    pub(super) fn clear(path: &Path) -> Result<(), String> {
        install(path, 0, "clearing an extended access list", |_| true)
    }

    /// A real account either way, so the file state is the one the claim is about.
    fn qualifier(everyone: bool) -> Result<[u8; 16], String> {
        let mut uuid = [0u8; 16];
        let looked_up = unsafe {
            if everyone {
                mbr_gid_to_uuid(EVERYONE_GID, uuid.as_mut_ptr())
            } else {
                mbr_uid_to_uuid(geteuid(), uuid.as_mut_ptr())
            }
        };
        if looked_up == 0 {
            Ok(uuid)
        } else {
            Err(format!(
                "resolving an entry's account: {}",
                std::io::Error::last_os_error()
            ))
        }
    }

    fn install(
        path: &Path,
        entries: c_int,
        what: &str,
        build: impl FnOnce(*mut *mut Acl) -> bool,
    ) -> Result<(), String> {
        let path = CString::new(path.as_os_str().as_encoded_bytes()).str_err()?;
        unsafe {
            let mut acl = acl_init(entries);
            if acl.is_null() {
                return Err(format!("acl_init: {}", std::io::Error::last_os_error()));
            }
            let applied =
                build(&raw mut acl) && acl_set_file(path.as_ptr(), ACL_TYPE_EXTENDED, acl) == 0;
            let error = std::io::Error::last_os_error();
            acl_free(acl.cast::<c_void>());
            if applied {
                Ok(())
            } else {
                Err(format!("{what}: {error}"))
            }
        }
    }
}
