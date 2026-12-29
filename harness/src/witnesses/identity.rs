//! Identity cases: the fingerprint, two roots, the key file created once and who may read it.

use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::internals::beacon::Introduction;
use mahbot_peers::internals::identity::{
    ENCRYPTION_SECRET_LEN, Identity, PUBLIC_KEY_LEN, PeerId, PublicKey, SEED_LEN,
};
use mahbot_peers::internals::keyfile::{self, KeyFileError, Malformed};
use mahbot_peers::internals::peer::{RecordStore, staging_scope};
use mahbot_peers::peer::paths;
use mahbot_peers::peer::{
    Binding, DirectoryError, Label, Limits, Machine, MachineError, Timestamp, Transport,
};

use crate::clock::block_on;
use crate::root;
use crate::runner::{Runner, Supplies};
use crate::sim::Sim;
use crate::witnesses::support::{PAIR_SECRET, StrErr, io_error, temp_root, test_sealed_key};

/// The key file's permanent length: the magic, one tag byte, the signing seed, the encryption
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
    let first_root = temp_root()?;
    let second_root = temp_root()?;
    let first = load(first_root.path())?;
    if load(first_root.path())?.fingerprint() != first.fingerprint() {
        return Err("loading one root twice gave two identities".to_owned());
    }
    if load(second_root.path())?.fingerprint() == first.fingerprint() {
        return Err("two roots gave one identity".to_owned());
    }
    crate::root::copy_key(first_root.path(), second_root.path()).str_err()?;
    if load(second_root.path())?.fingerprint() != first.fingerprint() {
        return Err("a copy of a root did not give back the same identity".to_owned());
    }
    // Deleting the root is the one deliberate way to become a new machine, and it is the
    // operator's act.
    fs::remove_dir_all(first_root.path()).str_err()?;
    fs::create_dir(first_root.path()).str_err()?;
    let replaced = load(first_root.path())?;
    if replaced.fingerprint() == first.fingerprint() {
        return Err("a re-created root kept its identity".to_owned());
    }
    let bytes = fs::read(paths::identity(first_root.path())).str_err()?;
    // The format is the permanent contract: the 20-byte magic, one tag byte, the signing seed,
    // the encryption secret and the composite public key.
    if bytes.len() != KEY_FILE_BYTES {
        return Err(format!(
            "the key file is {} bytes, not the {KEY_FILE_BYTES} of the container",
            bytes.len()
        ));
    }
    if bytes.get(KEY_FILE_MAGIC.len()) != Some(&2) {
        return Err(format!(
            "the key file's tag byte is {:?}, not 2",
            bytes.get(KEY_FILE_MAGIC.len())
        ));
    }
    if key_file_name(&bytes) != Some(replaced.fingerprint()) {
        return Err("the file written for a new identity is not that identity's key".to_owned());
    }
    let missing = first_root.path().join("no-such-root");
    match keyfile::load_or_create(&missing) {
        Err(KeyFileError::RootMissing { path }) if path == missing => {}
        other => return Err(format!("a missing storage root was answered {other:?}")),
    }
    if missing.exists() {
        return Err("the library created a storage root of its own".to_owned());
    }
    let sim = Sim::new().map_err(io_error)?;
    let template = sim.machine().map_err(io_error)?;
    let open = |root: &Path| {
        block_on(async {
            let config = Runner::config(
                &sim,
                None,
                &template,
                root.to_owned(),
                Supplies::default(),
                None,
                None,
                Limits::default(),
                Transport::default(),
                sim.clock().runtime(),
            );
            Machine::open(config)
        })
    };
    let open_with_temp = |root: &Path, temp: &Path| {
        block_on(async {
            let config = Runner::config(
                &sim,
                None,
                &template,
                root.to_owned(),
                Supplies::default(),
                None,
                None,
                Limits::default(),
                Transport::default(),
                sim.clock().runtime(),
            )
            .temp_dir(temp.to_owned());
            Machine::open(config)
        })
    };
    let state_root = temp_root()?;
    let peer = "1".repeat(64);
    for (dir, name, bytes) in [
        (
            "peers",
            format!("{peer}.record"),
            b"a peer record".as_slice(),
        ),
        (
            "messages",
            format!("{peer}.messages"),
            b"a queued message".as_slice(),
        ),
        (
            "actions",
            format!("{peer}.actions"),
            b"a remembered action".as_slice(),
        ),
    ] {
        fs::create_dir_all(state_root.path().join(dir)).str_err()?;
        fs::write(state_root.path().join(dir).join(name), bytes).str_err()?;
    }
    // An audit log left behind by an older build is inert and is not identity-owned state.
    fs::write(state_root.path().join("audit.log"), b"an audit entry").str_err()?;
    let refusal = match open(state_root.path()) {
        Err(error) => error,
        Ok(_) => {
            return Err(
                "a root whose key was missing over existing state opened as a new machine"
                    .to_owned(),
            );
        }
    };
    let state_resolved = fs::canonicalize(state_root.path()).str_err()?;
    let found = match &refusal {
        MachineError::Identity(KeyFileError::StateWithoutKey { root, found })
            if *root == state_resolved && found.len() == 3 =>
        {
            found.clone()
        }
        other => {
            return Err(format!(
                "a missing key over existing state was refused as {other:?}, not as \
                 identity-owned state without its key"
            ));
        }
    };
    let message = refusal.to_string();
    let key_name = paths::identity(&state_resolved).display().to_string();
    if !message.contains(&key_name)
        || !message.contains(&found.join("; "))
        || !message.contains("restore")
        || !message.contains("clear")
    {
        return Err(format!(
            "the missing-key refusal does not name the key, the found state and the next step: \
             `{message}`"
        ));
    }
    if paths::identity(state_root.path()).exists() {
        return Err("a missing key over existing state still minted a second identity".to_owned());
    }
    let fresh = temp_root()?;
    fs::write(fresh.path().join("empty"), b"").str_err()?;
    for dir in ["peers", "messages", "actions"] {
        fs::create_dir_all(fresh.path().join(dir)).str_err()?;
    }
    root::write_private(&fresh.path().join("peers/lock"), b"").str_err()?;
    let peer = "1".repeat(64);
    let live_peer = "2".repeat(64);
    let orphan = "3".repeat(64);
    let mut queue_header = b"mahbot-peer-messages".to_vec();
    queue_header.push(1);
    queue_header.extend_from_slice(&1u64.to_be_bytes());
    queue_header.extend_from_slice(&1u64.to_be_bytes());
    queue_header.extend_from_slice(&0u64.to_be_bytes());
    queue_header.extend_from_slice(&0u64.to_be_bytes());
    let mut action_header = b"mahbot-peer-actions".to_vec();
    action_header.push(1);
    action_header.extend_from_slice(&1u64.to_be_bytes());
    for name in [&peer, &live_peer] {
        root::write_private(
            &fresh
                .path()
                .join("messages")
                .join(format!("{name}.messages")),
            &queue_header,
        )
        .str_err()?;
        root::write_private(
            &fresh.path().join("actions").join(format!("{name}.actions")),
            &action_header,
        )
        .str_err()?;
    }
    for dir in ["messages", "actions"] {
        root::write_private(&fresh.path().join(dir).join(format!("{peer}.lock")), b"").str_err()?;
    }
    let hold = |name: &str| -> Result<fs::File, String> {
        root::write_private(&fresh.path().join(name), b"").str_err()?;
        let file = fs::File::options()
            .read(true)
            .write(true)
            .open(fresh.path().join(name))
            .str_err()?;
        file.lock().str_err()?;
        Ok(file)
    };
    let live_message_lock = hold(&format!("messages/{live_peer}.lock"))?;
    let live_action_lock = hold(&format!("actions/{live_peer}.lock"))?;
    let creation_message_lock = hold("messages/lock")?;
    let creation_action_lock = hold("actions/lock")?;
    let always_swept = [
        "peers/.peer.a1B2c3".to_owned(),
        format!("messages/.messages.{peer}.a1B2c3"),
        format!("actions/.actions.{peer}.d4E5f6"),
    ];
    let left_for_live_writers = [
        format!("messages/.messages.{live_peer}.a1B2c3"),
        format!("actions/.actions.{live_peer}.d4E5f6"),
        format!("messages/.messages.{orphan}.a1B2c3"),
        format!("actions/.actions.{orphan}.d4E5f6"),
    ];
    for temp in always_swept.iter().chain(&left_for_live_writers) {
        root::write_private(&fresh.path().join(temp), b"temporary").str_err()?;
    }
    let identity_temp = ".identity.key.a1B2c3";
    root::write_private(&fresh.path().join(identity_temp), b"temporary").str_err()?;
    if let Err(error) = open(fresh.path()) {
        return Err(format!(
            "a root with no key and no identity-owned state did not mint a fresh machine: {error}"
        ));
    }
    if !paths::identity(fresh.path()).exists() {
        return Err("a fresh root did not mint its identity key".to_owned());
    }
    for temp in &always_swept {
        if fresh.path().join(temp).exists() {
            return Err(format!("the open left its {temp} temporary behind"));
        }
    }
    for temp in &left_for_live_writers {
        if !fresh.path().join(temp).exists() {
            return Err(format!(
                "the open swept {temp} while its writer still held the lock"
            ));
        }
    }
    if !fresh.path().join(identity_temp).exists() {
        return Err("the identity temporary was swept before its key existed".to_owned());
    }
    drop(live_message_lock);
    drop(live_action_lock);
    drop(creation_message_lock);
    drop(creation_action_lock);
    if let Err(error) = open(fresh.path()) {
        return Err(format!("a second open of the fresh root failed: {error}"));
    }
    for temp in left_for_live_writers
        .iter()
        .map(String::as_str)
        .chain([identity_temp])
    {
        if fresh.path().join(temp).exists() {
            return Err(format!("the temporary {temp} survived the next open"));
        }
    }
    let missing_root = temp_root()?;
    let missing_temp = missing_root.path().join("no-such-temp");
    let refusal = match open_with_temp(missing_root.path(), &missing_temp) {
        Err(error) => error,
        Ok(_) => return Err("a missing temporary directory was accepted".to_owned()),
    };
    match &refusal {
        MachineError::TempDir(DirectoryError::Missing { path }) if *path == missing_temp => {}
        other => {
            return Err(format!(
                "a missing temporary directory was answered {other:?}"
            ));
        }
    }
    if paths::identity(missing_root.path()).exists()
        || fs::read_dir(missing_root.path())
            .str_err()?
            .next()
            .is_some()
    {
        return Err("a missing temporary directory left state or minted a key".to_owned());
    }
    let different = MachineError::TempDirDifferentFilesystem {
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
                let resolved_root = fs::canonicalize(root.path()).str_err()?;
                let resolved_other = fs::canonicalize(other_fs.path()).str_err()?;
                match open_with_temp(root.path(), other_fs.path()) {
                    Err(MachineError::TempDirDifferentFilesystem {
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
                if paths::identity(root.path()).exists()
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
    let staged_root = temp_root()?;
    let staging = temp_root()?;
    let other_root = temp_root()?;
    let staged_peer = "4".repeat(64);
    let staged_scope = staging_scope(&fs::canonicalize(staged_root.path()).str_err()?);
    let other_scope = staging_scope(&fs::canonicalize(other_root.path()).str_err()?);
    for dir in ["peers", "messages", "actions"] {
        fs::create_dir_all(staged_root.path().join(dir)).str_err()?;
    }
    for lock in ["messages/lock", "actions/lock"] {
        root::write_private(&staged_root.path().join(lock), b"").str_err()?;
    }
    let staged_temps = [
        format!(".peer.{staged_scope}.d4E5f6"),
        format!(".messages.{staged_peer}.{staged_scope}.g7H8i9"),
        format!(".actions.{staged_peer}.{staged_scope}.j1K2l3"),
    ];
    let foreign_temps = [
        format!(".peer.{other_scope}.x9Y8z7"),
        ".peer.z9Y8x7".to_owned(),
    ];
    for name in staged_temps.iter().chain(&foreign_temps) {
        root::write_private(&staging.path().join(name), b"temporary").str_err()?;
    }
    let staged_identity_temp = format!(".identity.key.{staged_scope}.m4N5o6");
    root::write_private(&staging.path().join(&staged_identity_temp), b"temporary").str_err()?;
    root::write_private(
        &staged_root.path().join("peers").join(".peer.p7Q8r9"),
        b"temporary",
    )
    .str_err()?;
    if let Err(error) = open_with_temp(staged_root.path(), staging.path()) {
        return Err(format!(
            "an open with a configured temporary directory failed: {error}"
        ));
    }
    if !paths::identity(staged_root.path()).exists() {
        return Err("an open with a temporary directory did not mint its key".to_owned());
    }
    for name in &staged_temps {
        if staging.path().join(name).exists() {
            return Err(format!(
                "the open with a temporary directory left {name} behind"
            ));
        }
    }
    for name in &foreign_temps {
        if !staging.path().join(name).exists() {
            return Err(format!(
                "the open swept {name}, another root's temporary in a shared directory"
            ));
        }
    }
    if staged_root
        .path()
        .join("peers")
        .join(".peer.p7Q8r9")
        .exists()
    {
        return Err(
            "the open with a temporary directory stopped sweeping the default place".to_owned(),
        );
    }
    if !staging.path().join(&staged_identity_temp).exists() {
        return Err(
            "the key temporary in the temporary directory was swept before its key existed"
                .to_owned(),
        );
    }
    if let Err(error) = open_with_temp(staged_root.path(), staging.path()) {
        return Err(format!(
            "a second open with a temporary directory failed: {error}"
        ));
    }
    if staging.path().join(&staged_identity_temp).exists() {
        return Err(
            "the key temporary in the temporary directory survived the next open".to_owned(),
        );
    }
    let write_root = temp_root()?;
    let write_temp = temp_root()?;
    let machine = match open_with_temp(write_root.path(), write_temp.path()) {
        Ok(machine) => machine,
        Err(error) => {
            return Err(format!(
                "an open for a staged write with a temporary directory failed: {error}"
            ));
        }
    };
    let detached = root::detached_identity().str_err()?;
    let peer_key = detached.public_key();
    let staged_peer_id = peer_key.fingerprint();
    let records = RecordStore::open(write_root.path(), Limits::default())
        .map_err(|error| format!("a record store for a staged write did not open: {error}"))?;
    records
        .record_pairing(peer_key, Timestamp::from_unix_seconds(1), &PAIR_SECRET)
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
        let refusal = match open_with_temp(private_root.path(), sharing_temp.path()) {
            Err(error) => error,
            Ok(_) => {
                return Err(
                    "a temporary directory other accounts can write in was accepted".to_owned(),
                );
            }
        };
        match &refusal {
            MachineError::TempDir(DirectoryError::Refused(inner))
                if inner.path() == fs::canonicalize(sharing_temp.path()).str_err()?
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
        if paths::identity(private_root.path()).exists()
            || fs::read_dir(private_root.path())
                .str_err()?
                .next()
                .is_some()
        {
            return Err("a refused temporary directory left state or minted a key".to_owned());
        }
        set_mode(sharing_temp.path(), 0o700)?;

        let target = temp_root()?;
        let elsewhere = temp_root()?;
        let holder = temp_root()?;
        let link = holder.path().join("machine");
        std::os::unix::fs::symlink(target.path(), &link).str_err()?;
        let machine = match open(&link) {
            Ok(machine) => machine,
            Err(error) => {
                return Err(format!(
                    "a machine opened through a symlinked root was refused: {error}"
                ));
            }
        };
        let fingerprint = machine.identity();
        if !paths::identity(target.path()).exists() {
            return Err(
                "opening through a symlinked root did not mint the key in the target".to_owned(),
            );
        }
        if paths::identity(elsewhere.path()).exists() {
            return Err("opening through a symlinked root wrote elsewhere".to_owned());
        }
        fs::remove_file(&link).str_err()?;
        std::os::unix::fs::symlink(elsewhere.path(), &link).str_err()?;
        // The running machine keeps the target it resolved at open: a damaged peer record in that
        // target is seen, not the retargeted link's fresh root.
        let probe_hex = "1".repeat(64);
        let probe_id = PeerId::from_hex(&probe_hex).ok_or("a peer id is 64 hex digits")?;
        let probe = Fingerprint::from_hex(&probe_hex).ok_or("a fingerprint is 64 hex digits")?;
        fs::create_dir_all(paths::records(target.path())).str_err()?;
        let record_at = paths::record(target.path(), &probe_id);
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
        let second = match open(&link) {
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
        if !paths::identity(elsewhere.path()).exists() || !paths::identity(target.path()).exists() {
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
    let open_with_attachments = |root: &Path, attachments: &Path| {
        block_on(async {
            let config = Runner::config(
                sim,
                None,
                template,
                root.to_owned(),
                Supplies::default(),
                None,
                None,
                Limits::default(),
                Transport::default(),
                sim.clock().runtime(),
            )
            .attachments(attachments.to_owned());
            Machine::open(config)
        })
    };
    let missing_attachments_root = temp_root()?;
    let missing_attachments = missing_attachments_root.path().join("no-such-attachments");
    match open_with_attachments(missing_attachments_root.path(), &missing_attachments) {
        Err(MachineError::Attachments(DirectoryError::Missing { path }))
            if path == missing_attachments => {}
        Err(other) => {
            return Err(format!(
                "a missing attachments directory was answered {other:?}, not as missing"
            ));
        }
        Ok(_) => return Err("a missing attachments directory was accepted".to_owned()),
    }
    if paths::identity(missing_attachments_root.path()).exists()
        || fs::read_dir(missing_attachments_root.path())
            .str_err()?
            .next()
            .is_some()
    {
        return Err("a missing attachments directory left state or minted a key".to_owned());
    }
    let file_attachments_root = temp_root()?;
    let file_attachments = file_attachments_root.path().join("not-a-directory");
    fs::write(&file_attachments, b"not a directory").str_err()?;
    match open_with_attachments(file_attachments_root.path(), &file_attachments) {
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
    let valid_attachments_root = temp_root()?;
    let valid_attachments = temp_root()?;
    match open_with_attachments(valid_attachments_root.path(), valid_attachments.path()) {
        Ok(_) => {}
        Err(error) => {
            return Err(format!(
                "an open with a valid attachments directory failed: {error}"
            ));
        }
    }
    if !paths::identity(valid_attachments_root.path()).exists()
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
        let sharing_root = temp_root()?;
        let sharing_attachments = temp_root()?;
        set_mode(sharing_attachments.path(), 0o775)?;
        let refusal = match open_with_attachments(sharing_root.path(), sharing_attachments.path()) {
            Err(error) => error,
            Ok(_) => {
                return Err(
                    "an attachments directory other accounts can write in was accepted".to_owned(),
                );
            }
        };
        match &refusal {
            MachineError::Attachments(DirectoryError::Refused(inner))
                if inner.path() == fs::canonicalize(sharing_attachments.path()).str_err()?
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
        if paths::identity(sharing_root.path()).exists()
            || fs::read_dir(sharing_root.path())
                .str_err()?
                .next()
                .is_some()
        {
            return Err("a refused attachments directory left state or minted a key".to_owned());
        }
        set_mode(sharing_attachments.path(), 0o700)?;

        let holder_root = temp_root()?;
        let holder = temp_root()?;
        let shared_parent = holder.path().join("shared");
        fs::create_dir(&shared_parent).str_err()?;
        set_mode(&shared_parent, 0o777)?;
        let held_attachments = shared_parent.join("attachments");
        fs::create_dir(&held_attachments).str_err()?;
        set_mode(&held_attachments, 0o700)?;
        let refusal = match open_with_attachments(holder_root.path(), &held_attachments) {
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
                if inner.path() == fs::canonicalize(&shared_parent).str_err()? => {}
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
        if paths::identity(holder_root.path()).exists()
            || fs::read_dir(holder_root.path()).str_err()?.next().is_some()
        {
            return Err("a refused attachments holder left state or minted a key".to_owned());
        }
    }
    Ok(())
}

pub(crate) fn key_file_is_created_once_under_race() -> Result<(), String> {
    for round in 0..8 {
        let root = temp_root()?;
        let path = paths::identity(root.path());
        let finished = AtomicBool::new(false);
        let (outcomes, seen) = std::thread::scope(|scope| {
            let observer = scope.spawn(|| {
                let mut seen: Option<Vec<u8>> = None;
                let sample = |seen: &mut Option<Vec<u8>>| match fs::read(&path) {
                    Ok(bytes) => match seen {
                        Some(first) if *first != bytes => Err(format!(
                            "round {round}: the file at the key's path changed while it was watched"
                        )),
                        Some(_) => Ok(()),
                        None => {
                            *seen = Some(bytes);
                            Ok(())
                        }
                    },
                    Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                    Err(error) => Err(error.to_string()),
                };
                while !finished.load(Ordering::Acquire) {
                    sample(&mut seen)?;
                    std::thread::yield_now();
                }
                sample(&mut seen)?;
                Ok(seen)
            });
            let creators: Vec<_> = (0..2).map(|_| scope.spawn(|| load(root.path()))).collect();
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
        if load(root.path())?.fingerprint() != fingerprints[0] {
            return Err(format!(
                "round {round}: the published key is not the one the creators hold"
            ));
        }
        if key_file_name(&observed) != Some(fingerprints[0]) {
            return Err(format!(
                "round {round}: a reader observed something that is not the published key ({} bytes)",
                observed.len()
            ));
        }
        let left: Vec<String> = fs::read_dir(root.path())
            .str_err()?
            .map(|entry| {
                entry
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .str_err()
            })
            .collect::<Result<_, _>>()?;
        let key_name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .ok_or("the key's path has no file name")?;
        if left != [key_name] {
            return Err(format!(
                "round {round}: the root holds {left:?}, not one key file"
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
    let path = paths::identity(root.path());
    let identity = load(root.path())?;
    let key = fs::read(&path).str_err()?;
    if let Some(mode) = insecure_mode(&path) {
        return Err(format!(
            "a fresh key file is readable by others (mode {mode:03o})"
        ));
    }
    for mode in [0o644, 0o640, 0o604, 0o700, 0o400] {
        set_mode(&path, mode)?;
        let expected_refusal = mode & 0o077 != 0;
        match (expected_refusal, keyfile::load_or_create(root.path())) {
            (true, Err(KeyFileError::Insecure { .. })) => {
                if fs::read(&path).str_err()? != key {
                    return Err(format!(
                        "refusing mode {mode:03o} rewrote the key file; a refusal must never re-key"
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
                    "mode {mode:03o} was not refused as insecure: {other:?}"
                ));
            }
        }
    }

    let elsewhere = temp_root()?;
    let target = paths::identity(elsewhere.path());
    fs::copy(&path, &target).str_err()?;
    fs::remove_file(&path).str_err()?;
    symlink(&target, &path)?;
    match keyfile::load_or_create(root.path()) {
        Err(KeyFileError::Insecure { reason, .. })
            if reason.fact() == "it is a symbolic link, which is never followed" => {}
        other => return Err(format!("a symbolic link was not refused as one: {other:?}")),
    }
    fs::remove_file(&path).str_err()?;

    let target = elsewhere.path().join("never-written");
    symlink(&target, &path)?;
    match keyfile::load_or_create(root.path()) {
        Err(KeyFileError::Insecure { reason, .. })
            if reason.fact() == "it is a symbolic link, which is never followed"
                && !target.exists() => {}
        other => {
            return Err(format!(
                "a key was written through a link, or the link was read as a key: {other:?}"
            ));
        }
    }
    fs::remove_file(&path).str_err()?;

    fs::create_dir(&path).str_err()?;
    match keyfile::load_or_create(root.path()) {
        Err(KeyFileError::Insecure { reason, .. })
            if reason.fact() == "it is not a regular file" =>
        {
            Ok(())
        }
        other => Err(format!("a directory was not refused as no key: {other:?}")),
    }
}

/// Writing is what lets another account delete the key or a record; reading takes no pair away.
#[cfg(unix)]
pub(crate) fn a_root_others_can_write_is_refused() -> Result<(), String> {
    let holder = temp_root()?;
    set_mode(holder.path(), 0o700)?;
    let root = holder.path().join("root");
    fs::create_dir(&root).str_err()?;
    set_mode(&root, 0o775)?;
    let resolved_root = fs::canonicalize(&root).str_err()?;
    let refusal = match keyfile::load_or_create(&root) {
        Err(error @ KeyFileError::Root(_)) => error,
        other => {
            return Err(format!(
                "a root group or other accounts can write in was not refused: {other:?}"
            ));
        }
    };
    match &refusal {
        KeyFileError::Root(refusal)
            if refusal.path() == resolved_root
                && refusal.reason().fact()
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
    let identity = load(&root)?;
    if fs::read_dir(&root).str_err()?.count() != 1 {
        return Err("an accepted root did not gain exactly the key file".to_owned());
    }

    set_mode(&root, 0o700)?;
    let holder_path = fs::canonicalize(holder.path()).str_err()?;
    set_mode(holder.path(), 0o777)?;
    let refusal = match keyfile::load_or_create(&root) {
        Err(error @ KeyFileError::Root(_)) => error,
        other => {
            return Err(format!(
                "a root held by a directory any account can write in was not refused: {other:?}"
            ));
        }
    };
    match &refusal {
        KeyFileError::Root(refusal)
            if refusal.path() == holder_path
                && refusal.reason().fact()
                    == "an account other than its owner may create, remove or rename what is \
                        inside it (mode 0777)" => {}
        other => {
            return Err(format!(
                "a writable holder was refused as {other:?}, not as the directory that holds it"
            ));
        }
    }
    let message = refusal.to_string();
    let command = format!("chmod go-w '{}'", holder_path.display());
    if !message.starts_with(&format!(
        "the directory that holds the storage root {} is not private: ",
        holder_path.display()
    )) || !message.contains("an account other than its owner may create, remove or rename")
        || !message.contains(&command)
    {
        return Err(format!(
            "the refusal about a writable holder does not name it, the fact and `{command}`: \
             `{message}`"
        ));
    }
    set_mode(holder.path(), 0o1777)?;
    if load(&root)?.fingerprint() != identity.fingerprint() {
        return Err(
            "a root under a sticky holder did not read back as the same machine".to_owned(),
        );
    }
    Ok(())
}

pub(crate) fn key_file_refuses_a_broken_key() -> Result<(), String> {
    let root = temp_root()?;
    let path = paths::identity(root.path());
    let identity = load(root.path())?;
    let intact = fs::read(&path).str_err()?;
    for (bytes, expected) in [
        (Vec::new(), Malformed::Empty),
        (vec![0u8; 48], Malformed::NotAKey { bytes: 48 }),
        (b"not a key".to_vec(), Malformed::NotAKey { bytes: 9 }),
    ] {
        fs::write(&path, &bytes).str_err()?;
        match keyfile::load_or_create(root.path()) {
            Err(KeyFileError::Malformed { reason, .. }) if reason == expected => {}
            other => {
                return Err(format!(
                    "{} bytes of nonsense were not refused as {expected:?}: {other:?}",
                    bytes.len()
                ));
            }
        }
        if fs::read(&path).str_err()? != bytes {
            return Err("refusing a broken key file rewrote it".to_owned());
        }
    }
    if intact.len() != KEY_FILE_BYTES {
        return Err(format!(
            "the key file is {} bytes, not the {KEY_FILE_BYTES} of the container",
            intact.len()
        ));
    }
    let mut trailing = intact.clone();
    trailing.extend_from_slice(b"and then some");
    fs::write(&path, &trailing).str_err()?;
    match keyfile::load_or_create(root.path()) {
        Err(KeyFileError::Malformed {
            reason: Malformed::NotAKey { bytes },
            ..
        }) if bytes == trailing.len() => {}
        other => {
            return Err(format!(
                "a key file with bytes after the container was answered {other:?}, not as a file \
                 that is not this machine's key"
            ));
        }
    }
    let mut newer = intact.clone();
    newer[KEY_FILE_MAGIC.len()] = 3;
    fs::write(&path, &newer).str_err()?;
    match keyfile::load_or_create(root.path()) {
        Err(KeyFileError::Malformed {
            reason: Malformed::NotAKey { bytes },
            ..
        }) if bytes == newer.len() => {}
        other => {
            return Err(format!(
                "a key file with tag byte 3 was answered {other:?}, not as a damaged key file"
            ));
        }
    }
    if fs::read(&path).str_err()? != newer {
        return Err("refusing a key file with tag byte 3 rewrote it".to_owned());
    }
    let short = intact[..intact.len() - 1].to_vec();
    fs::write(&path, &short).str_err()?;
    match keyfile::load_or_create(root.path()) {
        Err(KeyFileError::Malformed {
            reason: Malformed::Truncated { bytes },
            ..
        }) if bytes == short.len() => {}
        other => {
            return Err(format!(
                "a truncated key file was answered {other:?}, not as a container short of its \
                 length"
            ));
        }
    }
    if fs::read(&path).str_err()? != short {
        return Err("refusing a truncated key file rewrote it".to_owned());
    }
    let seed_at = KEY_FILE_MAGIC.len() + 1;
    for at in [seed_at, seed_at + SEED_LEN + 1, intact.len() - 1] {
        let mut damaged = intact.clone();
        damaged[at] ^= 0x01;
        fs::write(&path, &damaged).str_err()?;
        match keyfile::load_or_create(root.path()) {
            Err(KeyFileError::Malformed {
                reason: Malformed::Mismatched,
                ..
            }) => {}
            other => {
                return Err(format!(
                    "a key file damaged at byte {at} was answered {other:?}, not as a file whose \
                     secrets and public key disagree"
                ));
            }
        }
        if fs::read(&path).str_err()? != damaged {
            return Err("refusing a damaged key file rewrote it".to_owned());
        }
    }
    let key_at = seed_at + SEED_LEN + ENCRYPTION_SECRET_LEN;
    let mut damaged = intact.clone();
    damaged[key_at] ^= 0x01;
    fs::write(&path, &damaged).str_err()?;
    match keyfile::load_or_create(root.path()) {
        Err(KeyFileError::Malformed {
            reason: Malformed::DamagedKey,
            ..
        }) => {}
        other => {
            return Err(format!(
                "a key file whose public key does not parse was answered {other:?}, not as a \
                 container with an unreadable key"
            ));
        }
    }
    fs::write(&path, &intact).str_err()?;
    if load(root.path())?.fingerprint() != identity.fingerprint() {
        return Err("a restored key file is not the machine it was".to_owned());
    }
    Ok(())
}

/// The macOS check reads the extended access list, not only the mode.
#[cfg(target_os = "macos")]
pub(crate) fn key_file_refuses_an_extended_entry() -> Result<(), String> {
    let root = temp_root()?;
    let path = paths::identity(root.path());
    let identity = load(root.path())?;
    let key = fs::read(&path).str_err()?;

    acl::set(
        &path,
        acl::Entry {
            allows: true,
            everyone: false,
        },
    )?;
    if load(root.path())?.fingerprint() != identity.fingerprint() {
        return Err("an access entry naming the owner was refused".to_owned());
    }
    acl::set(
        &path,
        acl::Entry {
            allows: false,
            everyone: true,
        },
    )?;
    if load(root.path())?.fingerprint() != identity.fingerprint() {
        return Err("an access entry that denies everyone was refused".to_owned());
    }
    acl::set(
        &path,
        acl::Entry {
            allows: true,
            everyone: true,
        },
    )?;
    match keyfile::load_or_create(root.path()) {
        Err(KeyFileError::Insecure { reason, .. })
            if reason
                .fact()
                .starts_with("extended access entries allow an account other than the owner") => {}
        other => {
            return Err(format!(
                "a 0600 key file with an extended allow entry was not refused: {other:?}"
            ));
        }
    }
    if fs::read(&path).str_err()? != key {
        return Err("refusing an extended access entry rewrote the key file".to_owned());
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
    let refusal = match keyfile::load_or_create(&root) {
        Err(error @ KeyFileError::RootNotPrivate { .. }) => error,
        other => {
            return Err(format!(
                "a root that hands its list to another account was not refused at the create: \
                 {other:?}"
            ));
        }
    };
    match &refusal {
        KeyFileError::RootNotPrivate {
            root: named,
            reason,
        } if *named == root
            && reason
                .fact()
                .starts_with("extended access entries allow an account other than the owner") => {}
        other => {
            return Err(format!(
                "a root that hands its list was refused as {other:?}"
            ));
        }
    }
    let message = refusal.to_string();
    let command = format!("chmod -N '{}'", root.display());
    if !message.starts_with(&format!(
        "the storage root {} gives a new key file an access that is not private: ",
        root.display()
    )) || !message.contains(&command)
    {
        return Err(format!(
            "the sharing-root refusal does not name the root and its repair `{command}`: \
             `{message}`"
        ));
    }
    let left = fs::read_dir(&root).str_err()?.count();
    if left != 0 {
        return Err(format!(
            "a refused create left {left} entries under the root"
        ));
    }
    acl::clear(&root)?;
    acl::clear(parent.path())?;
    let identity = load(&root)?;
    if load(&root)?.fingerprint() != identity.fingerprint() {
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
    let resolved_root = fs::canonicalize(&root).str_err()?;
    acl::set(
        &root,
        acl::Entry {
            allows: true,
            everyone: true,
        },
    )?;
    let identity = load(&root)?;
    acl::write_for_everyone(&root)?;
    let refusal = match keyfile::load_or_create(&root) {
        Err(error @ KeyFileError::Root(_)) => error,
        other => {
            return Err(format!(
                "a root another account may write in was answered {other:?}"
            ));
        }
    };
    match &refusal {
        KeyFileError::Root(refusal)
            if refusal.path() == resolved_root
                && refusal.reason().fact()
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
    if load(&root)?.fingerprint() != identity.fingerprint() {
        return Err("the root gave another machine once its list was cleared".to_owned());
    }
    Ok(())
}

fn load(root: &Path) -> Result<Identity, String> {
    keyfile::load_or_create(root).str_err()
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
