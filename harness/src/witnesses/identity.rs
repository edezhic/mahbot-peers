//! Identity cases: the fingerprint is the digest of the SPKI, two roots are two
//! identities, the key file is created once and never replaced, and only the
//! accounts the rule allows can read it.

use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::internals::identity::{Identity, PUBLIC_KEY_LEN, PublicKey};
use mahbot_peers::internals::keyfile::{self, KeyFileError, Malformed};
use mahbot_peers::peer::paths;

use crate::root;
use crate::witnesses::support::temp_root;

/// The key file's own length: the container's magic, one version byte, the 32-byte seed and
/// the 1334-byte public key. The format is permanent, so the number is spelled here.
const KEY_FILE_BYTES: usize = KEY_FILE_MAGIC.len() + 1 + 32 + PUBLIC_KEY_LEN;

/// The container's magic, which is what tells a key file from anything else.
const KEY_FILE_MAGIC: &[u8] = b"mahbot-peer-identity";

/// The name a key file's bytes hold, or `None` for anything that is not this crate's
/// container.
///
/// The digest is recomputed from the public key the file carries, which is what makes the
/// name a fact about the key rather than a value stored beside it.
fn key_file_name(bytes: &[u8]) -> Option<Fingerprint> {
    let rest = bytes.strip_prefix(KEY_FILE_MAGIC)?;
    let (version, rest) = rest.split_first()?;
    if *version != 1 || rest.len() != 32 + PUBLIC_KEY_LEN {
        return None;
    }
    PublicKey::from_spki(&rest[32..]).map(|key| key.fingerprint())
}

/// The name is the digest of the key: the 1334-byte ML-DSA-44 SubjectPublicKeyInfo parses
/// back, its SHA-256 digest is the fingerprint, and the parser accepts exactly that shape.
pub(crate) fn identity_fingerprint_is_the_digest() -> Result<(), String> {
    let identity = root::detached_identity().map_err(|error| error.to_string())?;
    let fingerprint = identity.fingerprint();
    let key = identity.public_key();
    if key.as_bytes().len() != PUBLIC_KEY_LEN {
        return Err(format!(
            "the public key is {} bytes, not the {PUBLIC_KEY_LEN} of an ML-DSA-44 SPKI",
            key.as_bytes().len()
        ));
    }
    let parsed = PublicKey::from_spki(key.as_bytes())
        .ok_or("the machine's own public key does not parse as an ML-DSA-44 SPKI")?;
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
    if PublicKey::from_spki(&key.as_bytes()[..PUBLIC_KEY_LEN - 1]).is_some() {
        return Err("a truncated key was accepted as an SPKI".to_owned());
    }
    let mut tampered = key.as_bytes().to_vec();
    tampered[0] ^= 0xff;
    if PublicKey::from_spki(&tampered).is_some() {
        return Err("a key with a broken SPKI prefix was accepted".to_owned());
    }
    Ok(())
}

/// One root, one identity: read twice, restored from a copy, and lost on purpose.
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
    // A restored backup keeps the machine: the copy carries the same key.
    crate::root::copy_key(first_root.path(), second_root.path())
        .map_err(|error| error.to_string())?;
    if load(second_root.path())?.fingerprint() != first.fingerprint() {
        return Err("a copy of a root did not give back the same identity".to_owned());
    }
    // Deleting the root is the one deliberate way to become a new machine, and it is the
    // operator's act: nothing the library does deletes or rewrites the key.
    fs::remove_dir_all(first_root.path()).map_err(|error| error.to_string())?;
    fs::create_dir(first_root.path()).map_err(|error| error.to_string())?;
    let replaced = load(first_root.path())?;
    if replaced.fingerprint() == first.fingerprint() {
        return Err("a re-created root kept its identity".to_owned());
    }
    let bytes = fs::read(paths::identity(first_root.path())).map_err(|error| error.to_string())?;
    // The format is the permanent contract: this crate's own container — the 20-byte magic,
    // one version byte, the 32-byte seed and the 1334-byte public key — and nothing else.
    if bytes.len() != KEY_FILE_BYTES {
        return Err(format!(
            "the key file is {} bytes, not the {KEY_FILE_BYTES} of the container",
            bytes.len()
        ));
    }
    if key_file_name(&bytes) != Some(replaced.fingerprint()) {
        return Err("the file written for a new identity is not that identity's key".to_owned());
    }
    // The root is the caller's: a missing one is refused as a failed create, never
    // created — the refusal is the same shape the peer store gives, so a product
    // matches one error, not two.
    let missing = first_root.path().join("no-such-root");
    match keyfile::load_or_create(&missing) {
        Err(KeyFileError::RootMissing { path }) if path == missing => {}
        other => return Err(format!("a missing storage root was answered {other:?}")),
    }
    if missing.exists() {
        return Err("the library created a storage root of its own".to_owned());
    }
    Ok(())
}

/// Two creators, one root: one identity, and no half-written key is ever visible.
pub(crate) fn key_file_is_created_once_under_race() -> Result<(), String> {
    for round in 0..8 {
        let root = temp_root()?;
        let path = paths::identity(root.path());
        // Set once both creators are done, so the observer can stop: it samples
        // through the whole creation instead of guessing how long to wait, and it
        // never waits on anything but this flag, so a creator that fails ends the
        // case instead of parking it.
        let finished = AtomicBool::new(false);
        let (outcomes, seen) = std::thread::scope(|scope| {
            // Publishing is one operation, so a reader sees the same whole key or
            // nothing: the first observation is kept and every later one is compared
            // with it, which bounds the memory and still covers the whole window.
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
                // The creators are done, so a key exists unless one of them failed,
                // and then its outcome carries the reason. This read also keeps the
                // check below from passing over an empty observation.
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
        // With both creators done a key exists, so no observation means the
        // partial-file check would have nothing behind it.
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
        // Nothing but the key is left behind: a temporary file that survived would
        // be a second copy of the private key.
        let left: Vec<String> = fs::read_dir(root.path())
            .map_err(|error| error.to_string())?
            .map(|entry| {
                entry
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .map_err(|error| error.to_string())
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

/// A key file other accounts can reach is refused, and the refusal is not a miss.
///
/// Unix only: the states are a mode, a link and a directory, and a Windows host has
/// none of them in these terms. Its own case is the DACL rule, and the inventory
/// records what this host cannot produce.
#[cfg(unix)]
pub(crate) fn key_file_refuses_other_readers() -> Result<(), String> {
    let root = temp_root()?;
    let path = paths::identity(root.path());
    let identity = load(root.path())?;
    let key = fs::read(&path).map_err(|error| error.to_string())?;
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
                if fs::read(&path).map_err(|error| error.to_string())? != key {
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

    // A link is never followed: the file it names is somebody else's file, and its
    // permissions are not the permissions that were checked.
    let elsewhere = temp_root()?;
    let target = paths::identity(elsewhere.path());
    fs::copy(&path, &target).map_err(|error| error.to_string())?;
    fs::remove_file(&path).map_err(|error| error.to_string())?;
    symlink(&target, &path)?;
    match keyfile::load_or_create(root.path()) {
        Err(KeyFileError::Insecure { reason, .. })
            if reason.fact() == "it is a symbolic link, which is never followed" => {}
        other => return Err(format!("a symbolic link was not refused as one: {other:?}")),
    }
    fs::remove_file(&path).map_err(|error| error.to_string())?;

    // A link where the key belongs must not be written through either: creating the
    // key behind a stranger's link would put the private half wherever the link
    // points.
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
    fs::remove_file(&path).map_err(|error| error.to_string())?;

    // A directory where the key belongs is not a key either.
    fs::create_dir(&path).map_err(|error| error.to_string())?;
    match keyfile::load_or_create(root.path()) {
        Err(KeyFileError::Insecure { reason, .. })
            if reason.fact() == "it is not a regular file" =>
        {
            Ok(())
        }
        other => Err(format!("a directory was not refused as no key: {other:?}")),
    }
}

/// A storage root another account can write in is refused before anything is created, and one
/// it can only read is accepted: writing is what lets that account delete the key or a record,
/// reading takes no pair away.
///
/// The directory that holds the root is judged too, with the sticky allowance: in a sticky
/// holder only an entry's own owner may remove or rename it, so a scratch root under `/tmp`
/// passes, while a holder any account may write in is refused and named with the one command
/// that repairs it. The holder's ownership is not judged: `/tmp` belongs to root. The beacon's
/// entry point loads its key through the same call, so the same refusal is what a beacon started
/// over such a root answers.
#[cfg(unix)]
pub(crate) fn a_root_others_can_write_is_refused() -> Result<(), String> {
    let holder = temp_root()?;
    set_mode(holder.path(), 0o700)?;
    let root = holder.path().join("root");
    fs::create_dir(&root).map_err(|error| error.to_string())?;
    set_mode(&root, 0o775)?;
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
            if refusal.path() == root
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
    let command = format!("chmod 700 '{}'", root.display());
    if !message.starts_with(&format!(
        "the storage root {} is not private: ",
        root.display()
    )) || !message
        .contains("group or other permission bits let another account write in it (mode 0775)")
        || !message.contains(&command)
    {
        return Err(format!(
            "the refusal about a writable root does not name it, the fact and `{command}`: \
             `{message}`"
        ));
    }
    let left = fs::read_dir(&root)
        .map_err(|error| error.to_string())?
        .count();
    if left != 0 {
        return Err(format!(
            "a refused root holds {left} entries; nothing may be created in it"
        ));
    }
    // Being readable is not a refusal: a root at 0755 is accepted and the key is created.
    set_mode(&root, 0o755)?;
    let identity = load(&root)?;
    if fs::read_dir(&root)
        .map_err(|error| error.to_string())?
        .count()
        != 1
    {
        return Err("an accepted root did not gain exactly the key file".to_owned());
    }

    // The directory that holds the root is judged as a holder: one any account may write in is
    // refused, naming that directory because it is the one the command has to change.
    set_mode(&root, 0o700)?;
    // The refusal names the directory the platform reports, which is the resolved one.
    let holder_path = fs::canonicalize(holder.path()).map_err(|error| error.to_string())?;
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
    // A sticky holder is accepted: only an entry's own owner may remove or rename what is in it,
    // which is what a scratch root under `/tmp` has.
    set_mode(holder.path(), 0o1777)?;
    if load(&root)?.fingerprint() != identity.fingerprint() {
        return Err(
            "a root under a sticky holder did not read back as the same machine".to_owned(),
        );
    }
    Ok(())
}

/// A file that is not a key is refused, and nothing is written in its place.
///
/// The nonsense is written over the key the module itself created, so the file
/// keeps the access the module gave it. What has to refuse these files is their
/// contents, and the case then says the same thing on a host whose permissions are
/// an access list rather than a mode.
pub(crate) fn key_file_refuses_a_broken_key() -> Result<(), String> {
    let root = temp_root()?;
    let path = paths::identity(root.path());
    let identity = load(root.path())?;
    let intact = fs::read(&path).map_err(|error| error.to_string())?;
    for (bytes, expected) in [
        (Vec::new(), Malformed::Empty),
        (vec![0u8; 48], Malformed::NotAKey { bytes: 48 }),
        (b"not a key".to_vec(), Malformed::NotAKey { bytes: 9 }),
    ] {
        fs::write(&path, &bytes).map_err(|error| error.to_string())?;
        match keyfile::load_or_create(root.path()) {
            Err(KeyFileError::Malformed { reason, .. }) if reason == expected => {}
            other => {
                return Err(format!(
                    "{} bytes of nonsense were not refused as {expected:?}: {other:?}",
                    bytes.len()
                ));
            }
        }
        if fs::read(&path).map_err(|error| error.to_string())? != bytes {
            return Err("refusing a broken key file rewrote it".to_owned());
        }
    }
    if intact.len() != KEY_FILE_BYTES {
        return Err(format!(
            "the key file is {} bytes, not the {KEY_FILE_BYTES} of the container",
            intact.len()
        ));
    }
    // Bytes after the container: not a key file this build reads, and not read as a prefix.
    let mut trailing = intact.clone();
    trailing.extend_from_slice(b"and then some");
    fs::write(&path, &trailing).map_err(|error| error.to_string())?;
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
    // This container under a version this build does not read: named as its version rather than as
    // "not a key".
    let mut newer = intact.clone();
    newer[KEY_FILE_MAGIC.len()] = 2;
    fs::write(&path, &newer).map_err(|error| error.to_string())?;
    match keyfile::load_or_create(root.path()) {
        Err(KeyFileError::Malformed {
            reason: Malformed::Unsupported { version: 2 },
            ..
        }) => {}
        other => {
            return Err(format!(
                "a key file of version 2 was answered {other:?}, not as a version this build \
                 does not read"
            ));
        }
    }
    if fs::read(&path).map_err(|error| error.to_string())? != newer {
        return Err("refusing a key file of another version rewrote it".to_owned());
    }
    // A container cut short of its length: a write that did not finish, named as such rather
    // than as a file that is not a key.
    let short = intact[..intact.len() - 1].to_vec();
    fs::write(&path, &short).map_err(|error| error.to_string())?;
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
    if fs::read(&path).map_err(|error| error.to_string())? != short {
        return Err("refusing a truncated key file rewrote it".to_owned());
    }
    // The container's own halves, damaged one byte at a time: a seed that no longer expands to
    // the public key beside it, and a public key that is not the one the seed makes. Either
    // would be a different machine if it were believed, so either is refused as the two halves
    // disagreeing.
    let seed_at = KEY_FILE_MAGIC.len() + 1;
    for at in [seed_at, intact.len() - 1] {
        let mut damaged = intact.clone();
        damaged[at] ^= 0x01;
        fs::write(&path, &damaged).map_err(|error| error.to_string())?;
        match keyfile::load_or_create(root.path()) {
            Err(KeyFileError::Malformed {
                reason: Malformed::Mismatched,
                ..
            }) => {}
            other => {
                return Err(format!(
                    "a key file damaged at byte {at} was answered {other:?}, not as a file whose \
                     seed and public key disagree"
                ));
            }
        }
        if fs::read(&path).map_err(|error| error.to_string())? != damaged {
            return Err("refusing a damaged key file rewrote it".to_owned());
        }
    }
    // A public key whose own header is damaged does not parse at all: this build's container, and
    // a key this build cannot read, which is a different refusal from the halves disagreeing.
    let key_at = seed_at + 32;
    let mut damaged = intact.clone();
    damaged[key_at] ^= 0x01;
    fs::write(&path, &damaged).map_err(|error| error.to_string())?;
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
    // The refusal cost nothing: the intact bytes are the same machine again.
    fs::write(&path, &intact).map_err(|error| error.to_string())?;
    if load(root.path())?.fingerprint() != identity.fingerprint() {
        return Err("a restored key file is not the machine it was".to_owned());
    }
    Ok(())
}

/// The macOS check reads the extended access list, not only the mode: a 0600 file
/// with an entry that grants everyone read is refused.
#[cfg(target_os = "macos")]
pub(crate) fn key_file_refuses_an_extended_entry() -> Result<(), String> {
    let root = temp_root()?;
    let path = paths::identity(root.path());
    let identity = load(root.path())?;
    let key = fs::read(&path).map_err(|error| error.to_string())?;

    // The owner's own entry is theirs to have: a stricter list is accepted.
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
    // A deny entry only narrows, so it is accepted too: this one denies write,
    // which no reader of the key needs.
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
    // An allow entry for everybody is exactly what a mode cannot show, and it is
    // what makes a 0600 file readable.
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
    if fs::read(&path).map_err(|error| error.to_string())? != key {
        return Err("refusing an extended access entry rewrote the key file".to_owned());
    }
    Ok(())
}

/// A root whose access list a new key file inherits is refused before the key
/// exists: there is no file to fix, the root is what has to change.
///
/// macOS only: the state is an extended access entry marked for inheritance, which
/// no mode can express and no other platform here has. The entry survives the
/// private mode `make_private` sets, so the check that runs before the key is
/// written is what refuses.
#[cfg(target_os = "macos")]
pub(crate) fn key_file_refuses_a_sharing_root() -> Result<(), String> {
    let parent = temp_root()?;
    acl::inherit_read_for_everyone(parent.path())?;
    let root = parent.path().join("sharing");
    fs::create_dir(&root).map_err(|error| error.to_string())?;
    // A root that lets another account *read* is accepted: reading takes no pair away. What
    // refuses is the new key file inheriting that entry, because a file's rule allows no access
    // but the owner's.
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
    // The message names the root and carries the repair for it: the root exists,
    // unlike the key file a refusal is usually about.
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
    let left = fs::read_dir(&root)
        .map_err(|error| error.to_string())?
        .count();
    if left != 0 {
        return Err(format!(
            "a refused create left {left} entries under the root"
        ));
    }
    // Clearing that root's list is the fix, and the machine then exists and reads
    // back as one: the refusal cost nothing.
    acl::clear(&root)?;
    // The directory that holds the root is judged too, so its list is part of the repair.
    acl::clear(parent.path())?;
    let identity = load(&root)?;
    if load(&root)?.fingerprint() != identity.fingerprint() {
        return Err("the root gave two identities once its list was cleared".to_owned());
    }
    Ok(())
}

/// The storage root's own extended list is judged by what it lets another account do: an entry that
/// grants only read is accepted, and one that lets another account write in the root is refused
/// with the directory's own words.
///
/// macOS only: the state is an extended access entry on the root, which no mode can express and no
/// other platform here has. The rule itself is pinned by `library.identity.access.extended_rule`;
/// this case proves that the reader feeding it reads a real directory's list.
#[cfg(target_os = "macos")]
pub(crate) fn a_root_another_account_may_write_in_is_refused() -> Result<(), String> {
    let holder = temp_root()?;
    let root = holder.path().join("root");
    fs::create_dir(&root).map_err(|error| error.to_string())?;
    set_mode(&root, 0o700)?;
    // Reading takes no pair away: an entry that grants only read is accepted, and the machine
    // exists.
    acl::set(
        &root,
        acl::Entry {
            allows: true,
            everyone: true,
        },
    )?;
    let identity = load(&root)?;
    // The same directory, with an entry that grants write: the root is refused before its key is
    // read.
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
            if refusal.path() == root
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
    let command = format!("chmod -N '{}'", root.display());
    if !message.starts_with(&format!(
        "the storage root {} is not private: ",
        root.display()
    )) || !message.contains(&command)
    {
        return Err(format!(
            "the refusal does not name the root and its repair `{command}`: `{message}`"
        ));
    }
    // Clearing the list is the fix, and the machine reads back as the one it was: the refusal
    // itself cost nothing, and the key was neither replaced nor re-minted.
    acl::clear(&root)?;
    if load(&root)?.fingerprint() != identity.fingerprint() {
        return Err("the root gave another machine once its list was cleared".to_owned());
    }
    Ok(())
}

/// The key under `root`, with a refusal rendered as its message. The cases that
/// are about *why* a file was refused call `keyfile::load_or_create` directly.
fn load(root: &Path) -> Result<Identity, String> {
    keyfile::load_or_create(root).map_err(|error| error.to_string())
}

/// The permission bits of a file, when they are not owner-only.
#[cfg(unix)]
fn insecure_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    let mode = fs::metadata(path).ok()?.mode() & 0o777;
    (mode & 0o077 != 0).then_some(mode)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|error| error.to_string())
}

#[cfg(unix)]
fn symlink(target: &Path, link: &Path) -> Result<(), String> {
    std::os::unix::fs::symlink(target, link).map_err(|error| error.to_string())
}

/// Writing an extended access list, which is the only way to produce the file state
/// these cases are about. It is the one place the harness writes one: `set_mode` and
/// `symlink` above set a mode and a link, which no list can express.
///
/// The declarations are the harness's own: it writes a list through Darwin's ACL
/// writer API, and `src/identity/access/unix.rs` declares the reader API instead.
/// They cannot be shared, because the library exports no Darwin FFI — a differing
/// constant shows up here as the case failing to produce the state it is about, not
/// as a silent pass.
#[cfg(target_os = "macos")]
mod acl {
    use std::ffi::{CString, c_char, c_int, c_void};
    use std::path::Path;

    /// `ACL_TYPE_EXTENDED`, `ACL_EXTENDED_ALLOW`, `ACL_EXTENDED_DENY`,
    /// `ACL_READ_DATA`, `ACL_WRITE_DATA`, `ACL_ENTRY_FILE_INHERIT` and
    /// `ACL_ENTRY_DIRECTORY_INHERIT` from `sys/acl.h`.
    const ACL_TYPE_EXTENDED: u32 = 0x100;
    const ACL_EXTENDED_ALLOW: u32 = 1;
    const ACL_EXTENDED_DENY: u32 = 2;
    const ACL_READ_DATA: u32 = 1 << 1;
    const ACL_WRITE_DATA: u32 = 1 << 2;
    const ACL_ENTRY_FILE_INHERIT: u32 = 1 << 5;
    const ACL_ENTRY_DIRECTORY_INHERIT: u32 = 1 << 6;

    /// `group:everyone`, the account `chmod +a 'everyone …'` names.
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

    /// One entry of an extended access list, as these cases write it: whether it
    /// allows or denies, and whether it names everyone or the owner.
    pub(super) struct Entry {
        pub(super) allows: bool,
        pub(super) everyone: bool,
    }

    pub(super) fn set(path: &Path, entry: Entry) -> Result<(), String> {
        // An allow grants read, which is what makes a 0600 file reachable. A deny
        // takes write, which nobody needs to load a key: denying read would deny the
        // owner too, and the owner has to be able to read the case's result.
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

    /// Give `path` an entry everything created inside it inherits: `chmod +a
    /// 'everyone allow read,file_inherit,directory_inherit' path`.
    pub(super) fn inherit_read_for_everyone(path: &Path) -> Result<(), String> {
        let qualifier = qualifier(true)?;
        install(path, 1, "setting an inheritable access entry", |acl| {
            add_entry(acl, ACL_EXTENDED_ALLOW, ACL_READ_DATA, &qualifier, true)
        })
    }

    /// Install a list of one entry on `path` that lets everyone write in it, replacing any list it
    /// had: `chmod -N path` then `chmod +a 'everyone allow write' path`.
    pub(super) fn write_for_everyone(path: &Path) -> Result<(), String> {
        let qualifier = qualifier(true)?;
        install(path, 1, "setting a write entry", |acl| {
            add_entry(acl, ACL_EXTENDED_ALLOW, ACL_WRITE_DATA, &qualifier, false)
        })
    }

    /// Add one entry to `acl`: `tag`, `permission` and `qualifier`, marked for
    /// inheritance when `inheritable`.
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
        // SAFETY: `created`, `permset` and `flagset` are written by the calls that
        // fill them, and the qualifier is a uuid_t the caller owns.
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

    /// Remove every entry: `chmod -N path`.
    pub(super) fn clear(path: &Path) -> Result<(), String> {
        install(path, 0, "clearing an extended access list", |_| true)
    }

    /// The account a qualifier names: `group:everyone` for an entry naming
    /// everybody, this account otherwise. A real account either way, so the file
    /// state is the one the claim is about and not a qualifier that resolves to
    /// nobody.
    fn qualifier(everyone: bool) -> Result<[u8; 16], String> {
        let mut uuid = [0u8; 16];
        // SAFETY: the system's account tables write into this frame's array.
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

    /// Install a list of `entries` entries, built by `build`, on `path`.
    fn install(
        path: &Path,
        entries: c_int,
        what: &str,
        build: impl FnOnce(*mut *mut Acl) -> bool,
    ) -> Result<(), String> {
        let path =
            CString::new(path.as_os_str().as_encoded_bytes()).map_err(|error| error.to_string())?;
        // SAFETY: `acl` is this frame's list, freed once at the end; `build` writes
        // only into it, and the path is a C string that outlives the call.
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
