//! Identity cases: the fingerprint is the digest of the SPKI, two roots are two
//! identities, the key file is created once and never replaced, and only the
//! accounts the rule allows can read it.

use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use mahbot_peers::identity::{FINGERPRINT_LEN, Fingerprint};
use mahbot_peers::internals::identity::SIGNATURE_LEN;
use mahbot_peers::internals::identity::access::{
    Account, Dacl, DaclEntry, Entry, Insecurity, Object, acl_refusal, dacl_refusal,
    not_a_directory, not_a_regular_file, root_refusal, symbolic_link, unix_refusal,
    unreadable_access,
};
use mahbot_peers::internals::identity::{Identity, PUBLIC_KEY_LEN, PublicKey};
use mahbot_peers::internals::keyfile::{self, KeyFileError, Malformed};
use mahbot_peers::peer::paths;

use crate::root;
use crate::witnesses::support::temp_root;

/// Every right a Windows access mask can carry: the mask a full-control entry has.
///
/// The rig builds entries whose mask only has to say what the entry grants, and the
/// numbers are the platform's own rather than a value taken from a crate this host does
/// not compile.
const EVERY_RIGHT: u32 = 0x001F_01FF;

/// The message a refusal about the key file prints, with the path every pin quotes and
/// every command in it must name.
fn refusal(reason: Insecurity) -> String {
    KeyFileError::Insecure {
        path: Path::new("/key").to_owned(),
        reason,
    }
    .to_string()
}

/// Whether a refusal's fact is about ownership rather than about the access list: the two shapes
/// an owner can be wrong in.
fn is_ownership_fact(fact: &str) -> bool {
    fact.starts_with("it belongs to `")
        || fact == "it has no owner at all, so no account can be named as owning it"
}

/// The fault a root's rule finds, and the clause that repairs it, in the words a refusal uses.
const NOT_PRIVATE: &str = "is not private";
const ROOT_CHANGE: &str = "the directory or its owner is what has to change";

/// A refusal about a storage root rather than the key file: the root named, the fault the cause
/// gives it, the fact it states, and its ending — that no key was written, and then the clause
/// saying what has to change where the rule has a finding — with no command for the causes these
/// cases use: a directory's mode is not `chmod 600`'s business, and handing an owner back is a
/// command for the account the product runs as rather than for the process that found the root. The
/// macOS entry that does append one, where this host can produce it, is pinned by
/// `key_file_refuses_a_sharing_root`.
///
/// `change` is the clause the cause has, and `None` is the cause that could not look: the message
/// then ends at the statement that no key was written, so a sentence appended after it would be
/// exactly the repair this refuses.
fn root_clause(reason: Insecurity, fault: &str, change: Option<&str>) -> Result<(), String> {
    let fact = reason.fact().to_owned();
    let root = KeyFileError::RootNotPrivate {
        root: Path::new("/root").to_owned(),
        reason,
    }
    .to_string();
    let prefix = format!("the storage root /root gives a new key file an access that {fault}: ");
    let ending = match change {
        Some(change) => format!("; no key was written, and {change}"),
        None => "; no key was written".to_owned(),
    };
    if !root.starts_with(&prefix)
        || !root.contains(&fact)
        || !root.ends_with(&ending)
        || root.contains("chmod")
        || root.contains("icacls")
    {
        return Err(format!("the refusal about a root reads `{root}`"));
    }
    Ok(())
}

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

pub(crate) fn identities_are_distinct() -> Result<(), String> {
    let first = root::detached_identity().map_err(|error| error.to_string())?;
    let second = root::detached_identity().map_err(|error| error.to_string())?;
    if first.fingerprint() == second.fingerprint() {
        return Err("two generated identities share a fingerprint".to_owned());
    }
    Ok(())
}

/// Whether `signature` is `message` signed by `key`, asked of the provider directly.
///
/// The library's own verification is crate-visible, so a case that proves a signature verifies
/// asks the provider that made it rather than the crate that wraps it.
fn verifies(key: &PublicKey, message: &[u8], signature: &[u8]) -> bool {
    aws_lc_rs::signature::ParsedPublicKey::new(&aws_lc_rs::signature::ML_DSA_44, key.as_bytes())
        .is_ok_and(|parsed| parsed.verify_sig(message, signature).is_ok())
}

/// An identity signs, and only its own key over its own message verifies.
///
/// The signature is the whole of what a peer checks: 2420 bytes, good only whole, and good only
/// against the key whose digest names the machine.
pub(crate) fn a_key_signs_and_only_its_own_key_verifies() -> Result<(), String> {
    let identity = root::detached_identity().map_err(|error| error.to_string())?;
    let other = root::detached_identity().map_err(|error| error.to_string())?;
    if SIGNATURE_LEN != 2420 {
        return Err(format!(
            "a signature is {SIGNATURE_LEN} bytes, not the 2420 of ML-DSA-44"
        ));
    }
    let message = b"a transcript this machine signed";
    let signature = identity.sign(message);
    if signature.len() != SIGNATURE_LEN {
        return Err(format!(
            "the signature is {} bytes, not {SIGNATURE_LEN}",
            signature.len()
        ));
    }
    if !verifies(identity.public_key(), message, &signature) {
        return Err("the signature does not verify against the key that made it".to_owned());
    }
    if verifies(
        identity.public_key(),
        b"a message the signature was not made over",
        &signature,
    ) {
        return Err("the signature verified a message it was not made over".to_owned());
    }
    if verifies(other.public_key(), message, &signature) {
        return Err("another machine's key verified this machine's signature".to_owned());
    }
    // A signature is good only whole: the last byte is part of what verifies.
    let mut altered = signature;
    altered[SIGNATURE_LEN - 1] ^= 0xff;
    if verifies(identity.public_key(), message, &altered) {
        return Err("a signature with one byte changed verified".to_owned());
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

/// A root another account owns is refused with that fact and no command: handing it back is a
/// command for the account the product runs as, which the process that found the root is not.
///
/// The state — a directory owned by a second account — needs root to produce, so the rule and
/// the message are witnessed here as data, and `library.identity.key_file.root_owner` records
/// the state as unproducible with the procedure that produces it.
pub(crate) fn the_root_of_another_account_is_named_without_a_command() -> Result<(), String> {
    let (me, other) = (501, 502);
    let reason = match unix_refusal(0o700, other, me, Object::Directory) {
        Some(reason)
            if reason.fact().contains(&other.to_string())
                && reason.fact().contains(&me.to_string()) =>
        {
            reason
        }
        found => {
            return Err(format!(
                "a root owned by another account was answered {found:?}"
            ));
        }
    };
    let message =
        KeyFileError::Root(root_refusal(Path::new("/root").to_owned(), false, reason)).to_string();
    if !message.starts_with("the storage root /root is not private: it belongs to account ")
        || !message.contains("not to account ")
        || message.contains("chmod")
        || message.contains("chown")
        || message.contains("icacls")
    {
        return Err(format!(
            "the refusal about another account's root reads `{message}`, not the fact alone"
        ));
    }
    Ok(())
}

/// The unix rule, decided on facts nothing else can supply: bits, and two accounts.
///
/// Pinned here, because these are decided as data on every host: the mode message with
/// its POSIX `chmod`, for a file and for a directory, the two shapes both readers
/// refuse (a symbolic link, and something that is not a regular file), and the two
/// storage-root clauses unix owns. The
/// ownership wording needs the account directory, so it is pinned in
/// `unix_account_names_are_exact`; the Windows clauses are pinned beside the Windows
/// rule.
pub(crate) fn unix_rule_is_exact() -> Result<(), String> {
    let me = 501;
    if unix_refusal(0o600, me, me, Object::File).is_some()
        || unix_refusal(0o400, me, me, Object::File).is_some()
    {
        return Err("an owner-only mode was refused".to_owned());
    }
    match unix_refusal(0o644, me, me, Object::File) {
        Some(reason) if reason.fact() == "group or other permission bits are set (mode 0644)" => {}
        other => return Err(format!("mode 0644 was not refused as a mode: {other:?}")),
    }
    match unix_refusal(0o600, me + 1, me, Object::File) {
        Some(reason)
            if reason.fact().starts_with("it belongs to account ")
                && reason.fact().contains(&(me + 1).to_string())
                && reason.fact().contains(&me.to_string()) => {}
        other => return Err(format!("another owner was not refused as one: {other:?}")),
    }
    // A directory is judged by what another account could do to it: a group or other
    // *write* bit is a refusal, and reading is not. It must also keep the owner's read
    // and search bits: 0400 passes the file rule and then cannot be listed at all.
    if unix_refusal(0o755, me, me, Object::Directory).is_some() {
        return Err("a directory another account may read was refused".to_owned());
    }
    match unix_refusal(0o775, me, me, Object::Directory) {
        Some(reason)
            if reason.fact()
                == "group or other permission bits let another account write in it (mode 0775)" => {
        }
        other => return Err(format!("a writable directory was answered {other:?}")),
    }
    match unix_refusal(0o400, me, me, Object::Directory) {
        Some(reason) if reason.fact() == "its owner cannot read and search it (mode 0400)" => {}
        other => return Err(format!("an unsearchable directory was answered {other:?}")),
    }
    if unix_refusal(0o700, me, me, Object::Directory).is_some() {
        return Err("an owner-only directory was refused".to_owned());
    }
    // The directory that holds a storage root is the same rule with the sticky bit
    // accepted: only an entry's own owner may remove or rename it there.
    if unix_refusal(0o1777, me, me, Object::Holder).is_some() {
        return Err("a sticky directory that holds a storage root was refused".to_owned());
    }
    // A holder need not belong to this account: `/tmp` belongs to root, and what a holder owes is
    // only that no other account may write in it.
    if unix_refusal(0o1777, me + 1, me, Object::Holder).is_some() {
        return Err("a sticky holder owned by another account was refused".to_owned());
    }
    match unix_refusal(0o777, me, me, Object::Holder) {
        Some(reason)
            if reason.fact()
                == "an account other than its owner may create, remove or rename what is \
                    inside it (mode 0777)" => {}
        other => return Err(format!("a writable holder was answered {other:?}")),
    }
    // The messages are the ones the docs quote. The quoting follows the cause, not the
    // host: a unix mode is repaired by `chmod`, so it is a POSIX argument wherever the
    // rule is decided.
    let mode_refusal = |mode: u32, object: Object| -> Result<Insecurity, String> {
        unix_refusal(mode, me, me, object)
            .ok_or_else(|| format!("mode {mode:04o} about {object:?} was accepted"))
    };
    for (what, reason, expected) in [
        (
            "the mode refusal",
            mode_refusal(0o644, Object::File)?,
            "/key is not private: group or other permission bits are set (mode 0644); \
             chmod 600 '/key'",
        ),
        (
            "the directory-mode refusal",
            mode_refusal(0o775, Object::Directory)?,
            "/key is not private: group or other permission bits let another account write in \
             it (mode 0775); chmod 700 '/key'",
        ),
        (
            "the holder's refusal",
            mode_refusal(0o777, Object::Holder)?,
            "/key is not private: an account other than its owner may create, remove or rename \
             what is inside it (mode 0777); chmod go-w '/key'",
        ),
        (
            "the symbolic-link refusal",
            symbolic_link(),
            "/key is not private: it is a symbolic link, which is never followed",
        ),
        (
            "the non-regular-file refusal",
            not_a_regular_file(),
            "/key is not private: it is not a regular file",
        ),
        (
            "the non-directory refusal",
            not_a_directory(),
            "/key is not private: it is not a directory",
        ),
    ] {
        let printed = refusal(reason);
        if printed != expected {
            return Err(format!("{what} reads `{printed}`, not `{expected}`"));
        }
    }
    // The two clauses a storage root can carry on unix. The two Windows owns are
    // pinned beside the Windows rule.
    root_clause(
        unix_refusal(0o600, 0, 1, Object::File)
            .ok_or("a file owned by another account was accepted")?,
        NOT_PRIVATE,
        Some(ROOT_CHANGE),
    )?;
    root_clause(
        mode_refusal(0o775, Object::Directory)?,
        NOT_PRIVATE,
        Some(ROOT_CHANGE),
    )?;
    // A root the platform refused to read is not called reachable: the message says what is true
    // and the answer says no person's act changes it.
    let unreadable = || unreadable_access(io::Error::other("the access list could not be read"));
    let unjudged = root_refusal(Path::new("/root").to_owned(), false, unreadable());
    let printed = unjudged.to_string();
    if !printed.starts_with("the storage root /root could not be judged: ")
        || !printed.contains("its access could not be read")
        || printed.contains("chmod")
        || printed.contains("icacls")
        || unjudged.person_can_help()
    {
        return Err(format!(
            "a root whose access could not be read reads `{printed}`"
        ));
    }
    // The same cause in the message a create gives: the whole sentence is the cause's, so a rule
    // that could not look is not described as a privacy fault and is given no repair to make.
    root_clause(unreadable(), "could not be judged", None)?;
    // And in the key file's own message, which reads the cause's fault rather than assuming one.
    let insecure = refusal(unreadable());
    if !insecure.starts_with("/key could not be judged: ")
        || !insecure.contains("its access could not be read")
        || insecure.contains("chmod")
        || insecure.contains("icacls")
    {
        return Err(format!(
            "a key file whose access could not be read reads `{insecure}`"
        ));
    }
    // A mode that reaches past the owner is the more useful refusal of the two.
    match unix_refusal(0o640, me + 1, me, Object::File) {
        Some(reason)
            if reason
                .fact()
                .starts_with("group or other permission bits are set (mode 0640)") =>
        {
            Ok(())
        }
        other => Err(format!(
            "a file that is both foreign and group-readable was reported as {other:?}"
        )),
    }
}

/// The naming half of the unix ownership refusal: two accounts, looked up by number.
///
/// Unix only, because the lookup is the platform's account directory; the inventory
/// records the capability as unproducible on a host that has none, instead of letting
/// this claim pass unexamined.
#[cfg(unix)]
pub(crate) fn unix_account_names_are_exact() -> Result<(), String> {
    for (owner, me, expected) in [
        (
            0,
            4_000_000_000,
            "it belongs to account `root` (0), not to account `4000000000`",
        ),
        (
            4_000_000_000,
            0,
            "it belongs to account `4000000000`, not to account `root` (0)",
        ),
    ] {
        let printed = unix_refusal(0o600, owner, me, Object::File)
            .ok_or_else(|| format!("a file owned by account {owner} was accepted"))?
            .to_string();
        if printed != expected {
            return Err(format!(
                "the ownership refusal reads `{printed}`, not `{expected}`"
            ));
        }
    }
    Ok(())
}

/// The macOS rule: a deny entry narrows, the owner's own entry is theirs, and any
/// other allow entry is a refusal for a file. A directory is judged by what another account could
/// do to it, so there an entry that grants only read is accepted and one that grants write is
/// refused. Both messages are pinned here too: the rule is decided as data on every host, and the
/// command it appends is a `chmod` wherever that is.
pub(crate) fn extended_access_rule_is_exact() -> Result<(), String> {
    let entry = |allows, owner, writes| Entry {
        allows,
        owner,
        writes,
    };
    let deny = entry(false, false, true);
    let mine = entry(true, true, true);
    let read = entry(true, false, false);
    let theirs = entry(true, false, true);
    if acl_refusal(&[], Object::File).is_some()
        || acl_refusal(&[deny], Object::File).is_some()
        || acl_refusal(&[mine], Object::File).is_some()
    {
        return Err("an access list that keeps the file to its owner was refused".to_owned());
    }
    // A deny entry narrows, the owner's own entry is theirs, an allow entry for
    // anyone else is a refusal.
    let reason = acl_refusal(&[mine, theirs], Object::File)
        .ok_or("an allow entry for another account was accepted")?;
    let printed = refusal(reason);
    let expected = "/key is not private: extended access entries allow an account other than the \
                    owner; chmod -N '/key'";
    if printed != expected {
        return Err(format!(
            "the extended-entry refusal reads `{printed}`, not `{expected}`"
        ));
    }
    // A directory another account can read but not write is accepted, as the mode rule accepts
    // one; a write grant is refused with the directory's own words.
    for object in [Object::Directory, Object::Holder] {
        if acl_refusal(&[mine, read], object).is_some() {
            return Err(format!(
                "a read-only extended entry was refused about {object:?}"
            ));
        }
        let reason = acl_refusal(&[read, theirs], object).ok_or_else(|| {
            format!("a write grant for another account was accepted about {object:?}")
        })?;
        // The path is the helper's, not a directory's: the fact and the command are what this
        // pins.
        let printed = refusal(reason);
        let expected = "/key is not private: extended access entries let an account other than \
                        the owner write in the directory; chmod -N '/key'";
        if printed != expected {
            return Err(format!(
                "the directory's extended-entry refusal reads `{printed}`, not `{expected}`"
            ));
        }
    }
    Ok(())
}

/// The Windows rule: the owner, `SYSTEM` and `Administrators`, and nothing else.
///
/// Every message the documentation table quotes is pinned here, with the quoting the
/// cause produces rather than the quoting this host would choose: a Windows refusal is
/// decided as data here even when no Windows host is running.
pub(crate) fn windows_dacl_rule_is_exact() -> Result<(), String> {
    let allow = |account: Account| DaclEntry {
        allows: true,
        // Every right the platform names: the file's rule refuses an allow entry that
        // names another account whatever it grants, and the directory's refuses one that
        // carries write access.
        mask: EVERY_RIGHT,
        account: Some(account),
    };
    let allowed = Dacl {
        owner: Some(Account::Owner),
        present: true,
        protected: true,
        entries: vec![
            allow(Account::Owner),
            allow(Account::System),
            allow(Account::Administrators),
        ],
    };
    if dacl_refusal(&allowed).is_some() {
        return Err(
            "an access list of the owner, SYSTEM and Administrators was refused".to_owned(),
        );
    }
    // A deny entry only narrows access, and a protected list that names nobody is
    // stricter than the allowed set rather than looser.
    let narrowed = Dacl {
        entries: vec![DaclEntry {
            allows: false,
            mask: EVERY_RIGHT,
            account: Some(Account::Other("DOMAIN\\someone".to_owned())),
        }],
        ..allowed.clone()
    };
    if dacl_refusal(&narrowed).is_some() {
        return Err("a deny entry was refused as if it granted access".to_owned());
    }
    if dacl_refusal(&Dacl {
        entries: Vec::new(),
        ..allowed.clone()
    })
    .is_some()
    {
        return Err("an empty, protected access list was refused".to_owned());
    }
    // Each shape that is refused: what it is, the list that has it, and the message an
    // operator reads. The messages are the module documentation's table; the repairs
    // travel as prose when the rule cannot print them, because they name an account the
    // message reports or are two calls. `/key` stands for the file, because a command
    // must name it where its own tool takes it.
    for (what, dacl, expected) in [
        (
            "an inherited list",
            Dacl {
                protected: false,
                ..allowed.clone()
            },
            "/key is not private: its access list is inherited from the directory; \
             icacls \"/key\" /inheritance:r /grant:r \"%USERNAME%\":F",
        ),
        (
            "no list at all",
            Dacl {
                present: false,
                ..allowed.clone()
            },
            "/key is not private: it carries no access list at all, so every account is allowed",
        ),
        (
            "a fourth account",
            Dacl {
                entries: vec![allow(Account::Other("Everyone".to_owned()))],
                ..allowed.clone()
            },
            "/key is not private: it allows `Everyone`, which is not the owner, SYSTEM or \
             Administrators",
        ),
        (
            "an entry this reader cannot attribute",
            Dacl {
                entries: vec![DaclEntry {
                    allows: true,
                    mask: EVERY_RIGHT,
                    account: None,
                }],
                ..allowed.clone()
            },
            "/key is not private: it has an access entry this reader cannot attribute to an \
             account, which may allow an account that is not the owner, SYSTEM or \
             Administrators",
        ),
    ] {
        let Some(reason) = dacl_refusal(&dacl) else {
            return Err(format!("{what} was accepted"));
        };
        if is_ownership_fact(reason.fact()) {
            return Err(format!(
                "{what} was not refused as an access-list problem: {reason:?}"
            ));
        }
        let printed = refusal(reason);
        if printed != expected {
            return Err(format!("{what} reads `{printed}`, not `{expected}`"));
        }
    }
    // Ownership is a different fact with a different repair: an owner may rewrite the
    // list of what it owns, so a file owned by SYSTEM, an administrator or anyone else is
    // refused as ownership naming that account, and a file nobody owns is refused as
    // ownerless with no account invented. Each row builds the reason once and pins the
    // kind and the wording of that one refusal; the repair hands the file to `%USERNAME%`.
    let owned = |owner: Option<Account>| Dacl {
        owner,
        ..allowed.clone()
    };
    for (what, owner, expected) in [
        (
            "a file owned by SYSTEM",
            Some(Account::System),
            "/key is not private: it belongs to `SYSTEM`, which may rewrite the list; \
             icacls \"/key\" /setowner \"%USERNAME%\"",
        ),
        (
            "a file owned by an administrator",
            Some(Account::Administrators),
            "/key is not private: it belongs to `Administrators`, which may rewrite the list; \
             icacls \"/key\" /setowner \"%USERNAME%\"",
        ),
        (
            "a file owned by another account",
            Some(Account::Other("DOMAIN\\someone".to_owned())),
            "/key is not private: it belongs to `DOMAIN\\someone`, which may rewrite the \
             list; icacls \"/key\" /setowner \"%USERNAME%\"",
        ),
        (
            "a file nobody owns",
            None,
            "/key is not private: it has no owner at all, so no account can be named as \
             owning it; icacls \"/key\" /setowner \"%USERNAME%\"",
        ),
    ] {
        let Some(reason) = dacl_refusal(&owned(owner)) else {
            return Err(format!("{what} was accepted"));
        };
        if !is_ownership_fact(reason.fact()) {
            return Err(format!(
                "{what} was not refused as an ownership problem: {reason:?}"
            ));
        }
        let printed = refusal(reason);
        if printed != expected {
            return Err(format!("{what} reads `{printed}`, not `{expected}`"));
        }
    }
    // The two ownership clauses a storage root can carry: the account a new file
    // belongs to, and no owner at all.
    root_clause(
        dacl_refusal(&owned(Some(Account::Administrators)))
            .ok_or("a file owned by an administrator was accepted")?,
        NOT_PRIVATE,
        Some(ROOT_CHANGE),
    )?;
    root_clause(
        dacl_refusal(&owned(None)).ok_or("a file nobody owns was accepted")?,
        NOT_PRIVATE,
        Some(ROOT_CHANGE),
    )?;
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
/// other platform here has. The rule is decided as data by `extended_access_rule_is_exact`; this
/// case proves that the reader feeding it reads a real directory's list.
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

/// One rendering of an identity, and the same 32 bytes however they were reached.
pub(crate) fn one_rendering_round_trips() -> Result<(), String> {
    let identity = root::detached_identity().map_err(|error| error.to_string())?;
    let fingerprint = identity.fingerprint();
    let shown = fingerprint.to_string();
    if shown.len() != FINGERPRINT_LEN * 2 {
        return Err(format!("the rendering is {} characters", shown.len()));
    }
    if !shown
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(format!("the rendering `{shown}` is not lowercase hex"));
    }
    if Fingerprint::from_hex(&shown) != Some(fingerprint) {
        return Err("the rendering does not read back to the same 32 bytes".to_owned());
    }
    if Fingerprint::from_hex(&shown[..shown.len() - 2]).is_some()
        || Fingerprint::from_hex(&shown.to_uppercase()).is_some()
        || Fingerprint::from_hex(&format!("{shown}00")).is_some()
    {
        return Err("a shortened, uppercase or overlong rendering was accepted".to_owned());
    }
    // One value, one spelling: `Debug` prints the same rendering `Display` does.
    if format!("{:?}", fingerprint) != shown {
        return Err(format!(
            "`Debug` prints `{:?}`, the rendering is `{shown}`",
            fingerprint
        ));
    }
    Ok(())
}

/// The key under `root`, with a refusal rendered as its message. The cases that
/// are about *why* a file was refused call `keyfile::load_or_create` directly.
fn load(root: &Path) -> Result<Identity, String> {
    keyfile::load_or_create(root).map_err(|error| error.to_string())
}

/// The rotation ban is three source-scan invariants, and the scan that proves them
/// holds runs as a summary check over every source. What this case pins is the wiring
/// that would let it go quiet: the name the crate writes and the needle the scan looks
/// for, the needles and the two reaches of the claims — a renamed or copied path and a
/// removed directory judged everywhere, single-file writes only where the key is written
/// — the key file's own module being in the scan and inside the claims that judge it,
/// and the mint claim covering the whole tree.
pub(crate) fn no_key_rotation_is_proven() -> Result<(), String> {
    use crate::invariants as table;
    // The permanent contract, spelled out where a change to it cannot pass: the
    // path the crate builds is the root plus `identity.key`, and the scan's needle
    // is that same name.
    let path = mahbot_peers::peer::paths::identity(Path::new("root"));
    if path != Path::new("root").join("identity.key") {
        return Err(format!(
            "the key file is at {}, not directly in the root",
            path.display()
        ));
    }
    let Some(name) = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
    else {
        return Err("the key file's path has no file name".to_owned());
    };
    if table::KEY_FILE_NAME != format!("\"{name}\"") {
        return Err(format!(
            "the crate builds `{name}` and the scan looks for `{}`",
            table::KEY_FILE_NAME
        ));
    }
    if !table::workspace_sources()
        .iter()
        .any(|source| source.path == table::KEY_FILE_SOURCE)
    {
        return Err(format!(
            "{} is not in the scan, so nothing proves the key is never replaced",
            table::KEY_FILE_SOURCE
        ));
    }
    // Both claims' needles are spelled out here rather than read from the table, so a
    // form dropped from a check fails instead of quietly widening its claim.
    let replacing = table::find("identity.key_is_never_replaced")
        .ok_or_else(|| "identity.key_is_never_replaced is not in the table".to_owned())?;
    let naming = table::find("identity.key_file_name_is_one_place")
        .ok_or_else(|| "identity.key_file_name_is_one_place is not in the table".to_owned())?;
    let at = |path: &str, text: &str| table::Source::new(path, text);
    for form in [
        "std::fs::remove_dir_all(&root)?",
        "std::fs::copy(&a, &b)?",
        "std::fs::rename(&a, &key)?",
    ] {
        if (replacing.check)(&at("src/net.rs", form)).is_empty() {
            return Err(format!(
                "the replacement claim no longer flags `{form}`, which can take the key with \
                 the path it lives in"
            ));
        }
    }
    for form in [
        "std::fs::remove_file(&key)?",
        "std::fs::write(&key, bytes)?",
        "temp.persist(&key)?",
        "file.set_len(0)?",
    ] {
        if (replacing.check)(&at(table::KEY_FILE_SOURCE, form)).is_empty() {
            return Err(format!(
                "the replacement claim no longer flags `{form}` in the key's own module"
            ));
        }
        if !(replacing.check)(&at("src/net.rs", form)).is_empty() {
            return Err(format!(
                "the replacement claim flags `{form}` outside the identity module, where \
                 writing a file is ordinary work"
            ));
        }
    }
    if (naming.check)(&at("src/net.rs", "let key = keyfile::file_in(root);")).is_empty() {
        return Err("the name claim no longer flags a second route to the key's path".to_owned());
    }
    for (id, scoped) in [
        ("identity.key_is_never_replaced", true),
        ("identity.key_file_name_is_one_place", true),
        ("identity.key_is_minted_in_one_place", false),
    ] {
        let invariant =
            table::find(id).ok_or_else(|| format!("invariant {id} is not in the table"))?;
        // A scoped claim must name the key file's module; the mint claim is the one
        // that must cover everything instead, since a rig that could mint would be a
        // second way to become a machine.
        let covered = if scoped {
            invariant.covers(table::KEY_FILE_SOURCE)
        } else {
            invariant.scope.is_empty()
        };
        if !covered {
            return Err(format!(
                "{id} does not cover {} as claimed",
                table::KEY_FILE_SOURCE
            ));
        }
    }
    Ok(())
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
