//! The key file: one ML-DSA-44 signing identity and its hybrid encryption key under one storage
//! root, at `<root>/identity.key`. Its container is this crate's own: the magic
//! `mahbot-peer-identity`, one version byte, the signing seed, the encryption secret and the
//! composite public key they must expand to. Fixed length, never rewritten: bytes after it, another
//! version, or secrets that do not expand to the key beside them are refused. A publish is staged
//! beside the key or in the configured temporary directory, and both the root and a separate
//! temporary directory are flushed after the rename, so the key's entry is durable before the
//! identity is returned.
//!
//! `Machine::open` refuses to mint when the key is missing while the root still holds
//! identity-owned state (`StateWithoutKey`): deleting the key file alone over existing state is
//! refused, restoring it recovers the machine, and clearing the identity-owned state as well
//! starts a new one. `load_or_create` mints whenever the key is absent and is for roots that
//! hold nothing else, such as the beacon's.

use std::fmt;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroize;

use super::Identity;
use super::access::{self, DirectoryKind, Insecurity, ResolvedDirectory, RootRefusal};
use super::key::{
    ENCRYPTION_SECRET_LEN, MLKEM_SECRET_LEN, PUBLIC_KEY_LEN, PublicKey, SEED_LEN, X25519_KEY_LEN,
};
use crate::private::{self, Staging};
use crate::retry::{Retry, io_retry};

/// Private, so [`file_in`] is the only way to build the key's path.
const FILE_NAME: &str = "identity.key";

/// The container's magic, which is what tells a key file from anything else.
const MAGIC: &[u8] = b"mahbot-peer-identity";

/// Any other value is refused: the file is never rewritten, so another version is not this build's.
const VERSION: u8 = 2;

const SECRETS: usize = SEED_LEN + ENCRYPTION_SECRET_LEN;

const KEY_FILE_BYTES: usize = MAGIC.len() + 1 + SECRETS + PUBLIC_KEY_LEN;

/// One byte past the container, so a file with bytes after it is refused, not read as a prefix.
const MAX_BYTES: u64 = KEY_FILE_BYTES as u64 + 1;

/// [`crate::peer::paths::identity`] is the public spelling a person's backup or repair calls.
#[must_use]
pub fn file_in(root: &Path) -> PathBuf {
    root.join(FILE_NAME)
}

/// Read the root's key when it is there, judging the root first and sweeping its leftover
/// temporaries once the key exists. Before it exists, a temporary may belong to a live creator and
/// is left for the next open.
pub(crate) fn load(
    root: &Path,
) -> Result<(Option<Identity>, Vec<private::SweepFailure>), KeyFileError> {
    match access::resolve_judged(root, DirectoryKind::StorageRoot) {
        Ok(ResolvedDirectory::Directory(_)) => {}
        Ok(ResolvedDirectory::Missing) => {
            return Err(KeyFileError::RootMissing {
                path: root.to_owned(),
            });
        }
        Ok(ResolvedDirectory::Refused(refusal)) => return Err(KeyFileError::Root(refusal)),
        Err(source) => {
            return Err(KeyFileError::Io {
                path: root.to_owned(),
                source,
            });
        }
    }
    load_checked(root, &Staging::sibling())
}

/// The same load through `staging`, sweeping both the root and a configured temporary directory;
/// the caller has already resolved and judged `root`.
pub(crate) fn load_staged(
    root: &Path,
    staging: &Staging,
) -> Result<(Option<Identity>, Vec<private::SweepFailure>), KeyFileError> {
    load_checked(root, staging)
}

fn load_checked(
    root: &Path,
    staging: &Staging,
) -> Result<(Option<Identity>, Vec<private::SweepFailure>), KeyFileError> {
    if !root.is_dir() {
        return Err(KeyFileError::RootMissing {
            path: root.to_owned(),
        });
    }
    let identity = read(&file_in(root))?;
    let failures = if identity.is_some() {
        staging.sweep_temps(root, ".identity.key.")
    } else {
        Vec::new()
    };
    Ok((identity, failures))
}

/// Load the root's key or mint the first one when it is absent. Callers that may have other
/// identity-owned state under the root probe it first; `Machine::open` does, so a lost key never
/// silently becomes a new machine there.
#[cfg_attr(not(feature = "internals"), allow(dead_code))]
pub(crate) fn load_or_create(root: &Path) -> Result<Identity, KeyFileError> {
    load_or_create_with_sweep(root).map(|(identity, _)| identity)
}

/// The same load-or-create, reporting leftover key temporaries the sweep could not remove.
pub(crate) fn load_or_create_with_sweep(
    root: &Path,
) -> Result<(Identity, Vec<private::SweepFailure>), KeyFileError> {
    match load(root)? {
        (Some(identity), failures) => Ok((identity, failures)),
        (None, _) => Ok((create(root)?, Vec::new())),
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum KeyFileError {
    /// Never created here: a mistyped root must fail loudly, not mint a new identity under it.
    RootMissing { path: PathBuf },
    /// Judged before anything is created, so nothing was read and no key was minted.
    Root(RootRefusal),
    /// Distinct from a missing file and from a malformed one: a refusal, not an absence.
    Insecure { path: PathBuf, reason: Insecurity },
    /// No key was minted and nothing was written; what has to change is the root, or the account a
    /// new file ends up belonging to. Only two access-list causes carry a command: a macOS entry
    /// or an inherited Windows list.
    RootNotPrivate { root: PathBuf, reason: Insecurity },
    /// Access is read first: a file both reachable and malformed is refused as [`Self::Insecure`].
    Malformed { path: PathBuf, reason: Malformed },
    /// The key file is missing while the root holds identity-owned state; no key was minted.
    StateWithoutKey { root: PathBuf, found: Vec<String> },
    /// `path` is the key file's, or a state path the missing-key probe could not read, or the
    /// temporary file a create writes.
    Io { path: PathBuf, source: io::Error },
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Malformed {
    Empty,
    NotAKey {
        bytes: usize,
    },
    /// Named as a version, not "not a key": the file is never rewritten, so the operator decides.
    Unsupported {
        version: u8,
    },
    Truncated {
        bytes: usize,
    },
    DamagedKey,
    /// Either half could be damaged, so neither is believed: the machine is refused.
    Mismatched,
}

impl fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootMissing { path } => write!(
                f,
                "{}: the storage root does not exist or is not a directory; it is never created",
                path.display()
            ),
            Self::Root(refusal) => refusal.fmt(f),
            Self::Insecure { path, reason } => reason.write_finding(f, path),
            Self::RootNotPrivate { root, reason } => {
                write!(
                    f,
                    "the storage root {} gives a new key file an access that {}: {reason}",
                    root.display(),
                    reason.fault()
                )?;
                f.write_str("; no key was written")?;
                if let Some(change) = reason.change() {
                    write!(f, ", and {change}")?;
                }
                // Only an access-list cause carries a command: a mode is not `chmod 600`'s.
                #[cfg(any(target_os = "macos", feature = "internals"))]
                if matches!(
                    reason.repair(),
                    Some(crate::identity::access::Repair::ClearExtendedEntries)
                ) && let Some(command) = reason.remedy(root)
                {
                    write!(f, "; {command}")?;
                }
                #[cfg(any(windows, feature = "internals"))]
                if matches!(
                    reason.repair(),
                    Some(crate::identity::access::Repair::ProtectWindowsList)
                ) && let Some(command) = reason.remedy(root)
                {
                    write!(f, "; {command}")?;
                }
                Ok(())
            }
            Self::Malformed { path, reason } => match reason {
                Malformed::Empty => write!(
                    f,
                    "{} is empty; a zero-length key file is refused, not re-keyed",
                    path.display()
                ),
                Malformed::NotAKey { bytes } => write!(
                    f,
                    "{} holds {bytes} bytes that this build does not read as a \
                     {KEY_FILE_BYTES}-byte mahbot-peer-identity key file; refusing rather than \
                     replacing this machine's identity",
                    path.display()
                ),
                Malformed::Unsupported { version } => write!(
                    f,
                    "{} holds a mahbot-peer-identity key file of version {version}; this build \
                     reads version {VERSION} and never rewrites the file",
                    path.display()
                ),
                Malformed::Truncated { bytes } => write!(
                    f,
                    "{} holds {bytes} bytes of a mahbot-peer-identity key file, short of the \
                     {KEY_FILE_BYTES}-byte container; refusing rather than replacing this \
                     machine's identity",
                    path.display()
                ),
                Malformed::DamagedKey => write!(
                    f,
                    "{} holds a mahbot-peer-identity key file whose public key does not parse; \
                     refusing rather than replacing this machine's identity",
                    path.display()
                ),
                Malformed::Mismatched => write!(
                    f,
                    "{} holds a key file whose secrets and public key do not agree; refusing \
                     rather than becoming a different machine",
                    path.display()
                ),
            },
            Self::StateWithoutKey { root, found } => write!(
                f,
                "{} is missing while the storage root {} holds identity-owned state ({}); no key \
                 was minted; restore the key file, or clear that state to start a new machine",
                file_in(root).display(),
                root.display(),
                found.join("; ")
            ),
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
        }
    }
}

impl std::error::Error for KeyFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::RootMissing { .. }
            | Self::Root(_)
            | Self::Insecure { .. }
            | Self::RootNotPrivate { .. }
            | Self::Malformed { .. }
            | Self::StateWithoutKey { .. } => None,
        }
    }
}

fn read(path: &Path) -> Result<Option<Identity>, KeyFileError> {
    let file = match private::open_private(path) {
        Ok(Some(file)) => file,
        Ok(None) => return Ok(None),
        Err(private::PrivateFileError::Insecure(reason)) => {
            return Err(KeyFileError::Insecure {
                path: path.to_owned(),
                reason,
            });
        }
        Err(private::PrivateFileError::Io(source)) => {
            return Err(KeyFileError::Io {
                path: path.to_owned(),
                source,
            });
        }
    };
    let (mut bytes, length) =
        private::read_capped(file, MAX_BYTES).map_err(|source| KeyFileError::Io {
            path: path.to_owned(),
            source,
        })?;
    let malformed = |reason| KeyFileError::Malformed {
        path: path.to_owned(),
        reason,
    };
    if bytes.is_empty() {
        return Err(malformed(Malformed::Empty));
    }
    let found = length.map_or(bytes.len(), |length| {
        usize::try_from(length).unwrap_or(usize::MAX)
    });
    let decoded = decode(&bytes, found);
    // The container carries the seed, so this buffer is wiped as soon as it has been read.
    bytes.zeroize();
    decoded.map(Some).map_err(malformed)
}

/// The one place a key file is spelled, so the reader and the writer cannot disagree about it.
fn encode(identity: &Identity) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(KEY_FILE_BYTES);
    bytes.extend_from_slice(MAGIC);
    bytes.push(VERSION);
    bytes.extend_from_slice(identity.seed());
    let mut secret = identity.encryption_secret();
    bytes.extend_from_slice(&secret);
    secret.zeroize();
    bytes.extend_from_slice(identity.public_key().as_bytes());
    bytes
}

/// `found` is the file's length, reported in the refusals that carry it.
fn decode(bytes: &[u8], found: usize) -> Result<Identity, Malformed> {
    let Some(rest) = bytes.strip_prefix(MAGIC) else {
        return Err(Malformed::NotAKey { bytes: found });
    };
    let Some((version, rest)) = rest.split_first() else {
        return Err(Malformed::NotAKey { bytes: found });
    };
    if *version != VERSION {
        return Err(Malformed::Unsupported { version: *version });
    }
    if rest.len() < SECRETS + PUBLIC_KEY_LEN {
        return Err(Malformed::Truncated { bytes: found });
    }
    if rest.len() > SECRETS + PUBLIC_KEY_LEN {
        return Err(Malformed::NotAKey { bytes: found });
    }
    let Some(public) = PublicKey::from_bytes(&rest[SECRETS..]) else {
        return Err(Malformed::DamagedKey);
    };
    // The length checks above make these exact, and `from_parts` wipes them whatever the answer.
    let mut seed: [u8; SEED_LEN] = rest[..SEED_LEN]
        .try_into()
        .expect("the key file's length was checked");
    let mut x25519: [u8; X25519_KEY_LEN] = rest[SEED_LEN..SEED_LEN + X25519_KEY_LEN]
        .try_into()
        .expect("the key file's length was checked");
    let mut mlkem: [u8; MLKEM_SECRET_LEN] = rest[SEED_LEN + X25519_KEY_LEN..SECRETS]
        .try_into()
        .expect("the key file's length was checked");
    Identity::from_parts(&mut seed, &mut x25519, &mut mlkem, &public).ok_or(Malformed::Mismatched)
}

/// Mint the key for a root [`load`] has already judged and found empty of identity-owned state.
pub(crate) fn create(root: &Path) -> Result<Identity, KeyFileError> {
    create_staged(root, &Staging::sibling())
}

/// The same mint, staging the temporary in `staging`'s directory when one is configured.
pub(crate) fn create_staged(root: &Path, staging: &Staging) -> Result<Identity, KeyFileError> {
    let path = file_in(root);
    let io_error = |source| KeyFileError::Io {
        path: path.clone(),
        source,
    };
    let mut temp = staging
        .private_temp(&path, ".identity.key.")
        .map_err(|error| match error {
            private::PrivateFileError::Insecure(reason) => match staging.dir() {
                Some(dir) if dir != root => KeyFileError::Insecure {
                    path: dir.to_owned(),
                    reason,
                },
                _ => KeyFileError::RootNotPrivate {
                    root: root.to_owned(),
                    reason,
                },
            },
            private::PrivateFileError::Io(source) => io_error(source),
        })?;
    // Minted last, so a refused root never has a key generated for it.
    let identity = mint(&path)?;
    // The buffer is wiped once it has been written and flushed; the copy on disk is the key file.
    let mut container = encode(&identity);
    let written = temp
        .write_all(&container)
        .map_err(io_error)
        .and_then(|()| temp.as_file().sync_all().map_err(io_error));
    container.zeroize();
    written?;
    match temp.persist_noclobber(&path) {
        Ok(_) => {
            // The root is flushed after the publish, and a separate temporary directory too, so
            // the key's entry is durable before the identity is handed out.
            staging.sync_after_publish(&path).map_err(io_error)?;
            Ok(identity)
        }
        // A racing creator published first: its key is this root's identity, and publishing over
        // it would turn both machines into different peers. Its entry is flushed here too, so the
        // key is durable before this machine adopts it.
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            staging.sync_after_publish(&path).map_err(io_error)?;
            read(&path)?.ok_or_else(|| io_error(error.error))
        }
        Err(error) => Err(io_error(error.error)),
    }
}

/// An unavailable entropy source is a typed [`KeyFileError::Io`], never a panic in library code.
fn mint(path: &Path) -> Result<Identity, KeyFileError> {
    Identity::mint().ok_or_else(|| KeyFileError::Io {
        path: path.to_owned(),
        source: io::Error::other("the system randomness source is unavailable"),
    })
}

impl KeyFileError {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::RootMissing { .. } | Self::Malformed { .. } | Self::StateWithoutKey { .. } => {
                Retry::Never
            }
            Self::Root(refusal) => refusal.retry(),
            Self::Insecure { reason, .. } | Self::RootNotPrivate { reason, .. } => reason.retry(),
            Self::Io { source, .. } => io_retry(source),
        }
    }

    /// Whether a person's act can change this: a permission refusal, a read-only filesystem or a
    /// full disk is a person's, while a busy or temporary I/O fault is retried.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Io { .. } => matches!(self.retry(), Retry::Never),
            Self::RootMissing { .. } => false,
            Self::Insecure { reason, .. } | Self::RootNotPrivate { reason, .. } => {
                reason.person_can_help()
            }
            Self::Root(refusal) => refusal.person_can_help(),
            Self::Malformed { .. } | Self::StateWithoutKey { .. } => true,
        }
    }
}

impl Malformed {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        Retry::Never
    }

    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        true
    }
}
