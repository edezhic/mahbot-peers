//! The identity record: one ML-DSA-44 signing identity and its hybrid encryption key, a single
//! record under the storage's [`keys::IDENTITY`] key. Its container is this crate's own: the magic
//! `mahbot-peer-identity`, one fixed tag byte (2), the signing seed, the encryption secret and the
//! composite public key they must expand to. Fixed length, never rewritten: bytes after it, another
//! tag, or secrets that do not expand to the key beside them are damage and refused. A damaged
//! identity record is an open refusal: the machine does not open and never mints over it.
//!
//! `Machine::open` refuses to mint when the identity record is absent while the storage still holds
//! other records (`StateWithoutKey`): deleting the identity record alone over existing state is
//! refused, restoring it recovers the machine, and clearing the records as well starts a new one.
//! `load_or_create` mints whenever the record is absent and is for storages that hold nothing else.

use std::fmt;

use zeroize::{Zeroize, Zeroizing};

use super::Identity;
use super::key::{
    ENCRYPTION_SECRET_LEN, MLKEM_SECRET_LEN, PUBLIC_KEY_LEN, PublicKey, SEED_LEN, X25519_KEY_LEN,
};
use crate::peer::keys;
use crate::peer::storage::{Storage, StorageError};
use crate::retry::Retry;

/// The name of the beacon's own identity key file and the old layout's identity file: the one
/// spelling of the file name outside the record storage.
pub(crate) const FILE_NAME: &str = "identity.key";

/// The container's magic, which is what tells an identity record from anything else.
const MAGIC: &[u8] = b"mahbot-peer-identity";

/// The container's fixed tag, not a version field. Any other value is damage: the record is never
/// rewritten.
const TAG: u8 = 2;

const SECRETS: usize = SEED_LEN + ENCRYPTION_SECRET_LEN;

const KEY_FILE_BYTES: usize = MAGIC.len() + 1 + SECRETS + PUBLIC_KEY_LEN;

/// Read the identity record, or `None` when none is there.
pub(crate) fn load(storage: &dyn Storage) -> Result<Option<Identity>, KeyFileError> {
    let key = keys::IDENTITY;
    let Some(bytes) = storage.read(key).map_err(|source| KeyFileError::Store {
        key: key.to_owned(),
        source,
    })?
    else {
        return Ok(None);
    };
    let bytes = Zeroizing::new(bytes);
    decode(&bytes, bytes.len())
        .map(Some)
        .map_err(|reason| KeyFileError::Malformed {
            key: key.to_owned(),
            reason,
        })
}

/// Read an identity container, zeroizing a private copy of it whatever the answer. The shape is
/// checked before the copy, so a record that is not this container is rejected without copying it.
#[cfg_attr(not(feature = "internals"), allow(dead_code))]
pub(crate) fn decode_owned(bytes: &[u8]) -> Result<Identity, Malformed> {
    if bytes.is_empty() {
        return Err(Malformed::Empty);
    }
    let found = bytes.len();
    checked(bytes, found)?;
    let mut owned = bytes.to_vec();
    let decoded = decode(&owned, found);
    owned.zeroize();
    decoded
}

/// Load the identity record or mint the first one when it is absent. Callers that may have other
/// state in the storage probe it first; `Machine::open` does, so a lost identity never silently
/// becomes a new machine there.
#[cfg_attr(not(feature = "internals"), allow(dead_code))]
pub(crate) fn load_or_create(storage: &dyn Storage) -> Result<Identity, KeyFileError> {
    match load(storage)? {
        Some(identity) => Ok(identity),
        None => create(storage),
    }
}

/// The one mint, used by [`create`] and the beacon's own key file.
pub(crate) fn mint_identity() -> Result<Identity, KeyFileError> {
    Identity::mint().ok_or(KeyFileError::Mint)
}

/// Mint and record the identity for a storage [`load`] has found empty of other records. An
/// identity record is never replaced: one present now — or recorded by another writer while this
/// mint was in flight — is adopted or refused as damaged, whatever the storage's write does.
pub(crate) fn create(storage: &dyn Storage) -> Result<Identity, KeyFileError> {
    let _section = storage.exclusive().map_err(|source| KeyFileError::Store {
        key: keys::IDENTITY.to_owned(),
        source,
    })?;
    if let Some(bytes) = storage
        .read(keys::IDENTITY)
        .map_err(|source| KeyFileError::Store {
            key: keys::IDENTITY.to_owned(),
            source,
        })?
    {
        let bytes = Zeroizing::new(bytes);
        return decode(&bytes, bytes.len()).map_err(|reason| KeyFileError::Malformed {
            key: keys::IDENTITY.to_owned(),
            reason,
        });
    }
    let identity = mint_identity()?;
    let mut container = encode(&identity);
    let written = storage
        .write(keys::IDENTITY, &container)
        .map_err(|source| KeyFileError::Store {
            key: keys::IDENTITY.to_owned(),
            source,
        });
    container.zeroize();
    if let Err(error) = written {
        // A racing creator may have recorded a different identity first: adopt its key instead of
        // replacing it, so one storage has one identity. Our own record that cannot be confirmed
        // durable is never adopted, so a failed write is never reported as success.
        if let Some(bytes) = storage.read(keys::IDENTITY).ok().flatten() {
            let bytes = Zeroizing::new(bytes);
            if let Ok(winner) = decode(&bytes, bytes.len())
                && winner.fingerprint() != identity.fingerprint()
            {
                return Ok(winner);
            }
        }
        return Err(error);
    }
    Ok(identity)
}

/// The one place the identity container is spelled, so the reader and the writer cannot disagree.
pub(crate) fn encode(identity: &Identity) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(KEY_FILE_BYTES);
    bytes.extend_from_slice(MAGIC);
    bytes.push(TAG);
    bytes.extend_from_slice(identity.seed());
    let mut secret = identity.encryption_secret();
    bytes.extend_from_slice(&secret);
    secret.zeroize();
    bytes.extend_from_slice(identity.public_key().as_bytes());
    bytes
}

/// `found` is the record's length, reported in the refusals that carry it.
fn checked(bytes: &[u8], found: usize) -> Result<&[u8], Malformed> {
    if bytes.is_empty() {
        return Err(Malformed::Empty);
    }
    let Some(rest) = bytes.strip_prefix(MAGIC) else {
        return Err(Malformed::NotAKey { bytes: found });
    };
    let Some((tag, rest)) = rest.split_first() else {
        return Err(Malformed::NotAKey { bytes: found });
    };
    if *tag != TAG {
        return Err(Malformed::NotAKey { bytes: found });
    }
    if rest.len() < SECRETS + PUBLIC_KEY_LEN {
        return Err(Malformed::Truncated { bytes: found });
    }
    if rest.len() > SECRETS + PUBLIC_KEY_LEN {
        return Err(Malformed::NotAKey { bytes: found });
    }
    Ok(rest)
}

/// `found` is the record's length, reported in the refusals that carry it.
fn decode(bytes: &[u8], found: usize) -> Result<Identity, Malformed> {
    let rest = checked(bytes, found)?;
    let Some(public) = PublicKey::from_bytes(&rest[SECRETS..]) else {
        return Err(Malformed::DamagedKey);
    };
    // The length checks above make these exact, and `from_parts` wipes them whatever the answer.
    let mut seed: [u8; SEED_LEN] = rest[..SEED_LEN]
        .try_into()
        .expect("the identity record's length was checked");
    let mut x25519: [u8; X25519_KEY_LEN] = rest[SEED_LEN..SEED_LEN + X25519_KEY_LEN]
        .try_into()
        .expect("the identity record's length was checked");
    let mut mlkem: [u8; MLKEM_SECRET_LEN] = rest[SEED_LEN + X25519_KEY_LEN..SECRETS]
        .try_into()
        .expect("the identity record's length was checked");
    let identity = Identity::from_parts(&mut seed, &mut x25519, &mut mlkem, &public)
        .ok_or(Malformed::Mismatched);
    seed.zeroize();
    x25519.zeroize();
    mlkem.zeroize();
    identity
}

/// Why the identity record could not be read, minted or trusted.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyFileError {
    /// The identity record's bytes are not this build's container; the machine does not open and
    /// never mints over it.
    Malformed { key: String, reason: Malformed },
    /// The identity record is missing while the storage holds other records; no identity was
    /// minted.
    StateWithoutKey { found: Vec<String> },
    /// The storage failed to read or write the identity record.
    Store { key: String, source: StorageError },
    /// The storage could not be listed to check for state beside a missing identity record.
    Listing { source: StorageError },
    /// The system's randomness could not mint an identity.
    Mint,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Malformed {
    Empty,
    NotAKey {
        bytes: usize,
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
            Self::Malformed { key, reason } => match reason {
                Malformed::Empty => write!(
                    f,
                    "the identity record `{key}` is empty; an empty identity is refused, not \
                     re-keyed"
                ),
                Malformed::NotAKey { bytes } => write!(
                    f,
                    "the identity record `{key}` holds {bytes} bytes that this build does not read \
                     as a {KEY_FILE_BYTES}-byte mahbot-peer-identity container; refusing rather \
                     than replacing this machine's identity"
                ),
                Malformed::Truncated { bytes } => write!(
                    f,
                    "the identity record `{key}` holds {bytes} bytes of a mahbot-peer-identity \
                     container, short of the {KEY_FILE_BYTES} bytes it must have; the record is \
                     never replaced"
                ),
                Malformed::DamagedKey => write!(
                    f,
                    "the identity record `{key}` carries a public key this build refuses; the \
                     record is never replaced"
                ),
                Malformed::Mismatched => write!(
                    f,
                    "the identity record `{key}` holds secrets that do not expand to the public key \
                     beside them; neither half is believed and the record is never replaced"
                ),
            },
            Self::StateWithoutKey { found } => {
                write!(
                    f,
                    "the identity record `{}` is missing while the storage holds other records \
                     ({}) — no identity was minted over them; restore the identity record or \
                     delete the state",
                    keys::IDENTITY,
                    found.join("; ")
                )
            }
            Self::Store { key, source } => {
                write!(
                    f,
                    "the identity record `{key}` could not be reached: {source}"
                )
            }
            Self::Listing { source } => write!(
                f,
                "the storage could not be listed to check for records beside a missing identity: \
                 {source}"
            ),
            Self::Mint => f.write_str("the system's randomness could not mint an identity"),
        }
    }
}

impl std::error::Error for KeyFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store { source, .. } | Self::Listing { source } => Some(source),
            _ => None,
        }
    }
}

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("it is empty"),
            Self::NotAKey { bytes } => write!(
                f,
                "it holds {bytes} bytes that this build does not read as a {KEY_FILE_BYTES}-byte \
                 mahbot-peer-identity container"
            ),
            Self::Truncated { bytes } => write!(
                f,
                "it holds {bytes} bytes of a mahbot-peer-identity container, short of the \
                 {KEY_FILE_BYTES} bytes it must have"
            ),
            Self::DamagedKey => f.write_str("it carries a public key this build refuses"),
            Self::Mismatched => {
                f.write_str("its secrets do not expand to the public key beside them")
            }
        }
    }
}

impl std::error::Error for Malformed {}

impl KeyFileError {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::Malformed { .. } | Self::StateWithoutKey { .. } => Retry::Never,
            Self::Store { source, .. } | Self::Listing { source } => source.retry(),
            Self::Mint => Retry::Now,
        }
    }

    /// Whether a person's act can change it: a damaged, missing or unminted identity is a state
    /// the person on the machine restores or clears; a store failure is the host's.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Malformed { .. } | Self::StateWithoutKey { .. } => true,
            Self::Store { source, .. } | Self::Listing { source } => source.person_can_help(),
            Self::Mint => false,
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

    /// Every fault of the identity record's bytes is a person's: the record is restored or the
    /// state cleared on the machine the person runs.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        true
    }
}

/// The beacon's own key file under `root`: read when present, minted once when absent, and
/// published by one rename, so an interrupted write leaves no damaged key behind. Refuses a root
/// that is missing or not private to this account. Returns the sweep failures of leftover key
/// temporaries for the caller to print.
#[cfg_attr(not(feature = "internals"), allow(dead_code))]
pub(crate) fn file_load_or_create(
    root: &std::path::Path,
) -> Result<(Identity, Vec<String>), String> {
    use std::io::{Read as _, Write as _};

    use crate::identity::access::{DirectoryKind, ResolvedDirectory};
    use crate::private::{PrivateFileError, Staging};

    let root = match crate::identity::access::resolve_judged(root, DirectoryKind::StorageRoot) {
        Ok(ResolvedDirectory::Directory(root)) => root,
        Ok(ResolvedDirectory::Missing) => {
            return Err(format!(
                "{}: the key root does not exist or is not a directory; it is never created",
                root.display()
            ));
        }
        Ok(ResolvedDirectory::Refused(refusal)) => return Err(refusal.to_string()),
        Err(source) => return Err(format!("{}: {source}", root.display())),
    };
    let path = root.join(FILE_NAME);
    let detail = |error: PrivateFileError| match error {
        PrivateFileError::Io(source) => format!("{}: {source}", path.display()),
        PrivateFileError::Insecure(reason) => reason.finding_text(&path),
    };
    let read = |file: std::fs::File| -> Result<Identity, String> {
        let mut bytes = Vec::new();
        if let Err(source) = file
            .take(crate::peer::storage::MAX_RECORD_VALUE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
        {
            bytes.zeroize();
            return Err(format!("{}: {source}", path.display()));
        }
        let decoded = decode_owned(&bytes)
            .map_err(|reason| format!("{}: {reason}; the key is never replaced", path.display()));
        bytes.zeroize();
        decoded
    };
    let staging = Staging::sibling();
    let opened = crate::private::open_private(&path).map_err(detail)?;
    let (identity, failures) = if let Some(file) = opened {
        (read(file)?, staging.sweep_temps(&root, ".identity.key."))
    } else {
        let mut temp = staging
            .private_temp(&path, ".identity.key.")
            .map_err(detail)?;
        let identity = mint_identity().map_err(|error| format!("{}: {error}", path.display()))?;
        let mut container = encode(&identity);
        let written = temp
            .write_all(&container)
            .map_err(|source| format!("{}: {source}", path.display()))
            .and_then(|()| {
                temp.as_file()
                    .sync_all()
                    .map_err(|source| format!("{}: {source}", path.display()))
            });
        container.zeroize();
        written?;
        match temp.persist_noclobber(&path) {
            Ok(_) => {
                staging
                    .sync_after_publish(&path)
                    .map_err(|source| format!("{}: {source}", path.display()))?;
                (identity, Vec::new())
            }
            Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
                staging
                    .sync_after_publish(&path)
                    .map_err(|source| format!("{}: {source}", path.display()))?;
                let file = crate::private::open_private(&path)
                    .map_err(detail)?
                    .ok_or_else(|| format!("{}: {error}", path.display()))?;
                (read(file)?, Vec::new())
            }
            Err(error) => {
                return Err(format!("{}: {}", path.display(), error.error));
            }
        }
    };
    let failures = failures
        .into_iter()
        .map(|failure| failure.to_string())
        .collect();
    Ok((identity, failures))
}
