//! The key file: one ML-DSA-44 identity under one storage root.
//!
//! # The contract
//!
//! Two things here are a compatibility contract with every installation that
//! already exists, because a key is never rotated and there is no migration:
//!
//! - **The name**: the key file is `<root>/identity.key`, the one
//!   [`file_in`] builds. Reaching the key takes
//!   that function, or the literal name in a file no crate but this one ships; both
//!   are source-scan invariants.
//! - **The format**: this crate's own container, not a key encoding borrowed from a
//!   provider: the magic `mahbot-peer-identity`, one version byte, the 32-byte seed the
//!   key is minted from, and the 1334-byte public key it must expand to. The seed alone
//!   would be a whole key — and a bit flip in it would be a different machine — so the
//!   public key is stored beside it and checked on every load: a file whose halves
//!   disagree is refused, and so is one whose public key no longer parses. The
//!   container holds key material and no cryptography: the expansion of a seed into a
//!   key is the provider's. Its length is fixed, so a file with bytes after it is
//!   refused too, and any version but this one is refused: the file is never rewritten,
//!   so a newer build's container is not this build's to read.
//!
//! A key file of the classical build this one replaces is a well-formed ed25519 PKCS#8
//! structure, not a damaged file. It is refused as [`Malformed::Superseded`] — named as
//! itself, because the step it asks for is the operator's: deleting the root is how a
//! storage root becomes a new machine, and this build never re-keys one in place.
//!
//! # What it guarantees
//!
//! - The key is created once. Two creators racing on one root end with one
//!   identity: the key is written beside the file, flushed, and published by an
//!   operation that fails if the name already exists, so a half-written file is
//!   never visible at the key's path. A creator that loses reads the winner's key.
//! - The key is never replaced. There is no rotation, no renewal and no timer
//!   anywhere in the crate; an existing file is read or refused, never rewritten,
//!   and a zero-length, truncated or unparsable file is a refusal rather than a silent
//!   re-key. Becoming a new machine is therefore always a deliberate act: deleting
//!   the root. That is the whole cost of losing the key: a new identity, unknown
//!   to every other machine, and a fresh acquaintance with each of them.
//! - No account but the owner can reach it, and on Windows the two system accounts a
//!   backup needs: on unix the mode and the owning account, on macOS also the extended
//!   access list, on Windows a protected list naming the owner, `SYSTEM` and
//!   `Administrators` — chosen so an operator is never pushed into loosening the
//!   check — and the file owned by the account the process runs as, because an owner
//!   may rewrite the list of what it owns. Any other reach is a
//!   [`KeyFileError::Insecure`], which is
//!   distinct from "missing" and from "not a key", so a caller cannot confuse it with
//!   either and cannot continue silently. Its message names the accounts involved —
//!   or says that no account can be named — and, where one command built from the
//!   path (and, on Windows, `%USERNAME%`) restores exactly the state the rule requires,
//!   that command; `identity::access` lists every refusal with its platform and its
//!   words, and gives the dependency of each repair it does not append.
//!   [`KeyFileError::RootNotPrivate`] is the
//!   refusal when the storage root itself hands a new file an access its mode cannot
//!   override: it happens before a key is minted, names the root and what has to
//!   change, and appends a command only for two access-list causes — a macOS entry or
//!   an inherited Windows list.
//! - A copy of a storage root is the same identity. That is how a restored backup
//!   keeps its machine, and it is also a clone: the transport refuses a peer that
//!   presents this machine's own key, which the transport refuses as `OwnIdentity`.
//! - The file is flushed before it is published. The directory entry itself is not
//!   fsynced, so a power loss in the instant after a first start can lose the key —
//!   which is the documented "the key is gone, so this is a new machine" case, not
//!   a replacement of one key by another.
//!
//! The root arrives from outside and is never resolved here: this module reads no
//! configuration and no ambient state. The root must exist; it is not created.

use std::fmt;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use super::Identity;
use super::access::Insecurity;
use super::key::{PUBLIC_KEY_LEN, PublicKey, SEED_LEN};
use crate::private;

/// The key file's name inside a storage root. Permanent: see the module docs.
///
/// Private on purpose: [`file_in`] is the one way to build the path, and the name
/// invariant scans for both it and the literal. A public constant would be a third
/// way in that no scan can see — enough to delete or rewrite the key without ever
/// naming `identity.key`.
const FILE_NAME: &str = "identity.key";

/// The container's magic, which is also what tells a key file from anything else.
const MAGIC: &[u8] = b"mahbot-peer-identity";

/// The container's version. Any other value is refused: the file is never rewritten, so a
/// newer build's container is not this build's to read.
const VERSION: u8 = 1;

/// The key file's length: the magic, the version, the seed and the public key.
const KEY_FILE_BYTES: usize = MAGIC.len() + 1 + SEED_LEN + PUBLIC_KEY_LEN;

/// The reader's cap: one byte past the container, so a file with bytes after it is refused
/// instead of being read as a prefix.
const MAX_BYTES: u64 = KEY_FILE_BYTES as u64 + 1;

/// The AlgorithmIdentifier of an ed25519 PKCS#8 key: `SEQUENCE { OID 1.3.101.112 }`.
const ED25519_ALGORITHM: [u8; 7] = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

/// The two lengths the classical build wrote: the v1 form is the seed alone, the v2 form the
/// seed and the public key beside it.
const ED25519_V1_BYTES: usize = 48;
/// See [`ED25519_V1_BYTES`].
const ED25519_V2_BYTES: usize = 83;

/// The key file's path inside `root`.
///
/// Crate-internal: [`crate::peer::paths::identity`] is the public spelling a person's backup or
/// repair calls, and it calls this function rather than building the path itself.
#[must_use]
pub fn file_in(root: &Path) -> PathBuf {
    root.join(FILE_NAME)
}

/// Load the identity stored under `root`, creating it if nothing is there.
///
/// # Errors
///
/// Any [`KeyFileError`]: the file is reachable by another account, it holds
/// something that is not a key, or it could not be read or created. A refusal
/// never writes a key of its own.
pub(crate) fn load_or_create(root: &Path) -> Result<Identity, KeyFileError> {
    if !root.is_dir() {
        return Err(KeyFileError::RootMissing {
            path: root.to_owned(),
        });
    }
    let path = file_in(root);
    match read(&path)? {
        Some(identity) => Ok(identity),
        None => create(root),
    }
}

/// Why the identity under a storage root could not be loaded or created.
#[derive(Debug)]
pub enum KeyFileError {
    /// The storage root does not exist, or is not a directory. It is never created
    /// here: a mistyped or deleted root must fail loudly instead of minting a new
    /// identity under a path that is not this machine's.
    RootMissing { path: PathBuf },
    /// An existing key file is reachable by an account the rule does not allow. Distinct
    /// from a missing file and from a malformed one: this is a refusal, not an
    /// absence.
    Insecure { path: PathBuf, reason: Insecurity },
    /// A new key file could not be made private inside the storage root, so no key
    /// was minted and nothing was written. The file does not exist: what has to change
    /// is the root — the access it gives the files created under it, or the account a
    /// new file ends up belonging to. The message names the root and what has to
    /// change, and appends a command only for two access-list causes — a macOS entry
    /// or an inherited Windows list. `crate::identity::access`'s documentation states
    /// the rule that decides which causes get one and gives the repairs for the rest.
    RootNotPrivate { root: PathBuf, reason: Insecurity },
    /// The file exists and holds something that is not a key this crate can read.
    /// Nothing was written in its place.
    ///
    /// Access is read before contents: a file that is both reachable by another
    /// account and not a key is refused as [`Self::Insecure`] first, because its access
    /// is what has to be repaired before its bytes matter. A file whose access is
    /// already right is refused here, as [`Malformed`].
    Malformed { path: PathBuf, reason: Malformed },
    /// The key file could not be read or published, a key could not be minted for it,
    /// or the access of a file could not be read — an unavailable entropy source, or an
    /// owner the platform can neither name nor spell, for instance. `path` is the key
    /// file's, even when the failure was reading the temporary file a create writes
    /// beside it.
    Io { path: PathBuf, source: io::Error },
}

/// What is wrong with a file that is not a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Malformed {
    /// The file is empty: a write that never landed, not a key.
    Empty,
    /// The file has bytes and they are not this crate's key container: a foreign format, or this
    /// build's container with bytes after it.
    NotAKey {
        /// How many bytes were found.
        bytes: usize,
    },
    /// The file is this crate's container under a version this build does not read. Named as a
    /// version rather than as "not a key", because the file is one — of a build this one does
    /// not follow — and the file is never rewritten, so the way forward is the operator's.
    Unsupported {
        /// The version byte the file carries.
        version: u8,
    },
    /// The file opens this crate's container and stops before its end: a write that did not
    /// finish, refused rather than read as some other machine.
    Truncated {
        /// How many bytes were found.
        bytes: usize,
    },
    /// The file is this crate's container, and the public key it carries does not parse: a
    /// damaged file of this build's own format, refused rather than read as some other machine.
    DamagedKey,
    /// The file is this crate's container, and its seed does not expand to the public key
    /// stored beside it. Either half could be the damaged one, so neither is believed: the
    /// machine is refused rather than becoming the one the other half names.
    Mismatched,
    /// The file is a well-formed ed25519 PKCS#8 key: the identity format of the classical
    /// build this one replaces.
    ///
    /// Named as itself rather than as "not a key", because the step it asks for is the
    /// operator's and it is a different one: this build does not read the classical key and
    /// never re-keys a root in place, so the way forward is deleting the root — the same
    /// deliberate act that makes any new machine.
    Superseded {
        /// How many bytes were found.
        bytes: usize,
    },
}

impl fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootMissing { path } => write!(
                f,
                "{}: the storage root does not exist or is not a directory; it is never created",
                path.display()
            ),
            Self::Insecure { path, reason } => {
                write!(f, "{} is not private: {reason}", path.display())?;
                // The message is the one an operator acts on, so the command names
                // this file: a command with "it" in place of a path is not a command.
                match reason.remedy(path) {
                    Some(command) => write!(f, "; {command}"),
                    None => Ok(()),
                }
            }
            Self::RootNotPrivate { root, reason } => {
                write!(
                    f,
                    "the storage root {} gives a new key file an access that is not private: ",
                    root.display()
                )?;
                reason.write_fact(f)?;
                f.write_str(match reason {
                    Insecurity::Owner { .. } | Insecurity::ForeignOwner { .. } => {
                        "; no key was written, and the account the new file belongs to is \
                         what has to change"
                    }
                    Insecurity::Unowned => {
                        "; no key was written, and the ownership of the new file is what \
                         has to change"
                    }
                    _ => "; no key was written, and the directory is what has to change",
                })?;
                // Only an access-list cause carries a remedy built from the root: a
                // mode on a directory is not `chmod 600`'s business (it would strip
                // the traverse bit), and an owner is stated by the clause above. The
                // other access-list shapes carry no remedy, so `remedy` is `None`.
                match reason {
                    Insecurity::AccessList { .. } => match reason.remedy(root) {
                        Some(command) => write!(f, "; {command}"),
                        None => Ok(()),
                    },
                    _ => Ok(()),
                }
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
                    "{} holds a key file whose seed and public key do not agree; refusing rather \
                     than becoming a different machine",
                    path.display()
                ),
                Malformed::Superseded { bytes } => write!(
                    f,
                    "{} holds an ed25519 key of the classical build ({bytes} bytes); this build \
                     does not read it and never replaces a key in place — deleting the storage \
                     root is how this machine becomes a new one",
                    path.display()
                ),
            },
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
        }
    }
}

impl std::error::Error for KeyFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::RootMissing { .. }
            | Self::Insecure { .. }
            | Self::RootNotPrivate { .. }
            | Self::Malformed { .. } => None,
        }
    }
}

/// Read the key at `path`, or `None` if nothing is there.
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
    let (bytes, length) =
        private::read_capped(file, MAX_BYTES).map_err(|source| KeyFileError::Io {
            path: path.to_owned(),
            source,
        })?;
    if bytes.is_empty() {
        return Err(KeyFileError::Malformed {
            path: path.to_owned(),
            reason: Malformed::Empty,
        });
    }
    // The file's own length, which is more than was read when it is past the cap.
    let found = length.map_or(bytes.len(), |length| {
        usize::try_from(length).unwrap_or(usize::MAX)
    });
    match decode(&bytes) {
        Decoded::Key(identity) => Ok(Some(identity)),
        Decoded::Mismatched => Err(KeyFileError::Malformed {
            path: path.to_owned(),
            reason: Malformed::Mismatched,
        }),
        Decoded::Truncated => Err(KeyFileError::Malformed {
            path: path.to_owned(),
            reason: Malformed::Truncated { bytes: found },
        }),
        Decoded::DamagedKey => Err(KeyFileError::Malformed {
            path: path.to_owned(),
            reason: Malformed::DamagedKey,
        }),
        Decoded::Version(version) => Err(KeyFileError::Malformed {
            path: path.to_owned(),
            reason: Malformed::Unsupported { version },
        }),
        Decoded::Foreign if is_superseded(&bytes) => Err(KeyFileError::Malformed {
            path: path.to_owned(),
            reason: Malformed::Superseded { bytes: found },
        }),
        Decoded::Foreign => Err(KeyFileError::Malformed {
            path: path.to_owned(),
            reason: Malformed::NotAKey { bytes: found },
        }),
    }
}

/// The container's bytes: magic, version, seed, public key. The one place a key file is
/// spelled, so the reader and the writer cannot disagree about it.
fn encode(identity: &Identity) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(KEY_FILE_BYTES);
    bytes.extend_from_slice(MAGIC);
    bytes.push(VERSION);
    bytes.extend_from_slice(identity.seed());
    bytes.extend_from_slice(identity.public_key().as_bytes());
    bytes
}

/// What a key file's bytes hold.
enum Decoded {
    /// The container, with a seed and a public key that agree.
    Key(Identity),
    /// The container, with a seed and a public key that do not agree.
    Mismatched,
    /// This build's container, cut short of its length.
    Truncated,
    /// This build's container, and the public key it carries does not parse.
    DamagedKey,
    /// This build's container under a version this build does not read.
    Version(u8),
    /// Anything else: a foreign format, or a length that is not the container's.
    Foreign,
}

/// The identity a key file's bytes hold, or why they hold none.
fn decode(bytes: &[u8]) -> Decoded {
    let Some(rest) = bytes.strip_prefix(MAGIC) else {
        return Decoded::Foreign;
    };
    let Some((version, rest)) = rest.split_first() else {
        return Decoded::Foreign;
    };
    if *version != VERSION {
        return Decoded::Version(*version);
    }
    if rest.len() < SEED_LEN + PUBLIC_KEY_LEN {
        return Decoded::Truncated;
    }
    if rest.len() > SEED_LEN + PUBLIC_KEY_LEN {
        return Decoded::Foreign;
    }
    let Ok(seed) = <[u8; SEED_LEN]>::try_from(&rest[..SEED_LEN]) else {
        return Decoded::Foreign;
    };
    let Some(public) = PublicKey::from_spki(&rest[SEED_LEN..]) else {
        return Decoded::DamagedKey;
    };
    match Identity::from_seed(seed, &public) {
        Some(identity) => Decoded::Key(identity),
        None => Decoded::Mismatched,
    }
}

/// Whether these bytes are the classical build's key file: a PKCS#8 structure of one of its two
/// lengths whose algorithm is ed25519.
///
/// Both forms that build wrote — the 48-byte v1 and the 83-byte v2 — are identified by their
/// length, the `02 01` header of the PKCS#8 version field they both carry, and the ed25519
/// algorithm identifier. The version value differs between the two forms, so it is the algorithm,
/// not the value, that says what the file is. A file of any other length is not one of them,
/// whatever its first bytes look like: naming it as the classical build's would ask an operator
/// to delete a root for a file that build never wrote.
fn is_superseded(bytes: &[u8]) -> bool {
    matches!(bytes.len(), ED25519_V1_BYTES | ED25519_V2_BYTES)
        && bytes.first() == Some(&0x30)
        && bytes.get(2..4) == Some([0x02, 0x01].as_slice())
        && bytes.get(5..12) == Some(ED25519_ALGORITHM.as_slice())
}

/// Mint a key and publish it under `root` unless another creator already did.
fn create(root: &Path) -> Result<Identity, KeyFileError> {
    let path = file_in(root);
    let io_error = |source| KeyFileError::Io {
        path: path.clone(),
        source,
    };
    // Beside the destination, so publishing is a rename within one directory: a
    // copy of the key never exists under a name a reader of the key would use.
    let mut temp = private::private_temp(&path, ".identity.key.").map_err(|error| match error {
        private::PrivateFileError::Insecure(reason) => KeyFileError::RootNotPrivate {
            root: root.to_owned(),
            reason,
        },
        private::PrivateFileError::Io(source) => io_error(source),
    })?;
    // Minted last, so a refused root never has a key generated for it: nothing
    // private exists, even in memory, until the file it would live in is known to
    // be one only the accounts the rule allows can read.
    let identity = mint(&path)?;
    temp.write_all(&encode(&identity)).map_err(io_error)?;
    temp.as_file().sync_all().map_err(io_error)?;
    match temp.persist_noclobber(&path) {
        Ok(_) => Ok(identity),
        // A racing creator published first. Its key is the identity of this root;
        // publishing over it would turn both machines into different peers.
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            read(&path)?.ok_or_else(|| io_error(error.error))
        }
        Err(error) => Err(io_error(error.error)),
    }
}

/// A fresh ML-DSA-44 key. The only place in the crate a key is minted, and it runs
/// only when the key file is absent.
///
/// An unavailable entropy source or an unparsable generated key is a typed
/// [`KeyFileError::Io`]: the caller cannot mint its way around it, and it must not
/// be a panic inside library code.
fn mint(path: &Path) -> Result<Identity, KeyFileError> {
    Identity::mint().ok_or_else(|| KeyFileError::Io {
        path: path.to_owned(),
        source: io::Error::other("the system randomness source is unavailable"),
    })
}
