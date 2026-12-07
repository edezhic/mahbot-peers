//! The key file: one ML-DSA-44 identity under one storage root.
//!
//! # The contract
//!
//! Two things here are permanent, because a key is never rotated and is never replaced:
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
//!   so a container of another version is not this build's to read.
//!
//! A file of any other shape — an empty file, a foreign format, a container cut short or
//! damaged — is refused, each as the fault it is, and nothing is written in its place.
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
//!   override: it happens before a key is minted, names the root and — when the cause
//!   has a finding — what has to change, and appends a command only for two access-list
//!   causes: a macOS entry or an inherited Windows list. A rule the platform would not
//!   let look has no finding, so its message names no repair.
//! - The storage root is judged before anything is created in it. No account but the
//!   owner may create, remove or rename what is inside the root, or inside the directory
//!   that holds it: a root another account can write is one where that account can delete
//!   the key, which is a new identity and every pair gone, or a record, which is a silent
//!   un-pairing. [`KeyFileError::Root`] is that refusal, and it names the directory and the
//!   fact, with the command the fact has. A root that is a symbolic link is resolved and its
//!   target judged, because a product's root may legitimately be a link; a root that is
//!   missing, or is not a directory, is [`KeyFileError::RootMissing`] and is never created.
//! - A copy of a storage root is the same identity. That is how a restored backup
//!   keeps its machine, and it is also a clone: the transport refuses a peer that
//!   presents this machine's own key, which the transport refuses as `OwnIdentity`.
//! - The file is flushed before it is published. The directory entry itself is not
//!   fsynced, so a power loss in the instant after a first start can lose the key —
//!   which is the documented "the key is gone, so this is a new machine" case, not
//!   a replacement of one key by another.
//!
//! The root arrives from outside: this module reads no configuration and no ambient state.
//! It is resolved only so that a root which is a link is judged at its target, and it must
//! exist; it is not created.
//!
//! # What is wiped
//!
//! The container holds the seed, so the two buffers this module builds it in — the bytes a key
//! file was read into, and the bytes written out when one is created — are wiped as soon as they
//! have been used, whatever the outcome. The identity itself wipes its own seed when it goes away
//! ([`Identity`]'s `Drop`), and the provider owns the key that seed expands to, so nothing else
//! here is this crate's to wipe.

use std::fmt;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroize;

use super::Identity;
use super::access::{self, Insecurity, RootRefusal};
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
/// container of another version is not this build's to read.
const VERSION: u8 = 1;

/// The key file's length: the magic, the version, the seed and the public key.
const KEY_FILE_BYTES: usize = MAGIC.len() + 1 + SEED_LEN + PUBLIC_KEY_LEN;

/// The reader's cap: one byte past the container, so a file with bytes after it is refused
/// instead of being read as a prefix.
const MAX_BYTES: u64 = KEY_FILE_BYTES as u64 + 1;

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
/// The root, and the directory that holds it, are judged before anything is created: a root
/// another account can write is one where that account can delete the key, which is a new
/// identity and every pair gone.
///
/// # Errors
///
/// Any [`KeyFileError`]: the root or the directory that holds it is reachable by another
/// account ([`KeyFileError::Root`]), the file is reachable by another account, it holds
/// something that is not a key, or it could not be read or created. A refusal never writes a
/// key of its own.
pub(crate) fn load_or_create(root: &Path) -> Result<Identity, KeyFileError> {
    if !root.is_dir() {
        return Err(KeyFileError::RootMissing {
            path: root.to_owned(),
        });
    }
    access::judge_root(root).map_err(KeyFileError::Root)?;
    let path = file_in(root);
    match read(&path)? {
        Some(identity) => Ok(identity),
        None => create(root),
    }
}

/// Why the identity under a storage root could not be loaded or created.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyFileError {
    /// The storage root does not exist, or is not a directory. It is never created
    /// here: a mistyped or deleted root must fail loudly instead of minting a new
    /// identity under a path that is not this machine's.
    RootMissing { path: PathBuf },
    /// The storage root, or the directory that holds it, lets an account other than its
    /// owner create, remove or rename what is inside, or is not that account's at all.
    /// Judged before anything is created, so nothing was read and no key was minted.
    ///
    /// `crate::identity::access` states the rule, and the refusal names the directory and
    /// the fact, with the command the fact has.
    Root(RootRefusal),
    /// An existing key file is reachable by an account the rule does not allow. Distinct
    /// from a missing file and from a malformed one: this is a refusal, not an
    /// absence.
    Insecure { path: PathBuf, reason: Insecurity },
    /// A new key file could not be made private inside the storage root, so no key
    /// was minted and nothing was written. The file does not exist: what has to change
    /// is the root — the access it gives the files created under it, or the account a
    /// new file ends up belonging to. The message names the root and, when the cause has
    /// a finding, what has to change; a cause the platform would not let the rule read
    /// names no repair, and it appends a command only for two access-list causes — a macOS
    /// entry or an inherited Windows list. `crate::identity::access`'s documentation states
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
#[non_exhaustive]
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
    /// version rather than as "not a key", because the file is this container and the file is
    /// never rewritten, so the way forward is the operator's.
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
            Self::Insecure { path, reason } => {
                write!(f, "{} {}: {reason}", path.display(), reason.fault())?;
                // The message is the one an operator acts on, so the command names
                // this file: a command with "it" in place of a path is not a command.
                match reason.remedy(path) {
                    Some(command) => write!(f, "; {command}"),
                    None => Ok(()),
                }
            }
            Self::RootNotPrivate { root, reason } => {
                // The sentence is the cause's: the fault it states, and the repair it has — a rule
                // that could not look has none, and its message names none.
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
                // Only an access-list cause carries a command built from the root: a mode on a
                // directory is not `chmod 600`'s business, and an owner's repair is a hand-back
                // rather than a command this message can name. Each platform's cause is named
                // under that platform's own gate, so a build compiles only the causes its reader
                // can produce.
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
                    "{} holds a key file whose seed and public key do not agree; refusing rather \
                     than becoming a different machine",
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
            | Self::Root(_)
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
    let (mut bytes, length) =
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
    let decoded = decode(&bytes);
    // The container carries the seed, so the buffer it was read into is this crate's to wipe: it
    // is wiped here, as soon as it has been read, whatever the outcome. What is left to a
    // dependency is nothing — the seed inside the `Identity` a good file yields has its own
    // `Drop`, and the provider owns the key it expands to.
    bytes.zeroize();
    match decoded {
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
    let Some(public) = PublicKey::from_spki(&rest[SEED_LEN..]) else {
        return Decoded::DamagedKey;
    };
    // The length checks above make this exact: `rest` is the seed and the public key, no more.
    // `from_seed` wipes it, whatever the answer.
    let mut seed: [u8; SEED_LEN] = rest[..SEED_LEN]
        .try_into()
        .expect("the key file's length was checked");
    match Identity::from_seed(&mut seed, &public) {
        Some(identity) => Decoded::Key(identity),
        None => Decoded::Mismatched,
    }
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
    // The container carries the seed, so the buffer it is built in is this crate's to wipe: it is
    // wiped once it has been written and flushed, whether or not either succeeded. What is left to
    // a dependency is the copy the temporary file holds on disk — that is the key file itself.
    let mut container = encode(&identity);
    let written = temp
        .write_all(&container)
        .map_err(io_error)
        .and_then(|()| temp.as_file().sync_all().map_err(io_error));
    container.zeroize();
    written?;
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

impl KeyFileError {
    /// Whether a person's act can change this: the one question every failure answers the same way.
    ///
    /// One answer differs: an [`Self::Io`] failure is the moment's — a file that could not be
    /// read, an entropy source that was not there — and the machine's to retry, so a person has
    /// nothing to repair. An access list the platform could not read is the same fault, and the
    /// [`Insecurity`] it is reported as says so. A root the host mistyped is the host's to
    /// correct.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Io { .. } | Self::RootMissing { .. } => false,
            Self::Insecure { reason, .. } | Self::RootNotPrivate { reason, .. } => {
                reason.person_can_help()
            }
            Self::Root(refusal) => refusal.person_can_help(),
            Self::Malformed { .. } => true,
        }
    }
}

impl Malformed {
    /// Whether a person's act can change this: the one question every failure answers the same way.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        true
    }
}
