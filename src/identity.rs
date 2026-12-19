//! The instance identity: one ML-DSA-44 signing key and one hybrid encryption key per storage
//! root.
//!
//! The machine presents the composite public key — a version byte, the 1334-byte signing
//! SubjectPublicKeyInfo and the 1216-byte encryption key — on every connection; the fingerprint is
//! the SHA-256 digest of exactly those bytes, rendered as 64 lowercase hex characters, and that
//! digest is the peer id.

pub(crate) mod access;
pub(crate) mod key;
pub(crate) mod keyfile;
pub(crate) mod seal;

pub(crate) use key::PUBLIC_KEY_LEN;
pub(crate) use key::SIGNATURE_LEN;
pub use key::{FINGERPRINT_LEN, Fingerprint};
// A `pub use` cannot lift a `pub(crate)` item to another crate, so visibility is decided here.
pub use access::{Insecurity, Remedy, RootRefusal};
#[cfg(feature = "internals")]
pub use key::{Identity, PeerId, PublicKey};
#[cfg(not(feature = "internals"))]
pub(crate) use key::{Identity, PeerId, PublicKey};
pub use keyfile::{KeyFileError, Malformed as KeyFileMalformed};
