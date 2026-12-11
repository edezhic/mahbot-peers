//! The instance identity: one ML-DSA-44 signature key per storage root.
//!
//! The machine presents its SubjectPublicKeyInfo — 1334 bytes — on every connection; the
//! fingerprint is the SHA-256 digest of exactly those bytes, rendered as 64 lowercase hex
//! characters, and that digest is the peer id.

pub(crate) mod access;
pub(crate) mod key;
pub(crate) mod keyfile;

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
