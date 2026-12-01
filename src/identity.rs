//! The instance identity: one ed25519 key per storage root.
//!
//! The fingerprint is the 44-byte RFC 8410 SubjectPublicKeyInfo of the key, and
//! the peer id is the 32-byte public key inside it. Both are pinned byte for byte:
//! a peer that presents a key which merely verifies, or a key of the right shape
//! with one byte changed, is not the peer this machine remembers.
//!
//! There is exactly one human rendering of an identity — the 88 lowercase hex
//! characters of those 44 bytes, [`Fingerprint`]'s `Display`. There is no second,
//! hashed or shortened spelling: a hash of a fingerprint identifies nothing, and a
//! shortened one identifies less. A peer id has no rendering of its own, because
//! it is the same key: `PeerId`'s `Debug` prints the fingerprint's bytes too.
//!
//! The private half stays in `Identity`: it has no textual form and never
//! reaches `Debug`. Only the public half crosses a boundary, because that is what
//! peers exchange, and only a signature over a transcript the caller names crosses
//! it besides.
//!
//! The key is minted in exactly one place and only when there is no key file yet:
//! `keyfile::load_or_create`. The crate has no generator on its surface, so no
//! caller can mint a fresh identity on every start by accident.

/// Who may reach the key file, and the rules that decide it.
pub mod access;
/// The key itself, declared once: what a default build and the rig's build share.
///
/// Crate-visible rather than private because [`internals`](crate::internals) re-exports the
/// rig's one way into the fingerprint's key-level methods; nothing outside the crate names it.
pub(crate) mod key;
/// The key file under a storage root: its name, its format, and its one create.
///
/// Crate-internal: [`crate::peer::paths::identity`] is the public spelling of the key's path, and
/// the machine runner is what loads or mints the key. [`KeyFileError`] and [`Malformed`] are
/// re-exported here, because [`crate::peer::MachineError`] names them.
pub(crate) mod keyfile;

pub use key::{FINGERPRINT_LEN, Fingerprint};
// The peer id and the signature measure types a consumer cannot name, so they stay crate-visible.
pub(crate) use key::{PEER_ID_LEN, SIGNATURE_LEN};
// The private half and the internal key form: `pub(crate)` in a default build, and `pub` only
// for the `internals` build the workspace's own rig compiles. A `pub use` cannot lift a
// `pub(crate)` item to the rig's crate, so the visibility is decided here rather than in
// `internals`; the type itself is declared once, in `key`.
#[cfg(feature = "internals")]
pub use key::{Identity, PeerId};
#[cfg(not(feature = "internals"))]
pub(crate) use key::{Identity, PeerId};
pub use keyfile::{KeyFileError, Malformed};
