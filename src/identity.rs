//! The instance identity: one post-quantum signature key per storage root.
//!
//! The key is ML-DSA-44, the smallest standard parameter set, and the machine presents its
//! SubjectPublicKeyInfo — 1334 bytes — on every connection. The fingerprint is the SHA-256
//! digest of exactly those bytes, so the value that names a machine and the value a peer
//! verifies are the same bytes, and the peer id is that digest.
//!
//! There is exactly one human rendering of an identity — the 64 lowercase hex characters of
//! the digest, [`Fingerprint`]'s `Display`. There is no second, longer or shortened spelling:
//! the rendering is lossless and the digest is what every durable name uses. `PeerId` is that
//! same value under the crate's internal spelling, so it has no rendering of its own.
//!
//! The private half stays in `Identity`: it has no textual form and never reaches `Debug`, and
//! its seed is crate-internal even through the rig's view. The public half crosses no boundary in
//! a default build: a product names a machine by its [`Fingerprint`] and never holds the key. The
//! `internals` build lets the rig name the key types and sign with an identity, and that is the
//! whole of what it adds.
//!
//! The key is minted in exactly one place and only when there is no key file yet:
//! `keyfile::load_or_create`. The crate has no generator on its surface, so no caller can
//! mint a fresh identity on every start by accident.

/// Who may reach the key file and the storage root, and the rules that decide it. Crate-internal:
/// a product is shown the refusal and the repair, and the machinery that judges a mode, an
/// access list or an owner is this crate's own.
///
/// Each platform's rules are gated with that platform, so a consumer build compiles the rules its
/// own reader calls; the rig's build compiles every platform's, because it decides them as data.
pub(crate) mod access;
/// The key itself, declared once: what a default build and the rig's build share.
///
/// Crate-visible rather than private because [`internals`](crate::internals) re-exports the
/// rig's view of the public key; nothing outside the crate names the module.
pub(crate) mod key;
/// The key file under a storage root: its name, its format, and its one create.
///
/// Crate-internal: [`crate::peer::paths::identity`] is the public spelling of the key's path, and
/// the machine runner is what loads or mints the key. [`KeyFileError`] and [`KeyFileMalformed`] are
/// re-exported here, because [`crate::peer::MachineError`] names them.
pub(crate) mod keyfile;

pub use key::{FINGERPRINT_LEN, Fingerprint};
// The key form a peer presents stays crate-visible, and the rig reaches it through `internals`.
pub(crate) use key::PUBLIC_KEY_LEN;
// The signature measure a consumer cannot name stays crate-visible.
pub(crate) use key::SIGNATURE_LEN;
// The private half and the public key's internal form: `pub(crate)` in a default build, and `pub`
// only for the `internals` build the workspace's own rig compiles. A `pub use` cannot lift a
// `pub(crate)` item to the rig's crate, so the visibility is decided here rather than in
// `internals`; the types themselves are declared once, in `key`.
#[cfg(feature = "internals")]
pub use key::{Identity, PeerId, PublicKey};
#[cfg(not(feature = "internals"))]
pub(crate) use key::{Identity, PeerId, PublicKey};
pub use keyfile::{KeyFileError, Malformed as KeyFileMalformed};
// What a host shows when the key or the storage root is not private, and the one repair it may
// offer.
pub use access::{Insecurity, Remedy, RootRefusal};
