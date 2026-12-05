//! The key itself: the ML-DSA-44 public key a machine presents, the digest that names
//! it, and the identity that signs.
//!
//! This module is crate-visible, not public: [`super`] is the facade that decides what a build
//! exports — the fingerprint and its length in every build, and the key itself only to the
//! workspace's own rig. Declaring each type once is what keeps a default build and the rig's
//! build from drifting apart; the key-level methods stay crate-visible and the rig reaches the
//! public key through [`crate::internals::identity`].

use std::fmt;
use std::sync::Arc;

use aws_lc_rs::digest;
use aws_lc_rs::signature::{self, ParsedPublicKey, PqdsaKeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;

use crate::hex;

/// The length of an ML-DSA-44 SubjectPublicKeyInfo: the public key a machine presents,
/// in the one encoding it is presented in.
pub const PUBLIC_KEY_LEN: usize = 1334;

/// The length of the SHA-256 digest that names a machine, which is also the peer id.
pub const FINGERPRINT_LEN: usize = 32;

/// The length of an ML-DSA-44 signature: the fixed-width field the introduction and the
/// tunnel request carry.
pub(crate) const SIGNATURE_LEN: usize = 2420;

/// The length of the seed an ML-DSA-44 private key is minted from and stored as.
pub(crate) const SEED_LEN: usize = 32;

/// The public half of a machine's identity: the ML-DSA-44 SubjectPublicKeyInfo exactly as
/// it is presented on a connection.
///
/// One value, two jobs, and they are the same bytes: the handshake hands these bytes over as
/// the raw public key, and [`Self::fingerprint`] is the digest that names the machine. A peer
/// that presents the right shape with one byte changed is a different machine, and a peer that
/// presents another scheme's key does not parse.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(Arc<[u8]>);

impl PublicKey {
    /// Interpret bytes as an ML-DSA-44 SubjectPublicKeyInfo.
    ///
    /// `None` for anything that is not exactly that: the raw-public-key handshake hands over
    /// whatever the peer sent, and both the length and the algorithm are part of the pin. The
    /// algorithm check is the provider's — [`ParsedPublicKey`] decides what an ML-DSA-44
    /// SubjectPublicKeyInfo is — so this crate spells no DER of its own.
    #[must_use]
    pub fn from_spki(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return None;
        }
        ParsedPublicKey::new(&signature::ML_DSA_44, bytes).ok()?;
        Some(Self(Arc::from(bytes)))
    }

    /// The bytes themselves: what the handshake carries and what the digest covers.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The name these bytes answer to.
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        let mut digest = [0u8; FINGERPRINT_LEN];
        digest.copy_from_slice(digest::digest(&digest::SHA256, &self.0).as_ref());
        Fingerprint(digest)
    }

    /// Whether `signature` is `message` signed by this key.
    #[must_use]
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        ParsedPublicKey::new(&signature::ML_DSA_44, &self.0)
            .is_ok_and(|key| key.verify_sig(message, signature).is_ok())
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.fingerprint(), f)
    }
}

/// The 32-byte SHA-256 digest of a machine's public key: the one name it is known by.
///
/// Pinned byte for byte, so a peer cannot substitute a key that merely verifies: the digest is
/// over exactly the bytes the handshake presents, which is what makes the name and the verified
/// value the same thing.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fingerprint([u8; FINGERPRINT_LEN]);

/// The name inside a fingerprint, as this crate's internal code spells a peer.
///
/// The product names a peer with [`Fingerprint`] and only with it; this alias is the
/// internal spelling the durable formats and the wire already depend on. The workspace's
/// own rig and the beacon see it through the `internals` feature; a consumer does not.
pub type PeerId = Fingerprint;

impl Fingerprint {
    /// Read a fingerprint from the digest a durable file name or the wire carries.
    ///
    /// Nothing is checked: a name that no key expands to simply matches no peer.
    #[must_use]
    pub(crate) const fn from_digest(bytes: [u8; FINGERPRINT_LEN]) -> Self {
        Self(bytes)
    }

    /// Read back what [`Fingerprint`]'s `Display` wrote: 64 lowercase hex characters,
    /// and nothing else.
    ///
    /// This is the inverse of the one rendering, which is what makes it a rendering of the
    /// identity rather than a label for it: a human carrying a fingerprint from one machine
    /// to another carries these bytes.
    #[must_use]
    pub fn from_hex(text: &str) -> Option<Self> {
        let bytes = hex::decode(text)?;
        let digest: [u8; FINGERPRINT_LEN] = bytes.as_slice().try_into().ok()?;
        Some(Self::from_digest(digest))
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; FINGERPRINT_LEN] {
        &self.0
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// The one rendering of an identity: the 32 digest bytes as 64 lowercase hex
/// characters. Lossless — [`Fingerprint::from_hex`] gives the same bytes back.
impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex::write(f, &self.0)
    }
}

/// An ML-DSA-44 identity held in memory.
///
/// `Debug` prints the fingerprint only: the private half has no textual form.
#[derive(Clone)]
pub struct Identity {
    public: PublicKey,
    seed: [u8; SEED_LEN],
    pair: Arc<PqdsaKeyPair>,
    certified: Arc<CertifiedKey>,
}

impl Identity {
    /// Rebuild an identity from the seed a key file holds and the public key beside it.
    ///
    /// `None` unless the seed expands to exactly `public`: a key file whose two halves
    /// disagree is refused rather than used as a different machine, which is what makes a
    /// damaged seed a refusal instead of a silent re-key.
    ///
    /// Minting a key is not this function's business — see `keyfile::load_or_create`, which
    /// mints only when there is no key file.
    pub(crate) fn from_seed(seed: [u8; SEED_LEN], public: &PublicKey) -> Option<Self> {
        let pair = PqdsaKeyPair::from_seed(&signature::ML_DSA_44_SIGNING, &seed).ok()?;
        let identity = Self::from_pair(seed, pair)?;
        (&identity.public == public).then_some(identity)
    }

    /// A fresh ML-DSA-44 identity: a seed from the system's randomness, and the key it
    /// expands to. The only place in the crate a key is minted.
    pub(crate) fn mint() -> Option<Self> {
        use aws_lc_rs::rand::{SecureRandom, SystemRandom};

        let mut seed = [0u8; SEED_LEN];
        SystemRandom::new().fill(&mut seed).ok()?;
        let pair = PqdsaKeyPair::from_seed(&signature::ML_DSA_44_SIGNING, &seed).ok()?;
        Self::from_pair(seed, pair)
    }

    /// The one assembly: the seed, the key pair it expands to, and the two forms of the key a
    /// connection needs. The public key is the provider's own encoding of the pair, so this
    /// crate spells no DER of its own.
    fn from_pair(seed: [u8; SEED_LEN], pair: PqdsaKeyPair) -> Option<Self> {
        let signer = signer_of(&pair)?;
        let public = PublicKey::from_spki(signer.public_key()?.as_ref())?;
        let certified = CertifiedKey::new(
            vec![CertificateDer::from(public.as_bytes().to_vec())],
            signer,
        );
        Some(Self {
            public,
            seed,
            pair: Arc::new(pair),
            certified: Arc::new(certified),
        })
    }

    /// The seed the key file holds: what this identity is rebuilt from.
    #[must_use]
    pub(crate) fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// The public half: what a peer verifies against and what a name is the digest of.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Sign `message` with this identity's key: 2420 bytes.
    ///
    /// The provider's `sign` fails for a buffer shorter than an ML-DSA-44 signature or a key it
    /// cannot sign with. Neither is reachable here: the buffer is 2420 bytes — the size of an
    /// ML-DSA-44 signature — and the key pair is one the provider itself expanded from a seed
    /// this crate read or minted. A failure would be a defect in this crate, not an input it was
    /// handed.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        let mut bytes = [0u8; SIGNATURE_LEN];
        let length = self
            .pair
            .sign(message, &mut bytes)
            .expect("the identity's own key signs into a buffer of the signature's own size");
        debug_assert_eq!(length, SIGNATURE_LEN);
        bytes
    }

    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        self.public.fingerprint()
    }

    /// The key pair as rustls wants it: the raw public key as the "certificate"
    /// and the matching signer. Only this crate's TLS configuration uses it, so
    /// `rustls::sign::CertifiedKey` stays off the published surface.
    #[must_use]
    pub(crate) fn certified_key(&self) -> Arc<CertifiedKey> {
        Arc::clone(&self.certified)
    }
}

/// The rustls signer for a key pair: the provider's own parser and signer, reached through the
/// PKCS#8 form the provider itself writes.
fn signer_of(pair: &PqdsaKeyPair) -> Option<Arc<dyn rustls::sign::SigningKey>> {
    let pkcs8 = pair.to_pkcs8v1().ok()?;
    rustls::crypto::aws_lc_rs::sign::any_supported_type(&PrivateKeyDer::Pkcs8(
        PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()),
    ))
    .ok()
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Identity")
            .field(&self.fingerprint())
            .finish()
    }
}
