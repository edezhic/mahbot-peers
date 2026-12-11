//! The key itself: the ML-DSA-44 public key, the digest that names it, and the identity that signs.

use std::fmt;
use std::sync::Arc;

use aws_lc_rs::digest;
use aws_lc_rs::signature::{self, ParsedPublicKey, PqdsaKeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use zeroize::Zeroize;

use crate::hex;

/// An ML-DSA-44 SubjectPublicKeyInfo: the public key a machine presents, in its one encoding.
pub const PUBLIC_KEY_LEN: usize = 1334;

/// The SHA-256 digest that names a machine, which is also the peer id.
pub const FINGERPRINT_LEN: usize = 32;

/// An ML-DSA-44 signature: the fixed-width field the introduction and the tunnel request carry.
pub(crate) const SIGNATURE_LEN: usize = 2420;

pub(crate) const SEED_LEN: usize = 32;

/// The ML-DSA-44 SubjectPublicKeyInfo exactly as presented; the handshake's raw public key.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(Arc<[u8]>);

impl PublicKey {
    /// `None` unless the bytes are exactly an ML-DSA-44 SubjectPublicKeyInfo, algorithm included.
    #[must_use]
    pub fn from_spki(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return None;
        }
        ParsedPublicKey::new(&signature::ML_DSA_44, bytes).ok()?;
        Some(Self(Arc::from(bytes)))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        let mut digest = [0u8; FINGERPRINT_LEN];
        digest.copy_from_slice(digest::digest(&digest::SHA256, &self.0).as_ref());
        Fingerprint(digest)
    }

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

/// The SHA-256 digest of a machine's public key, over exactly the bytes the handshake presents.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fingerprint([u8; FINGERPRINT_LEN]);

/// The crate's internal spelling of a peer name; the product names a peer with [`Fingerprint`].
pub type PeerId = Fingerprint;

impl Fingerprint {
    /// Nothing is checked: a name that no key expands to simply matches no peer.
    #[must_use]
    pub(crate) const fn from_digest(bytes: [u8; FINGERPRINT_LEN]) -> Self {
        Self(bytes)
    }

    /// The inverse of the one rendering: 64 lowercase hex characters, and nothing else.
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

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex::write(f, &self.0)
    }
}

/// An ML-DSA-44 identity in memory; `Debug` prints the fingerprint, and a clone wipes its own seed.
#[derive(Clone)]
pub struct Identity {
    public: PublicKey,
    seed: [u8; SEED_LEN],
    pair: Arc<PqdsaKeyPair>,
    certified: Arc<CertifiedKey>,
}

impl Drop for Identity {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl Identity {
    /// `None` unless the seed expands to exactly `public`: a damaged key file is a refusal.
    /// `seed` is wiped before this returns; the identity keeps and wipes its own copy.
    pub(crate) fn from_seed(seed: &mut [u8; SEED_LEN], public: &PublicKey) -> Option<Self> {
        let identity = Self::build(seed)?;
        (&identity.public == public).then_some(identity)
    }

    /// The only place in the crate a key is minted: a seed from the system's randomness.
    pub(crate) fn mint() -> Option<Self> {
        use aws_lc_rs::rand::{SecureRandom, SystemRandom};

        let mut seed = [0u8; SEED_LEN];
        if SystemRandom::new().fill(&mut seed).is_err() {
            seed.zeroize();
            return None;
        }
        Self::build(&mut seed)
    }

    /// The one assembly; `seed` is wiped on every path and the identity keeps its own copy.
    fn build(seed: &mut [u8; SEED_LEN]) -> Option<Self> {
        let identity = PqdsaKeyPair::from_seed(&signature::ML_DSA_44_SIGNING, seed)
            .ok()
            .and_then(|pair| {
                let signer = signer_of(&pair)?;
                let public = PublicKey::from_spki(signer.public_key()?.as_ref())?;
                let certified = CertifiedKey::new(
                    vec![CertificateDer::from(public.as_bytes().to_vec())],
                    signer,
                );
                Some(Self {
                    public,
                    seed: *seed,
                    pair: Arc::new(pair),
                    certified: Arc::new(certified),
                })
            });
        seed.zeroize();
        identity
    }

    #[must_use]
    pub(crate) fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// 2420 bytes; the provider cannot fail on a buffer of exactly that size and its own key.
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

    /// The raw public key as rustls's "certificate" and its signer; only TLS uses it.
    #[must_use]
    pub(crate) fn certified_key(&self) -> Arc<CertifiedKey> {
        Arc::clone(&self.certified)
    }
}

/// The provider's own parser and signer; the PKCS#8 copy is wiped once the signer owns the key.
fn signer_of(pair: &PqdsaKeyPair) -> Option<Arc<dyn rustls::sign::SigningKey>> {
    let pkcs8 = pair.to_pkcs8v1().ok()?;
    let mut key: PrivateKeyDer<'static> =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()));
    let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).ok();
    key.zeroize();
    signer
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Identity")
            .field(&self.fingerprint())
            .finish()
    }
}
