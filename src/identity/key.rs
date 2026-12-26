//! The key itself: the ML-DSA-44 signing key, the hybrid encryption key peers seal to, the digest
//! that names both, and the identity that signs and opens.

use std::fmt;
use std::sync::Arc;

use aws_lc_rs::agreement::{self, X25519};
use aws_lc_rs::digest;
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::signature::{self, ParsedPublicKey, PqdsaKeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use zeroize::Zeroize;

use crate::hex;

/// An ML-DSA-44 SubjectPublicKeyInfo: the signing key a machine presents, in its one encoding.
pub const SIGNING_KEY_LEN: usize = 1334;

/// The X25519 half of the encryption key.
pub const X25519_KEY_LEN: usize = 32;

/// The ML-KEM-768 encapsulation key.
pub const MLKEM_KEY_LEN: usize = 1184;

/// The ML-KEM-768 ciphertext.
pub(crate) const MLKEM_CIPHERTEXT_LEN: usize = 1088;

/// The ML-KEM-768 decapsulation key.
pub(crate) const MLKEM_SECRET_LEN: usize = 2400;

/// The encryption public key: X25519 followed by ML-KEM-768.
pub const ENCRYPTION_KEY_LEN: usize = X25519_KEY_LEN + MLKEM_KEY_LEN;

/// The composite public key's fixed encoding tag, not a version field.
pub const PUBLIC_KEY_TAG: u8 = 1;

/// The SHA-256 digest that names a machine, which is also the peer id.
pub const FINGERPRINT_LEN: usize = 32;

/// An ML-DSA-44 signature: the fixed-width field an introduction carries.
pub(crate) const SIGNATURE_LEN: usize = 2420;

pub(crate) const SEED_LEN: usize = 32;

/// The encryption secret: the X25519 private key followed by the ML-KEM-768 decapsulation key.
pub(crate) const ENCRYPTION_SECRET_LEN: usize = X25519_KEY_LEN + MLKEM_SECRET_LEN;

/// The whole public key material: one tag byte, the signing SPKI, the encryption key.
pub const PUBLIC_KEY_LEN: usize = 1 + SIGNING_KEY_LEN + ENCRYPTION_KEY_LEN;

/// The composite public key exactly as presented: the handshake's raw public key and the key peers
/// seal to, named together by its digest.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(Arc<[u8]>);

impl PublicKey {
    /// `None` unless the bytes are exactly this build's composite encoding, both keys valid.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PUBLIC_KEY_LEN || bytes[0] != PUBLIC_KEY_TAG {
            return None;
        }
        let signing = &bytes[1..=SIGNING_KEY_LEN];
        ParsedPublicKey::new(&signature::ML_DSA_44, signing).ok()?;
        let mlkem = &bytes[1 + SIGNING_KEY_LEN + X25519_KEY_LEN..];
        EncapsulationKey::new(&ML_KEM_768, mlkem).ok()?;
        Some(Self(Arc::from(bytes)))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The ML-DSA-44 SubjectPublicKeyInfo the handshake's signature is checked against.
    #[must_use]
    pub(crate) fn signing_spki(&self) -> &[u8] {
        &self.0[1..=SIGNING_KEY_LEN]
    }

    /// The X25519 public key, the classical half of the encryption key.
    #[must_use]
    pub(crate) fn x25519(&self) -> &[u8] {
        &self.0[1 + SIGNING_KEY_LEN..1 + SIGNING_KEY_LEN + X25519_KEY_LEN]
    }

    /// The ML-KEM-768 encapsulation key, the post-quantum half of the encryption key.
    #[must_use]
    pub(crate) fn mlkem(&self) -> &[u8] {
        &self.0[1 + SIGNING_KEY_LEN + X25519_KEY_LEN..]
    }

    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        let mut digest = [0u8; FINGERPRINT_LEN];
        digest.copy_from_slice(digest::digest(&digest::SHA256, &self.0).as_ref());
        Fingerprint(digest)
    }

    #[must_use]
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        ParsedPublicKey::new(&signature::ML_DSA_44, self.signing_spki())
            .is_ok_and(|key| key.verify_sig(message, signature).is_ok())
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.fingerprint(), f)
    }
}

/// The SHA-256 digest of a machine's public key material, over exactly the bytes the handshake
/// presents.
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

/// An ML-DSA-44 identity with a hybrid encryption key; `Debug` prints the fingerprint, and a clone
/// shares the key material and wipes its own seed and X25519 secret.
#[derive(Clone)]
pub struct Identity {
    public: PublicKey,
    seed: [u8; SEED_LEN],
    x25519: [u8; X25519_KEY_LEN],
    mlkem: Arc<DecapsulationKey>,
    pair: Arc<PqdsaKeyPair>,
    certified: Arc<CertifiedKey>,
}

impl Drop for Identity {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.x25519.zeroize();
    }
}

impl Identity {
    /// `None` unless the stored secrets expand to exactly `public`: a damaged key file is a
    /// refusal. The inputs are wiped before this returns; the identity keeps and wipes its own copy.
    pub(crate) fn from_parts(
        seed: &mut [u8; SEED_LEN],
        x25519: &mut [u8; X25519_KEY_LEN],
        mlkem: &mut [u8; MLKEM_SECRET_LEN],
        public: &PublicKey,
    ) -> Option<Self> {
        let identity = Self::build(seed, x25519, mlkem, public.mlkem());
        identity.filter(|identity| identity.public == *public)
    }

    /// The only place in the crate a key is minted: fresh material from the system's randomness.
    pub(crate) fn mint() -> Option<Self> {
        use aws_lc_rs::rand::{SecureRandom, SystemRandom};

        let rng = SystemRandom::new();
        let mut seed = [0u8; SEED_LEN];
        let mut x25519 = [0u8; X25519_KEY_LEN];
        if rng.fill(&mut seed).is_err() || rng.fill(&mut x25519).is_err() {
            seed.zeroize();
            x25519.zeroize();
            return None;
        }
        let mut mlkem_secret = [0u8; MLKEM_SECRET_LEN];
        let identity = (|| {
            let key = DecapsulationKey::generate(&ML_KEM_768).ok()?;
            let encapsulation = key.encapsulation_key().ok()?;
            let mlkem_public = encapsulation.key_bytes().ok()?;
            let stored = key.key_bytes().ok()?;
            mlkem_secret.copy_from_slice(stored.as_ref());
            Self::build(
                &mut seed,
                &mut x25519,
                &mut mlkem_secret,
                mlkem_public.as_ref(),
            )
        })();
        seed.zeroize();
        x25519.zeroize();
        mlkem_secret.zeroize();
        identity
    }

    /// The one assembly; every secret input is wiped on every path.
    fn build(
        seed: &mut [u8; SEED_LEN],
        x25519: &mut [u8; X25519_KEY_LEN],
        mlkem_secret: &mut [u8; MLKEM_SECRET_LEN],
        mlkem_public: &[u8],
    ) -> Option<Self> {
        let identity = (|| {
            let pair = PqdsaKeyPair::from_seed(&signature::ML_DSA_44_SIGNING, seed).ok()?;
            let signer = signer_of(&pair)?;
            let signing_spki = signer.public_key()?.as_ref().to_vec();
            let x_private = agreement::PrivateKey::from_private_key(&X25519, x25519).ok()?;
            let x_public = x_private.compute_public_key().ok()?;
            let key = DecapsulationKey::new(&ML_KEM_768, mlkem_secret).ok()?;
            let encapsulation = EncapsulationKey::new(&ML_KEM_768, mlkem_public).ok()?;
            let (ciphertext, first) = encapsulation.encapsulate().ok()?;
            let second = key
                .decapsulate(Ciphertext::from(ciphertext.as_ref()))
                .ok()?;
            if first.as_ref() != second.as_ref() {
                return None;
            }
            let mut bytes = Vec::with_capacity(PUBLIC_KEY_LEN);
            bytes.push(PUBLIC_KEY_TAG);
            bytes.extend_from_slice(&signing_spki);
            bytes.extend_from_slice(x_public.as_ref());
            bytes.extend_from_slice(mlkem_public);
            let public = PublicKey::from_bytes(&bytes)?;
            let certified = CertifiedKey::new(
                vec![CertificateDer::from(public.as_bytes().to_vec())],
                signer,
            );
            Some(Self {
                public,
                seed: *seed,
                x25519: *x25519,
                mlkem: Arc::new(key),
                pair: Arc::new(pair),
                certified: Arc::new(certified),
            })
        })();
        seed.zeroize();
        x25519.zeroize();
        mlkem_secret.zeroize();
        identity
    }

    #[must_use]
    pub(crate) fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// The X25519 private key, for the seal module's key agreement.
    #[must_use]
    pub(crate) fn x25519_secret(&self) -> &[u8; X25519_KEY_LEN] {
        &self.x25519
    }

    /// The ML-KEM-768 decapsulation key, for the seal module's key encapsulation.
    #[must_use]
    pub(crate) fn mlkem_secret(&self) -> &DecapsulationKey {
        &self.mlkem
    }

    /// The encryption secret exactly as the key file writes it: X25519 then ML-KEM-768.
    #[must_use]
    pub(crate) fn encryption_secret(&self) -> Vec<u8> {
        let stored = self
            .mlkem
            .key_bytes()
            .expect("the identity's own key serializes");
        let mut bytes = Vec::with_capacity(ENCRYPTION_SECRET_LEN);
        bytes.extend_from_slice(&self.x25519);
        bytes.extend_from_slice(stored.as_ref());
        bytes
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
