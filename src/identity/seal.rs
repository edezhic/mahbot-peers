//! Sealing a payload to a machine's encryption key, and the key material a registration carries.
//! The envelope is a hybrid box: an ephemeral X25519 agreement and an ML-KEM-768 encapsulation
//! derive one AES-256-GCM key, so neither half alone opens it.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, UnparsedPublicKey, X25519};
use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};
use aws_lc_rs::kem::{Ciphertext, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroize;

use super::key::{MLKEM_CIPHERTEXT_LEN, X25519_KEY_LEN};
use super::{Fingerprint, Identity, PublicKey};

const SEAL_TAG: u8 = 1;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 1 + X25519_KEY_LEN + MLKEM_CIPHERTEXT_LEN + NONCE_LEN;

/// Bytes a sealed payload adds to the plaintext it carries.
pub(crate) const SEAL_OVERHEAD: usize = HEADER_LEN + TAG_LEN;

const SEAL_DOMAIN: &[u8] = b"mahbot-peers seal v1";
const KEY_BLOB_TAG: u8 = 1;
const KEY_BLOB_DOMAIN: &[u8] = b"mahbot-peers key blob v1";

/// The length of a rendezvous secret and of the key derived from one.
pub const SECRET_LEN: usize = 32;

/// The bytes a key blob for a public key of `key_len` occupies.
pub(crate) const fn key_blob_len(key_len: usize) -> usize {
    1 + NONCE_LEN + key_len + TAG_LEN
}

fn derive(domain: &[u8], info: &[u8], ikm: &[u8]) -> Option<[u8; SECRET_LEN]> {
    let salt = Salt::new(HKDF_SHA256, domain);
    let prk = salt.extract(ikm);
    let slices = [info];
    let okm = prk.expand(&slices, &AES_256_GCM).ok()?;
    let mut key = [0u8; SECRET_LEN];
    if okm.fill(&mut key).is_err() {
        key.zeroize();
        return None;
    }
    Some(key)
}

fn random_nonce(rng: &SystemRandom) -> Option<[u8; NONCE_LEN]> {
    let mut bytes = [0u8; NONCE_LEN];
    rng.fill(&mut bytes).ok()?;
    Some(bytes)
}

fn aead(key: &[u8; SECRET_LEN]) -> Option<LessSafeKey> {
    let unbound = UnboundKey::new(&AES_256_GCM, key).ok()?;
    Some(LessSafeKey::new(unbound))
}

/// Seal `plaintext` to `recipient`: only its encryption secret opens the result.
pub(crate) fn seal(recipient: &PublicKey, aad: &[u8], plaintext: &[u8]) -> Option<Vec<u8>> {
    let rng = SystemRandom::new();
    let mut ephemeral = [0u8; X25519_KEY_LEN];
    if rng.fill(&mut ephemeral).is_err() {
        ephemeral.zeroize();
        return None;
    }
    let sealed = (|| {
        let private = agreement::PrivateKey::from_private_key(&X25519, &ephemeral).ok()?;
        let public = private.compute_public_key().ok()?;
        let mut classical = agreement::agree(
            &private,
            UnparsedPublicKey::new(&X25519, recipient.x25519()),
            (),
            |secret| Ok::<Vec<u8>, ()>(secret.to_vec()),
        )
        .ok()?;
        let encapsulation = EncapsulationKey::new(&ML_KEM_768, recipient.mlkem()).ok()?;
        let (ciphertext, post_quantum) = encapsulation.encapsulate().ok()?;
        let mut ikm = Vec::with_capacity(classical.len() + post_quantum.as_ref().len());
        ikm.extend_from_slice(&classical);
        classical.zeroize();
        ikm.extend_from_slice(post_quantum.as_ref());
        let derived = derive(SEAL_DOMAIN, aad, &ikm);
        ikm.zeroize();
        let mut key = derived?;
        let nonce = random_nonce(&rng);
        let sealing = aead(&key);
        key.zeroize();
        let nonce = nonce?;
        let sealing = sealing?;
        let mut body = plaintext.to_vec();
        if sealing
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut body,
            )
            .is_err()
        {
            body.zeroize();
            return None;
        }
        let mut out = Vec::with_capacity(SEAL_OVERHEAD + plaintext.len());
        out.push(SEAL_TAG);
        out.extend_from_slice(public.as_ref());
        out.extend_from_slice(ciphertext.as_ref());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&body);
        body.zeroize();
        Some(out)
    })();
    ephemeral.zeroize();
    sealed
}

/// Open a payload sealed to `me`; `None` when it is not for this key or was altered.
pub(crate) fn open(me: &Identity, aad: &[u8], blob: &[u8]) -> Option<Vec<u8>> {
    if blob.len() < SEAL_OVERHEAD {
        return None;
    }
    let (&tag, rest) = blob.split_first()?;
    if tag != SEAL_TAG {
        return None;
    }
    let (ephemeral, rest) = rest.split_at(X25519_KEY_LEN);
    let (ciphertext, rest) = rest.split_at(MLKEM_CIPHERTEXT_LEN);
    let (nonce, body) = rest.split_at(NONCE_LEN);
    let private = agreement::PrivateKey::from_private_key(&X25519, me.x25519_secret()).ok()?;
    let mut classical = agreement::agree(
        &private,
        UnparsedPublicKey::new(&X25519, ephemeral),
        (),
        |secret| Ok::<Vec<u8>, ()>(secret.to_vec()),
    )
    .ok()?;
    let post_quantum = me
        .mlkem_secret()
        .decapsulate(Ciphertext::from(ciphertext))
        .ok()?;
    let mut ikm = Vec::with_capacity(classical.len() + post_quantum.as_ref().len());
    ikm.extend_from_slice(&classical);
    classical.zeroize();
    ikm.extend_from_slice(post_quantum.as_ref());
    let derived = derive(SEAL_DOMAIN, aad, &ikm);
    ikm.zeroize();
    let mut key = derived?;
    let opening = aead(&key);
    key.zeroize();
    let opening = opening?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(nonce);
    let mut body = body.to_vec();
    let plaintext = if let Ok(plaintext) = opening.open_in_place(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(aad),
        &mut body,
    ) {
        plaintext.to_vec()
    } else {
        body.zeroize();
        return None;
    };
    body.zeroize();
    Some(plaintext)
}

/// The key a registration's key material is sealed under, derived from a rendezvous secret.
pub(crate) fn blob_key(secret: &[u8; SECRET_LEN]) -> Option<[u8; SECRET_LEN]> {
    derive(KEY_BLOB_DOMAIN, b"public", secret)
}

/// The key material a registration carries: the public key sealed under `key`, derived from the
/// rendezvous secret the handle came from. Only someone who knows the secret opens it, and the
/// opened key's fingerprint is checked against the expected name.
pub(crate) fn seal_public(key: &[u8; SECRET_LEN], public: &PublicKey) -> Option<Vec<u8>> {
    let nonce = random_nonce(&SystemRandom::new())?;
    let sealing = aead(key)?;
    let mut body = public.as_bytes().to_vec();
    sealing
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(KEY_BLOB_DOMAIN),
            &mut body,
        )
        .ok()?;
    let mut out = Vec::with_capacity(1 + NONCE_LEN + body.len());
    out.push(KEY_BLOB_TAG);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    Some(out)
}

/// Open a registration's key material with `key` and check the opened key names `expected`;
/// `None` for a blob this key does not open or a key whose digest is another name.
pub(crate) fn open_public(
    key: &[u8; SECRET_LEN],
    blob: &[u8],
    expected: &Fingerprint,
) -> Option<PublicKey> {
    let (&tag, rest) = blob.split_first()?;
    if tag != KEY_BLOB_TAG || rest.len() < NONCE_LEN + TAG_LEN {
        return None;
    }
    let (nonce, body) = rest.split_at(NONCE_LEN);
    let opening = aead(key)?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(nonce);
    let mut body = body.to_vec();
    let plaintext = opening
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(KEY_BLOB_DOMAIN),
            &mut body,
        )
        .ok()?;
    let public = PublicKey::from_bytes(plaintext)?;
    (public.fingerprint() == *expected).then_some(public)
}
