//! TLS 1.3 with raw public keys (RFC 7250) and a pin, not a certificate chain: both sides present
//! their composite public key (the ML-DSA-44 signing SPKI and the encryption key) and check its
//! digest against the policy they were given. The provider is closed: the hybrid X25519MLKEM768
//! and ML-DSA-44, with nothing to fall back to.

// The rig pins and inspects a handshake, and the beacon library builds its endpoint through it; a
// default build reaches TLS through the machine.
#![cfg_attr(not(feature = "internals"), allow(dead_code))]

use std::fmt;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};

use crate::identity::{Fingerprint, Identity, PublicKey};

/// The peer layer's ALPN name; the version placeholder travels in the connection-level exchange,
/// not here.
pub const ALPN: &[u8] = b"mahbot-peers";

/// A stranger or a revoked machine; our own key arriving is a copy of the storage root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    OwnIdentity,
    Untrusted,
}

impl Refusal {
    pub(crate) const fn phrase(self) -> &'static str {
        match self {
            Self::OwnIdentity => "is this machine's own identity",
            Self::Untrusted => "is not a trusted peer",
        }
    }

    /// A reading of text, not a decision: quinn carries whichever side's text ended the connection.
    pub(crate) fn of(reason: &str) -> Option<Self> {
        [Self::OwnIdentity, Self::Untrusted]
            .into_iter()
            .find(|refusal| reason.contains(refusal.phrase()))
    }
}

/// A peer without X25519MLKEM768 has no group in common, so the handshake ends there.
#[must_use]
pub fn provider() -> CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    provider
}

pub trait PeerPolicy: fmt::Debug + Send + Sync {
    fn trusts(&self, peer: &Fingerprint) -> bool;
}

/// The provider and the pin every config carries; `me` is the key the pin compares against, absent
/// when the caller presents none.
fn pinning(
    me: Option<&Identity>,
    policy: Arc<dyn PeerPolicy>,
) -> (Arc<CryptoProvider>, Arc<Pinned>) {
    let provider = Arc::new(provider());
    let pinned = Arc::new(Pinned {
        me: me.map(|me| me.public_key().clone()),
        policy,
        provider: Arc::clone(&provider),
    });
    (provider, pinned)
}

fn finish_client(mut config: rustls::ClientConfig, alpn: &[u8]) -> rustls::ClientConfig {
    config.alpn_protocols = vec![alpn.to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    config
}

fn finish_server(mut config: rustls::ServerConfig, alpn: &[u8]) -> rustls::ServerConfig {
    config.alpn_protocols = vec![alpn.to_vec()];
    config.send_tls13_tickets = 0;
    config
}

/// `alpn` keeps the peer layer and the beacon apart: one must not complete on the other's name.
/// The pin is `verify_server_cert`, which rustls does not call on a resumed session: a machine that
/// completed a handshake before its trust was withdrawn could resume it and never reach the pin.
pub fn client_config(
    me: &Identity,
    policy: Arc<dyn PeerPolicy>,
    alpn: &[u8],
) -> Result<rustls::ClientConfig, rustls::Error> {
    let (provider, pinned) = pinning(Some(me), policy);
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(pinned)
        .with_client_cert_resolver(Arc::new(
            rustls::client::AlwaysResolvesClientRawPublicKeys::new(me.certified_key()),
        ));
    Ok(finish_client(config, alpn))
}

/// A client that presents no key at all: the beacon authenticates nobody, so the connection shows
/// it no identity. The pin on the beacon's own key is unchanged.
pub fn client_config_anonymous(
    policy: Arc<dyn PeerPolicy>,
    alpn: &[u8],
) -> Result<rustls::ClientConfig, rustls::Error> {
    let (provider, pinned) = pinning(None, policy);
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(pinned)
        .with_no_client_auth();
    Ok(finish_client(config, alpn))
}

/// Sends no session tickets: a resumed session never reaches the pin.
pub fn server_config(
    me: &Identity,
    policy: Arc<dyn PeerPolicy>,
    alpn: &[u8],
) -> Result<rustls::ServerConfig, rustls::Error> {
    let (provider, pinned) = pinning(Some(me), policy);
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(pinned)
        .with_cert_resolver(Arc::new(
            rustls::server::AlwaysResolvesServerRawPublicKeys::new(me.certified_key()),
        ));
    Ok(finish_server(config, alpn))
}

/// A server that asks the caller for no key: the beacon knows nobody who connects to it.
pub fn server_config_anonymous(
    me: &Identity,
    alpn: &[u8],
) -> Result<rustls::ServerConfig, rustls::Error> {
    let provider = Arc::new(provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(
            rustls::server::AlwaysResolvesServerRawPublicKeys::new(me.certified_key()),
        ));
    Ok(finish_server(config, alpn))
}

/// TLS 1.2 refused; TLS 1.3 signatures checked against the raw key with the one scheme offered.
#[derive(Debug)]
struct Pinned {
    me: Option<PublicKey>,
    policy: Arc<dyn PeerPolicy>,
    provider: Arc<CryptoProvider>,
}

impl Pinned {
    fn tls12_refused() -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not offered".into()))
    }

    fn tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let public = PublicKey::from_bytes(cert.as_ref()).ok_or_else(|| {
            rustls::Error::General("peer presented a key this build does not read".into())
        })?;
        rustls::crypto::verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(public.signing_spki()),
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn schemes() -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_44]
    }
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        pin(self.me.as_ref(), &self.policy, end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Self::tls12_refused()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        Self::schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

impl ClientCertVerifier for Pinned {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        pin(self.me.as_ref(), &self.policy, end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Self::tls12_refused()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        Self::schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// Exactly this build's composite public key, trusted by policy and never this machine's own key.
fn pin(
    me: Option<&PublicKey>,
    policy: &Arc<dyn PeerPolicy>,
    presented: &CertificateDer<'_>,
) -> Result<(), rustls::Error> {
    let presented = PublicKey::from_bytes(presented.as_ref()).ok_or_else(|| {
        rustls::Error::General("peer presented a key this build does not read".into())
    })?;
    if me.is_some_and(|me| me == &presented) {
        return Err(rustls::Error::General(format!(
            "peer {} {}",
            presented.fingerprint(),
            Refusal::OwnIdentity.phrase()
        )));
    }
    if policy.trusts(&presented.fingerprint()) {
        Ok(())
    } else {
        Err(rustls::Error::General(format!(
            "peer {} {}",
            presented.fingerprint(),
            Refusal::Untrusted.phrase()
        )))
    }
}
