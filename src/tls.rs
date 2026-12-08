//! TLS 1.3 with raw public keys (RFC 7250) and a pin, not a certificate chain.
//!
//! Both sides present their ML-DSA-44 SubjectPublicKeyInfo and both check the
//! peer's bytes against the policy they were given. There is no PKI here: the
//! only trust decision is "is this the name I remember", which is why the
//! policy is a trait the caller supplies rather than a certificate store.
//!
//! The provider is fixed here too, and it is closed: one key exchange — the hybrid
//! X25519MLKEM768 — and one signature scheme, ML-DSA-44. A peer that offers only classical
//! ones has no path through this configuration, which is the point: there is nothing to
//! fall back to.

// The server half of the pinning is used by the beacon crate through `internals`.
#![cfg_attr(not(feature = "internals"), allow(dead_code))]

use std::fmt;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};

use crate::identity::{Fingerprint, Identity, PublicKey};

/// The protocol the peer layer speaks. Fixed here so a mismatch fails the
/// handshake instead of reaching application code. The beacon has its own.
///
/// The name identifies the peer protocol and carries no version, because a version in the
/// handshake name fails before a byte is exchanged: the fact would read as a generic transport
/// error and could name only one side. The version travels in the connection-level exchange
/// instead, where each side reads the other's number and the refusal names both. A peer that
/// offers another name is still refused at the handshake, which is what keeps a beacon
/// connection from completing here.
pub const ALPN: &[u8] = b"mahbot-peers";

/// Why a handshake refused the key a peer presented.
///
/// The two are told apart because they mean different things and lead to
/// different actions: an untrusted peer is a stranger or a revoked machine, while
/// our own identity arriving from the network is a copy of this machine's storage
/// root, which no amount of pairing can make into a second machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// The peer presented this machine's own key: a copy of the storage root, not
    /// another machine. Two peers with one identity are one machine, so the
    /// connection is refused instead of talking to ourselves.
    OwnIdentity,
    /// The peer presented a key this machine does not remember.
    Untrusted,
}

impl Refusal {
    /// The words the refusal carries into the local handshake error.
    pub(crate) const fn phrase(self) -> &'static str {
        match self {
            Self::OwnIdentity => "is this machine's own identity",
            Self::Untrusted => "is not a trusted peer",
        }
    }

    /// The reason a refusal left behind, when the text is one of ours.
    ///
    /// rustls hands a refused key back as an opaque error, and quinn carries the
    /// text of whichever side ended the connection — so the value is a reading of
    /// text, not a decision. [`crate::net::refusal`] is the way in for a failed
    /// connection.
    pub(crate) fn of(reason: &str) -> Option<Self> {
        [Self::OwnIdentity, Self::Untrusted]
            .into_iter()
            .find(|refusal| reason.contains(refusal.phrase()))
    }
}

/// The provider every configuration here is built from: the hybrid exchange, ML-DSA-44,
/// and nothing else to fall back to.
///
/// The key exchange list is the whole mechanism of "mandatory": a peer that does not offer
/// X25519MLKEM768 has no group in common, so the handshake ends instead of settling on a
/// classical exchange.
#[must_use]
pub fn provider() -> CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    provider
}

/// Whether a presented key is refused, and why.
///
/// The machine's own key is decided first, and on the key's own bytes: a restored backup is a
/// copy of a machine that is still running, and no policy entry can make it a peer.
pub(crate) fn refusal(
    me: &PublicKey,
    presented: &PublicKey,
    policy: &dyn PeerPolicy,
) -> Option<Refusal> {
    if presented == me {
        Some(Refusal::OwnIdentity)
    } else if policy.trusts(&presented.fingerprint()) {
        None
    } else {
        Some(Refusal::Untrusted)
    }
}

/// Who a connection may talk to.
pub trait PeerPolicy: fmt::Debug + Send + Sync {
    fn trusts(&self, peer: &Fingerprint) -> bool;
}

/// A client configuration that pins the server's fingerprint and presents the
/// identity's raw public key.
///
/// `alpn` is the service's own name: the peer layer and the beacon are two
/// protocols, and a connection offered to one must not complete on the other.
pub fn client_config(
    me: &Identity,
    policy: Arc<dyn PeerPolicy>,
    alpn: &[u8],
) -> Result<rustls::ClientConfig, rustls::Error> {
    client_config_with_resolver(
        me,
        Arc::new(rustls::client::AlwaysResolvesClientRawPublicKeys::new(
            me.certified_key(),
        )),
        policy,
        alpn,
    )
}

/// A client configuration with a caller-supplied certificate resolver.
///
/// The resolver is where the client's identity comes from, so a caller can present a key it
/// holds elsewhere. `me` is still needed: it names the machine whose own key must never be
/// accepted back from the network.
///
/// # Why resumption is off
///
/// The pin is [`ServerCertVerifier::verify_server_cert`], and rustls does not call it
/// on a resumed session: a resumed handshake carries a ticket, not a certificate. A
/// machine that completed a handshake before its trust was withdrawn could then
/// resume that session afterwards and never reach the pin, which is exactly what a
/// withdrawal must prevent. Resumption buys nothing here — a pair is long-lived and
/// connects rarely — so it is disabled rather than special-cased, and the server
/// sends no tickets either ([`server_config`]).
pub fn client_config_with_resolver(
    me: &Identity,
    resolver: Arc<dyn rustls::client::ResolvesClientCert>,
    policy: Arc<dyn PeerPolicy>,
    alpn: &[u8],
) -> Result<rustls::ClientConfig, rustls::Error> {
    let provider = Arc::new(provider());
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned {
            me: me.public_key().clone(),
            policy,
            provider,
        }))
        .with_client_cert_resolver(resolver);
    config.alpn_protocols = vec![alpn.to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// A server configuration that pins the client's fingerprint and refuses our own.
///
/// It sends no session tickets, for the reason [`client_config_with_resolver`]
/// states: the pin is the client-certificate verifier, and a resumed session never
/// reaches it.
pub fn server_config(
    me: &Identity,
    policy: Arc<dyn PeerPolicy>,
    alpn: &[u8],
) -> Result<rustls::ServerConfig, rustls::Error> {
    let provider = Arc::new(provider());
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(Pinned {
            me: me.public_key().clone(),
            policy,
            provider,
        }))
        .with_cert_resolver(Arc::new(
            rustls::server::AlwaysResolvesServerRawPublicKeys::new(me.certified_key()),
        ));
    config.alpn_protocols = vec![alpn.to_vec()];
    config.send_tls13_tickets = 0;
    Ok(config)
}

/// The pin, for both halves of one handshake.
///
/// A client checks the server's raw key and a server checks the client's, and the four rules around
/// that check are the same on both sides: TLS 1.2 is refused, TLS 1.3 signatures are verified against
/// the peer's raw key with the provider's one scheme, and only that scheme is offered. So the two
/// traits are implemented over one value and each rule is written once.
#[derive(Debug)]
struct Pinned {
    me: PublicKey,
    policy: Arc<dyn PeerPolicy>,
    provider: Arc<CryptoProvider>,
}

impl Pinned {
    /// TLS 1.2 is not offered, so a signature under it is refused rather than checked.
    fn tls12_refused() -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not offered".into()))
    }

    /// The one signature check both halves make: the peer's raw key against the provider's
    /// schemes.
    fn tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    /// The one scheme offered, so a peer with a classical one has no path here.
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
        pin(&self.me, &self.policy, end_entity)?;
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
        pin(&self.me, &self.policy, end_entity)?;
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

/// The pin itself: exactly an ML-DSA-44 SubjectPublicKeyInfo, trusted by policy and
/// never this machine's own key. Anything else is refused before its signature is even
/// looked at.
fn pin(
    me: &PublicKey,
    policy: &Arc<dyn PeerPolicy>,
    presented: &CertificateDer<'_>,
) -> Result<(), rustls::Error> {
    let presented = PublicKey::from_spki(presented.as_ref()).ok_or_else(|| {
        rustls::Error::General("peer presented a key that is not an ML-DSA-44 SPKI".into())
    })?;
    match refusal(me, &presented, policy.as_ref()) {
        None => Ok(()),
        Some(refusal) => Err(rustls::Error::General(format!(
            "peer {} {}",
            presented.fingerprint(),
            refusal.phrase()
        ))),
    }
}
