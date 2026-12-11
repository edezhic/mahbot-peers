//! Transport cases: the injected seams, the pinned handshake, the idle timer and
//! the rebind.

use std::sync::Arc;
use std::time::Duration;

use crate::clock::block_on;
use crate::connect::{ConnectError, Pair, TrustSet, connect};
use crate::sim::{Sim, within};
use mahbot_peers::identity::Fingerprint;
use mahbot_peers::internals::identity::PublicKey;
use mahbot_peers::internals::net::{self, DEFAULT_IDLE_TIMEOUT, Transport, TransportError};
use mahbot_peers::internals::tls::{ALPN, PeerPolicy};
use quinn::AsyncUdpSocket;

use super::support::{io_error, round_trip};

pub(crate) fn idle_timeout_bounds() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let socket = sim.link().attach_next();
        let transport = Transport::default()
            .with_idle_timeout(Duration::MAX)
            .with_keep_alive(None);
        match net::endpoint(
            &transport,
            Arc::clone(&socket) as Arc<dyn AsyncUdpSocket>,
            sim.clock().runtime(),
            &crate::root::detached_identity().map_err(io_error)?,
            Arc::new(TrustSet::default()),
        ) {
            Err(TransportError::IdleTimeout) => {}
            other => {
                return Err(format!(
                    "an unrepresentable idle timeout was accepted: {other:?}"
                ));
            }
        }
        let message = TransportError::IdleTimeout.to_string();
        if !message.contains("idle timeout") {
            return Err(format!("the refusal reads `{message}`"));
        }
        Ok(())
    })
}

pub(crate) fn pinned_handshake() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (client, server) = sim.trusting_pair().map_err(io_error)?;
        let pair = connect(&client, &server).await.map_err(|e| e.to_string())?;
        if pair.server.remote_address() != client.addr() {
            return Err(format!(
                "the server sees {} but the client is at {}",
                pair.server.remote_address(),
                client.addr()
            ));
        }
        // The halves belong to one connection: a word written on the client's half is read on
        // the server's, which two connections that share an address could not do.
        within(
            &sim,
            Duration::from_secs(1),
            round_trip(&pair.client, &pair.server),
        )
        .await??;
        Ok(())
    })
}

pub(crate) fn untrusted_peer_is_refused() -> Result<(), String> {
    block_on(async {
        // The server does not trust the client.
        let sim = Sim::new().map_err(io_error)?;
        let client = sim.machine().map_err(io_error)?;
        let server = sim.machine().map_err(io_error)?;
        client.trust(&server);
        match connect(&client, &server).await {
            Ok(_) => {
                return Err(
                    "a handshake completed with a client the server does not trust".to_owned(),
                );
            }
            Err(ConnectError::Connection(_)) => {}
            Err(other) => return Err(format!("the refusal came from the wrong layer: {other}")),
        }

        // The client does not trust the server.
        let sim = Sim::new().map_err(io_error)?;
        let client = sim.machine().map_err(io_error)?;
        let server = sim.machine().map_err(io_error)?;
        server.trust(&client);
        match connect(&client, &server).await {
            Ok(_) => {
                Err("a handshake completed with a server the client does not trust".to_owned())
            }
            Err(ConnectError::Connection(_)) => Ok(()),
            Err(other) => Err(format!("the refusal came from the wrong layer: {other}")),
        }
    })
}

/// Drive a connected pair to just before `timeout` and past it: it must still be
/// open at `timeout - 1 s` and `TimedOut` at `timeout + 1 s`, on both ends. This
/// is where the transport's timer meets the injected clock.
async fn assert_idle_timeout(sim: &Sim, pair: &Pair, timeout: Duration) -> Result<(), String> {
    if pair.client.close_reason().is_some() {
        return Err("the connection closed before time moved".to_owned());
    }
    sim.clock().advance(timeout - Duration::from_secs(1)).await;
    if pair.client.close_reason().is_some() {
        return Err(format!(
            "the connection closed before its {timeout:?} idle timeout"
        ));
    }
    sim.clock().advance(Duration::from_secs(2)).await;
    match pair.client.close_reason() {
        Some(quinn::ConnectionError::TimedOut) => {}
        other => {
            return Err(format!(
                "the idle timeout did not fire when the clock advanced: {other:?}"
            ));
        }
    }
    if pair.server.close_reason().is_none() {
        return Err("the other end did not observe the idle timeout".to_owned());
    }
    Ok(())
}

pub(crate) fn default_idle_timeout_applies() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        // The bare timeout, without the default keep-alive: a quiet connection that
        // is not held must close at the documented instant.
        let (client, server) = sim.trusting_pair().map_err(io_error)?;
        let client = client.with_keep_alive(None);
        let server = server.with_keep_alive(None);
        let pair = connect(&client, &server).await.map_err(|e| e.to_string())?;
        assert_idle_timeout(&sim, &pair, DEFAULT_IDLE_TIMEOUT).await
    })
}

/// Start a handshake and drop it before the server's half is taken.
/// A peer that presents this machine's own key is refused for being a copy, and
/// the reason is not the one an untrusted stranger gets.
pub(crate) fn own_identity_is_refused() -> Result<(), String> {
    use mahbot_peers::internals::net::refusal;
    use mahbot_peers::internals::tls::Refusal;

    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let original = sim.machine().map_err(io_error)?;
        let clone = sim.clone_of(&original).map_err(io_error)?;
        if clone.fingerprint() != original.fingerprint() {
            return Err("a copy of a root did not carry its identity".to_owned());
        }
        if clone.root_id() == original.root_id() {
            return Err("a clone shares the root it was copied from".to_owned());
        }
        // A clone would have been paired with itself: its peer list holds the very
        // key it presents, so the refusal cannot be the policy's.
        original.trust(&clone);
        clone.trust(&original);
        for (dialer, listener) in [(&original, &clone), (&clone, &original)] {
            let refused = match connect(dialer, listener).await {
                Ok(_) => {
                    return Err("a peer presenting this machine's own key was accepted".to_owned());
                }
                Err(ConnectError::Connection(error)) => refusal(&error),
                Err(other) => {
                    return Err(format!("the refusal came from the wrong layer: {other}"));
                }
            };
            if refused != Some(Refusal::OwnIdentity) {
                return Err(format!(
                    "a clone was refused as {refused:?}, not as this machine's own identity"
                ));
            }
        }

        // The same failure with a different cause reads differently: a peer whose
        // key this machine does not remember is untrusted, not a copy.
        let sim = Sim::new().map_err(io_error)?;
        let dialer = sim.machine().map_err(io_error)?;
        let stranger = sim.machine().map_err(io_error)?;
        stranger.trust(&dialer);
        match connect(&dialer, &stranger).await {
            Err(ConnectError::Connection(error)) => {
                if refusal(&error) != Some(Refusal::Untrusted) {
                    return Err(format!(
                        "an unpinned peer was refused as {:?}, not as untrusted",
                        refusal(&error)
                    ));
                }
            }
            other => return Err(format!("an unpinned peer was not refused: {other:?}")),
        }
        // Text that is not one of our refusals reads back as no refusal at all. The
        // reader cannot tell who wrote the text, which is why what it answers is a
        // log line and not evidence.
        let foreign = quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
            error_code: quinn::VarInt::from_u32(0),
            reason: b"the peer went away".to_vec().into(),
        });
        if refusal(&foreign).is_some() {
            return Err("an unrelated close reason was read as a refusal".to_owned());
        }
        Ok(())
    })
}

/// The 32 bytes the handshake pins, the 64 characters a human reads and the bytes
/// the other machine computes are one value.
pub(crate) fn handshake_value_is_the_pinned_bytes() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (client, server) = sim.trusting_pair().map_err(io_error)?;
        let pair = connect(&client, &server).await.map_err(|e| e.to_string())?;
        for (side, connection, expected) in [
            ("server", &pair.server, client.fingerprint()),
            ("client", &pair.client, server.fingerprint()),
        ] {
            let identity = connection
                .peer_identity()
                .ok_or_else(|| format!("the {side} recorded no peer identity"))?;
            let presented = identity
                .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
                .map_err(|_| format!("the {side} recorded an identity of another type"))?;
            if presented.len() != 1 {
                return Err(format!(
                    "the {side} received {} keys, not the one a raw public key sends",
                    presented.len()
                ));
            }
            let key = PublicKey::from_spki(presented[0].as_ref())
                .ok_or_else(|| format!("what the {side} received is not an ML-DSA-44 SPKI"))?;
            let pinned = key.fingerprint();
            if pinned != expected {
                return Err(format!(
                    "the {side} pinned {pinned}, but the peer calls itself {expected}"
                ));
            }
            if Fingerprint::from_hex(&pinned.to_string()) != Some(pinned) {
                return Err(format!(
                    "the {side}'s 32 bytes do not read back from the 64 characters shown"
                ));
            }
        }
        // And the pin is what the trusting side's policy was asked about.
        if !server.trust.contains(&client.fingerprint())
            || !client.trust.contains(&server.fingerprint())
        {
            return Err("a completed handshake left the peer out of the trust set".to_owned());
        }
        Ok(())
    })
}

/// A keep-alive holds a quiet connection past the idle timeout that would close it.
pub(crate) fn keep_alive_holds_a_quiet_connection() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let idle = Duration::from_secs(5);
        let ping = Duration::from_secs(1);
        let (client, server) = sim.trusting_pair().map_err(io_error)?;
        let client = client.with_idle_timeout(idle).with_keep_alive(Some(ping));
        let server = server.with_idle_timeout(idle).with_keep_alive(Some(ping));
        let pair = connect(&client, &server).await.map_err(|e| e.to_string())?;
        sim.clock().advance(Duration::from_secs(20)).await;
        tokio::task::yield_now().await;
        if pair.client.close_reason().is_some() || pair.server.close_reason().is_some() {
            return Err("a keep-alive did not hold a quiet connection".to_owned());
        }
        // The same connection without the keep-alive is what the idle-timeout cases
        // close; this case only has to show the interval keeps it open.
        Ok(())
    })
}

/// Neither TLS configuration offers resumption, and the server sends no tickets: the
/// pin is the certificate verifier, a resumed session never reaches it, and a machine
/// whose trust was withdrawn must reach it on its next handshake.
///
/// This is the case that fails if either half is removed. rustls exposes no getter for
/// the resumption setting, so the client half is compared with the value
/// `Resumption::disabled()` itself renders as: any other resumption — the default
/// in-memory store, or one built by hand — renders differently, and a rename inside the
/// dependency changes both sides of the comparison equally. The withdrawal case beside
/// this one proves the outcome over a real handshake; this one proves the two settings
/// the outcome rests on, which a handshake cannot tell apart — a client with resumption
/// off and a server that sends tickets, or the reverse, would each still refuse a
/// resumption the other half never attempted.
pub(crate) fn the_tls_configurations_offer_no_resumption() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (client, server) = sim.trusting_pair().map_err(io_error)?;
        let policy: Arc<dyn PeerPolicy> = Arc::new(TrustSet::default());
        let client = mahbot_peers::internals::tls::client_config(
            &client.identity,
            Arc::clone(&policy),
            ALPN,
        )
        .map_err(|error| error.to_string())?;
        let disabled = format!("{:?}", rustls::client::Resumption::disabled());
        // The comparison must be able to tell the two apart: if a future rustls rendered
        // the setting opaquely, both sides would read alike and the check would pass
        // without looking at anything.
        if disabled == format!("{:?}", rustls::client::Resumption::default()) {
            return Err(
                "the resumption setting renders the same whatever it holds, so this case cannot tell resumption from its absence"
                    .to_owned(),
            );
        }
        if format!("{:?}", client.resumption) != disabled {
            return Err(format!(
                "the client configuration resumes sessions ({:?}), so a withdrawn machine could resume past the pin",
                client.resumption
            ));
        }
        let server = mahbot_peers::internals::tls::server_config(&server.identity, policy, ALPN)
            .map_err(|error| error.to_string())?;
        if server.send_tls13_tickets != 0 {
            return Err(format!(
                "the server configuration sends {} tickets, so a client could resume past the pin",
                server.send_tls13_tickets
            ));
        }
        Ok(())
    })
}

/// The provider every configuration here is built from offers one key exchange, and a peer's key
/// is ML-DSA-44 or nothing.
///
/// The key exchange list is the whole mechanism of "mandatory": a peer that does not offer
/// X25519MLKEM768 has no group in common, so the handshake ends instead of settling on a classical
/// exchange. The signature scheme is settled one layer down: a peer's key is parsed as an
/// ML-DSA-44 SubjectPublicKeyInfo or refused, so no other scheme can be the one a connection
/// verifies.
pub(crate) fn the_provider_offers_one_exchange_and_one_signature() -> Result<(), String> {
    let provider = mahbot_peers::internals::tls::provider();
    if provider.kx_groups.len() != 1 {
        return Err(format!(
            "the provider offers {} key-exchange groups, not the one hybrid group",
            provider.kx_groups.len()
        ));
    }
    let group = provider.kx_groups[0].name();
    if group != rustls::NamedGroup::X25519MLKEM768 {
        return Err(format!(
            "the one key exchange is {group:?}, not the hybrid X25519MLKEM768"
        ));
    }
    let schemes = provider
        .signature_verification_algorithms
        .supported_schemes();
    if !schemes.contains(&rustls::SignatureScheme::ML_DSA_44) {
        return Err(format!(
            "the verifier cannot check an ML-DSA-44 signature: it supports {schemes:?}"
        ));
    }
    // The scheme a connection settles on is the one a peer's key parses as, and that is exactly
    // ML-DSA-44: another scheme's SubjectPublicKeyInfo is refused before the handshake can use it.
    let classical = {
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki.extend_from_slice(&[0x22u8; 32]);
        spki
    };
    if PublicKey::from_spki(&classical).is_some() {
        return Err("an ed25519 SubjectPublicKeyInfo parsed as a peer's key".to_owned());
    }
    Ok(())
}
