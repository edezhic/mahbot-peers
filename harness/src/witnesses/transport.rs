//! Transport cases: the injected seams, the pinned handshake, the idle timer and the rebind.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use crate::clock::block_on;
use crate::connect::{ConnectError, Pair, TrustSet, connect};
use crate::sim::{Sim, within};
use mahbot_peers::identity::Fingerprint;
use mahbot_peers::internals::identity::PublicKey;
use mahbot_peers::internals::net::{self, DEFAULT_IDLE_TIMEOUT, Transport, TransportError};
use mahbot_peers::internals::peer::{ACCEPT_IN_FLIGHT, KEEPER_SETTLE};
use mahbot_peers::internals::tls::{ALPN, PeerPolicy};
use mahbot_peers::peer::FILE_CHUNK;
use quinn::AsyncUdpSocket;

use crate::raw::{BLOCKED, BUDGET, accept_raw, accepted, fill, raw_connection};

use super::support::{StrErr, io_error, round_trip};

pub(crate) fn idle_timeout_bounds() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let socket = sim.link().attach_next();
        let identity = crate::root::detached_identity().map_err(io_error)?;
        let transport = Transport::default()
            .with_idle_timeout(Duration::MAX)
            .with_keep_alive(None);
        match net::endpoint(
            &transport,
            Arc::clone(&socket) as Arc<dyn AsyncUdpSocket>,
            sim.clock().runtime(),
            &identity,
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
        let zero = Transport::default().with_keep_alive(Some(Duration::ZERO));
        match net::endpoint(
            &zero,
            Arc::clone(&socket) as Arc<dyn AsyncUdpSocket>,
            sim.clock().runtime(),
            &identity,
            Arc::new(TrustSet::default()),
        ) {
            Err(TransportError::KeepAliveNotPositive { .. }) => {}
            other => {
                return Err(format!(
                    "a zero keep-alive was accepted by the endpoint: {other:?}"
                ));
            }
        }
        match net::server_config(&zero, &identity, Arc::new(TrustSet::default())) {
            Err(TransportError::KeepAliveNotPositive { .. }) => {}
            other => {
                return Err(format!(
                    "a zero keep-alive was accepted by the server config: {other:?}"
                ));
            }
        }
        let message = TransportError::KeepAliveNotPositive {
            keep_alive: Duration::ZERO,
        }
        .to_string();
        if !message.contains("keep-alive") {
            return Err(format!("the refusal reads `{message}`"));
        }
        let machine = sim.machine().map_err(io_error)?;
        let config = crate::runner::Runner::config(
            &sim,
            None,
            &machine,
            machine.root.path().to_owned(),
            crate::runner::Supplies::default(),
            None,
            None,
            mahbot_peers::peer::Limits::default(),
            zero,
            sim.clock().runtime(),
        );
        match mahbot_peers::peer::Machine::open(config) {
            Err(mahbot_peers::peer::MachineError::Transport(
                TransportError::KeepAliveNotPositive { .. },
            )) => {}
            Err(other) => {
                return Err(format!(
                    "a zero keep-alive was answered at machine open: {other}"
                ));
            }
            Ok(_) => {
                return Err("a zero keep-alive was accepted at machine open".to_owned());
            }
        }
        Ok(())
    })
}

pub(crate) fn pinned_handshake() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (client, server) = sim.trusting_pair().map_err(io_error)?;
        let pair = connect(&client, &server).await.str_err()?;
        if pair.server.remote_address() != client.addr() {
            return Err(format!(
                "the server sees {} but the client is at {}",
                pair.server.remote_address(),
                client.addr()
            ));
        }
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

/// It must still be open at `timeout - 1 s` and `TimedOut` at `timeout + 1 s`, on both ends.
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
        let (client, server) = sim.trusting_pair().map_err(io_error)?;
        let client = client.with_keep_alive(None);
        let server = server.with_keep_alive(None);
        let pair = connect(&client, &server).await.str_err()?;
        assert_idle_timeout(&sim, &pair, DEFAULT_IDLE_TIMEOUT).await
    })
}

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
        // The reader cannot tell who wrote the text, which is why what it answers is a log line.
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

pub(crate) fn handshake_value_is_the_pinned_bytes() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (client, server) = sim.trusting_pair().map_err(io_error)?;
        let pair = connect(&client, &server).await.str_err()?;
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
            let key = PublicKey::from_bytes(presented[0].as_ref()).ok_or_else(|| {
                format!("what the {side} received is not this build's public key")
            })?;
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
        if !server.trust.contains(&client.fingerprint())
            || !client.trust.contains(&server.fingerprint())
        {
            return Err("a completed handshake left the peer out of the trust set".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn keep_alive_holds_a_quiet_connection() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let idle = KEEPER_SETTLE + Duration::from_secs(2);
        let ping = Duration::from_secs(1);
        let (client, server) = sim.trusting_pair().map_err(io_error)?;
        let client = client.with_idle_timeout(idle).with_keep_alive(Some(ping));
        let server = server.with_idle_timeout(idle).with_keep_alive(Some(ping));
        let pair = connect(&client, &server).await.str_err()?;
        sim.clock().advance(Duration::from_secs(20)).await;
        tokio::task::yield_now().await;
        if pair.client.close_reason().is_some() || pair.server.close_reason().is_some() {
            return Err("a keep-alive did not hold a quiet connection".to_owned());
        }
        Ok(())
    })
}

/// Both endpoints bound what they queue before authentication to the same stated figures.
pub(crate) fn the_pending_queue_is_bounded() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let store = machine.records();
        let config = net::server_config(
            &Transport::default(),
            &machine.identity,
            Arc::new(store) as Arc<dyn PeerPolicy>,
        )
        .str_err()?;
        let beacon = crate::beacon::TestBeacon::start(&sim).map_err(io_error)?;
        let beacon_config = mahbot_beacon::config::server_config(beacon.identity()).str_err()?;
        let expected = [
            (
                "max_incoming",
                u64::try_from(net::MAX_PENDING_INCOMING).expect("the queue bound fits u64"),
            ),
            ("incoming_buffer_size", net::INCOMING_BUFFER_BYTES),
            ("incoming_buffer_size_total", net::PENDING_BUFFER_BYTES),
        ];
        for (who, shown) in [
            ("the machine endpoint", format!("{config:?}")),
            ("the beacon endpoint", format!("{beacon_config:?}")),
        ] {
            for (field, value) in expected {
                let needle = format!("{field}: {value}");
                if !shown.contains(&needle) {
                    return Err(format!(
                        "{who}'s server config does not show `{needle}`: {shown}"
                    ));
                }
            }
        }
        if net::MAX_PENDING_INCOMING != 64
            || net::INCOMING_BUFFER_BYTES != 64 * 1024
            || net::PENDING_BUFFER_BYTES != 2 * 1024 * 1024
        {
            return Err("the pending queue constants moved from their stated bounds".to_owned());
        }
        // A real server endpoint without an accept loop queues at most the stated number of
        // unauthenticated attempts; the next Initial is dropped rather than queued.
        let (client, server) = sim.trusting_pair().map_err(io_error)?;
        let server_endpoint = server.endpoint().str_err()?;
        sim.link().record_trace(true);
        let server_addr = server.addr();
        let mut endpoints = Vec::new();
        let mut sources = BTreeSet::new();
        for _ in 0..=net::MAX_PENDING_INCOMING {
            let socket = sim.link().attach_next();
            sources.insert(socket.addr());
            let endpoint = net::endpoint(
                &Transport::default(),
                Arc::clone(&socket) as Arc<dyn AsyncUdpSocket>,
                sim.clock().runtime(),
                &client.identity,
                Arc::new(TrustSet::default()),
            )
            .str_err()?;
            endpoints.push(endpoint);
        }
        let mut attempts = Vec::new();
        for endpoint in endpoints {
            let address = server.addr();
            attempts.push(tokio::spawn(async move {
                endpoint
                    .connect(address, crate::connect::SERVER_NAME)
                    .str_err()?
                    .await
                    .str_err()
            }));
        }
        // Wait for one Initial from every source to reach the server's socket before draining the
        // queue: the observable is the link's trace, not a fixed advance or yield count.
        let delivered = sim
            .clock()
            .advance_until(Duration::from_secs(1), Duration::from_millis(1), || {
                let seen: BTreeSet<_> = sim
                    .link()
                    .trace()
                    .into_iter()
                    .filter(|event| event.to == server_addr)
                    .map(|event| event.from)
                    .collect();
                sources.is_subset(&seen)
            })
            .await;
        if !delivered {
            for attempt in attempts {
                attempt.abort();
            }
            return Err("not every unauthenticated Initial reached the server".to_owned());
        }
        let mut queued = 0usize;
        while within(&sim, Duration::from_millis(1), server_endpoint.accept())
            .await
            .is_ok_and(|incoming| incoming.is_some())
        {
            queued += 1;
            if queued > net::MAX_PENDING_INCOMING {
                break;
            }
        }
        for attempt in attempts {
            attempt.abort();
        }
        if queued != net::MAX_PENDING_INCOMING {
            return Err(format!(
                "the endpoint queued {queued} unauthenticated attempts, not the {} its bound holds",
                net::MAX_PENDING_INCOMING
            ));
        }
        buffer_bound(&sim).await?;
        streams_only(&sim).await?;
        Ok(())
    })
}

/// How far past its own window a stream may accept before the transport has not bounded it.
const STREAM_SLACK: u64 = 256 * 1024;

/// The same for the connection window, which every stream on one connection draws on.
const CONNECTION_SLACK: u64 = 1024 * 1024;

/// The transport bounds what a peer can buffer to the windows it advertises.
async fn buffer_bound(sim: &Sim) -> Result<(), String> {
    let (client, server) = sim.trusting_pair().map_err(io_error)?;
    let (accepting, _first) = accept_raw(&server)?;
    let connection = raw_connection(sim, &client, &server).await?;
    let mut streams = Vec::new();
    // One more stream than the connection window holds, so the last one cannot take a byte until
    // the others drain; filling 8192 streams would measure the same bound far slower.
    let fill_streams = (net::MAX_BUFFERED_BYTES / net::MAX_STREAM_BYTES) + 1;
    for _ in 0..fill_streams {
        let opened = within(sim, BUDGET, connection.open_bi()).await?.str_err()?;
        streams.push(opened);
    }
    let chunk = vec![0x5a; FILE_CHUNK];
    let mut most = 0u64;
    let mut total = 0u64;
    for (mut send, _recv) in streams {
        let accepted = fill(sim, &mut send, &chunk).await;
        most = most.max(accepted);
        total = total.saturating_add(accepted);
    }
    let stream_bound =
        u64::try_from(net::MAX_STREAM_BYTES).expect("eight mebibytes fit a u64") + STREAM_SLACK;
    if most > stream_bound {
        return Err(format!(
            "one stream took {most} bytes, more than the {} its window advertises and the \
             {STREAM_SLACK} of slack the case allows",
            net::MAX_STREAM_BYTES
        ));
    }
    let connection_bound = u64::try_from(net::MAX_BUFFERED_BYTES)
        .expect("the connection window fits a u64")
        + CONNECTION_SLACK;
    if total > connection_bound {
        return Err(format!(
            "the streams took {total} bytes together, more than the {} the connection's window \
             advertises and the {CONNECTION_SLACK} of slack the case allows",
            net::MAX_BUFFERED_BYTES
        ));
    }
    if most == 0 {
        return Err("no stream took a byte: the case measured nothing".to_owned());
    }
    accepting.abort();
    Ok(())
}

/// The pair's connection advertises only what it serves: no datagrams and no unidirectional stream.
async fn streams_only(sim: &Sim) -> Result<(), String> {
    let (client, server) = sim.trusting_pair().map_err(io_error)?;
    let (accepting, handoff) = accept_raw(&server)?;
    let connection = raw_connection(sim, &client, &server).await?;
    if let Some(size) = connection.max_datagram_size() {
        return Err(format!(
            "the pair's connection advertises a {size}-byte datagram it never reads"
        ));
    }
    if within(sim, BLOCKED, connection.open_uni()).await.is_ok() {
        return Err(
            "the pair's connection opened a unidirectional stream it never reads".to_owned(),
        );
    }
    let live = accepted(sim, &handoff).await?;
    within(sim, BUDGET, round_trip(&connection, &live)).await??;
    accepting.abort();
    Ok(())
}

/// Neither configuration offers resumption and the server sends no tickets: a resumed session
/// would never reach the pin.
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
        .str_err()?;
        let disabled = format!("{:?}", rustls::client::Resumption::disabled());
        // If a future rustls rendered the setting opaquely, both sides would read alike and the
        // check would pass without proving anything.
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
            .str_err()?;
        if server.send_tls13_tickets != 0 {
            return Err(format!(
                "the server configuration sends {} tickets, so a client could resume past the pin",
                server.send_tls13_tickets
            ));
        }
        Ok(())
    })
}

/// A peer that does not offer X25519MLKEM768 has no group in common, so the handshake ends
/// instead of settling on a classical exchange.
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
    let classical = {
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki.extend_from_slice(&[0x22u8; 32]);
        spki
    };
    if PublicKey::from_bytes(&classical).is_some() {
        return Err(
            "a classical SubjectPublicKeyInfo parsed as this build's public key".to_owned(),
        );
    }
    Ok(())
}

/// The shared handshake guard holds the stated in-flight cap and returns a place when dropped.
pub(crate) fn the_handshake_guard_holds_the_in_flight_cap() -> Result<(), String> {
    let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut held = Vec::new();
    for place in 0..ACCEPT_IN_FLIGHT {
        held.push(
            net::InFlight::take(&counter, ACCEPT_IN_FLIGHT)
                .ok_or_else(|| format!("place {place} was refused below the cap"))?,
        );
    }
    if net::InFlight::take(&counter, ACCEPT_IN_FLIGHT).is_some() {
        return Err("a handshake past the in-flight cap was admitted".to_owned());
    }
    drop(held.pop());
    if net::InFlight::take(&counter, ACCEPT_IN_FLIGHT).is_none() {
        return Err("a dropped handshake did not return its place".to_owned());
    }
    Ok(())
}
