//! Beacon cases: the real server and the real client over the simulated link.

use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use mahbot_beacon::core::{
    Action, Carried, ConnectionId, INTRODUCE_BURST, MAX_CARRIED_PER_CALLER, MAX_TUNNELS,
    REGISTRATION_TTL, Registry, TUNNEL_CONSENT, tunnel_key,
};
use mahbot_beacon::server::SHUTDOWN_BOUND;
use mahbot_peers::identity::{Identity, PeerId};
use mahbot_peers::internals::beacon::{
    Beacon, BeaconError, Frame, Introduction, MAX_FRAME_BYTES, PROTOCOL_VERSION, Push, Refusal,
    Request, Response, Session, TUNNEL_LIMIT_CODE, tunnel_signature,
};
use mahbot_peers::internals::identity::{PublicKey, SIGNATURE_LEN};
use mahbot_peers::internals::net::{self, Transport};
use mahbot_peers::internals::peer::presence::coordination_generation;
use mahbot_peers::internals::peer::{
    ACCEPT_IN_FLIGHT, HANDSHAKE_SOURCE_BURST, PUSH_FLOOR, READ_BURST, coordination_payload,
};
use rustls::SignatureScheme;
use rustls::client::ResolvesClientCert;
use rustls::sign::CertifiedKey;

use crate::beacon::{TestBeacon, client_config};
use crate::clock::block_on;
use crate::connect::TrustSet;
use crate::machine::Machine;
use crate::raw::{RawClient, Rogue, RogueBeacon};
use crate::root::detached_identity;
use crate::sim::{Sim, within};

use super::peer::NOW;
use super::support::{BUDGET, io_error, signed_introduction};

pub(crate) fn two_clients_find_each_other() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let first = sim.machine().map_err(io_error)?;
        let second = sim.machine().map_err(io_error)?;
        let first_session = session(&sim, &beacon, &first).await?;
        let second_session = session(&sim, &beacon, &second).await?;

        let registration = register(&sim, &first_session).await?;
        if registration != REGISTRATION_TTL {
            return Err(format!(
                "the beacon granted {registration:?}, not {REGISTRATION_TTL:?}"
            ));
        }
        register(&sim, &second_session).await?;

        if lookup(&sim, &first_session, &second.fingerprint()).await? != Some(second.addr()) {
            return Err("the first client did not find the second".to_owned());
        }
        if lookup(&sim, &second_session, &first.fingerprint()).await? != Some(first.addr()) {
            return Err("the second client did not find the first".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn an_orderly_stop_reports_the_drain() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let _session = session(&sim, &beacon, &machine).await?;
        let drained = within(
            &sim,
            SHUTDOWN_BOUND + Duration::from_secs(1),
            beacon.stop_and_drain(),
        )
        .await??;
        if !drained {
            return Err(
                "the beacon's run gave up on the transport instead of finishing with it".to_owned(),
            );
        }
        Ok(())
    })
}

pub(crate) fn registration_is_bound_to_the_caller_key() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let victim = sim.machine().map_err(io_error)?;
        let attacker = sim.machine().map_err(io_error)?;
        let victim_session = session(&sim, &beacon, &victim).await?;
        register(&sim, &victim_session).await?;

        let raw = RawClient::connect(&attacker, &beacon).await?;
        match Response::decode(&raw.send(&Request::Register.encode()).await?)
            .map_err(|error| error.to_string())?
        {
            Response::Registered { .. } => {}
            other => {
                return Err(format!(
                    "the attacker's registration was answered {other:?}"
                ));
            }
        }
        if lookup(&sim, &victim_session, &victim.fingerprint()).await? != Some(victim.addr()) {
            return Err("the attacker moved the victim's id".to_owned());
        }
        if lookup(&sim, &victim_session, &attacker.fingerprint()).await? != Some(attacker.addr()) {
            return Err("the attacker was not registered at its own path".to_owned());
        }

        let mut claiming = Request::Register.encode();
        claiming.extend_from_slice(&[4, 127, 0, 0, 1, 0x1f, 0x90]);
        match Response::decode(&raw.send(&claiming).await?).map_err(|error| error.to_string())? {
            Response::Refused(Refusal::Malformed) => {}
            other => {
                return Err(format!(
                    "a registration asserting an address was answered {other:?}"
                ));
            }
        }
        if lookup(&sim, &victim_session, &victim.fingerprint()).await? != Some(victim.addr()) {
            return Err("an address claim changed the victim's registration".to_owned());
        }

        let snapshot = beacon
            .registry()
            .lock()
            .expect("beacon registry is not poisoned")
            .snapshot();
        let mut expected = vec![
            (victim.fingerprint(), victim.addr()),
            (attacker.fingerprint(), attacker.addr()),
        ];
        expected.sort_by_key(|(id, _)| *id);
        if snapshot != expected {
            return Err(format!(
                "the beacon remembers {snapshot:?}, not the two registrations"
            ));
        }
        Ok(())
    })
}

pub(crate) fn introduction_is_signed_by_its_sender() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let sender = sim.machine().map_err(io_error)?;
        let recipient = sim.machine().map_err(io_error)?;
        let sender_session = session(&sim, &beacon, &sender).await?;
        let recipient_session = session(&sim, &beacon, &recipient).await?;
        register(&sim, &sender_session).await?;
        register(&sim, &recipient_session).await?;

        let payload = b"an opaque key exchange".to_vec();
        introduce(&sim, &sender_session, recipient.fingerprint(), &payload)
            .await
            .map_err(|error| error.to_string())?;
        let introduction = next_introduction(&sim, &recipient_session).await?;
        if introduction.from() != sender.fingerprint()
            || introduction.to() != recipient.fingerprint()
            || introduction.public_key() != sender.identity.public_key()
            || introduction.payload() != payload
        {
            return Err("the introduction did not arrive as it was sent".to_owned());
        }
        if !introduction.is_authentic() {
            return Err("an honestly relayed introduction did not verify".to_owned());
        }

        let authentic = signed_introduction(&sender, &recipient, payload.clone())?;
        let mut altered_payload = payload;
        altered_payload[0] ^= 0xff;
        let altered = push(
            authentic.public_key(),
            authentic.to(),
            authentic.signature(),
            altered_payload,
        );
        let rogue = RogueBeacon::start(&sim, beacon.identity(), Rogue::Push(altered))
            .map_err(|error| error.to_string())?;
        match pushed(&sim, &rogue, &recipient, beacon.key()).await? {
            Err(BeaconError::UnauthenticatedIntroduction { from })
                if from == sender.fingerprint() => {}
            other => {
                return Err(format!(
                    "an altered introduction was not refused: {other:?}"
                ));
            }
        }
        Ok(())
    })
}

pub(crate) fn introduction_payload_is_opaque_to_the_beacon() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let sender = sim.machine().map_err(io_error)?;
        let recipient = sim.machine().map_err(io_error)?;
        let sender_session = session(&sim, &beacon, &sender).await?;
        let recipient_session = session(&sim, &beacon, &recipient).await?;
        register(&sim, &sender_session).await?;
        register(&sim, &recipient_session).await?;

        let payload: Vec<u8> = (0..=255u8).cycle().take(1024).collect();
        introduce(&sim, &sender_session, recipient.fingerprint(), &payload)
            .await
            .map_err(|error| error.to_string())?;
        let introduction = next_introduction(&sim, &recipient_session).await?;
        if introduction.payload() != payload.as_slice() {
            return Err("the payload did not arrive byte for byte".to_owned());
        }

        let mut expected = [
            format!(
                "{:?} at {} on ConnectionId(0) live",
                sender.fingerprint(),
                sender.addr()
            ),
            format!(
                "{:?} at {} on ConnectionId(1) live",
                recipient.fingerprint(),
                recipient.addr()
            ),
        ];
        expected.sort();
        let expected = expected.join("\n") + "\n";
        let remembered = beacon
            .registry()
            .lock()
            .expect("beacon registry is not poisoned")
            .render(sim.clock().elapsed());
        if remembered != expected {
            return Err(format!(
                "the beacon remembers {remembered:?}, not just the registrations"
            ));
        }
        Ok(())
    })
}

pub(crate) fn closed_message_set_refuses_unknown_kinds() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let raw = RawClient::connect(&machine, &beacon).await?;

        let unknown = Frame::new(PROTOCOL_VERSION, 0x77, Vec::new()).encode();
        expect_refusal(&raw, &unknown, Refusal::UnknownMessage).await?;

        let response_kind = Frame::new(PROTOCOL_VERSION, 0x81, Vec::new()).encode();
        expect_refusal(&raw, &response_kind, Refusal::UnknownMessage).await?;
        let push_kind = Frame::new(PROTOCOL_VERSION, 0xC1, Vec::new()).encode();
        expect_refusal(&raw, &push_kind, Refusal::UnknownMessage).await?;

        let wrong_length = Frame::new(PROTOCOL_VERSION, 0x02, vec![0; 33]).encode();
        expect_refusal(&raw, &wrong_length, Refusal::Malformed).await?;

        let mut trailing = Request::Register.encode();
        trailing.push(0);
        expect_refusal(&raw, &trailing, Refusal::Malformed).await?;

        let mut oversized = vec![PROTOCOL_VERSION, 0x01];
        oversized.extend_from_slice(
            &u32::try_from(MAX_FRAME_BYTES)
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        expect_refusal(&raw, &oversized, Refusal::Malformed).await?;
        Ok(())
    })
}

pub(crate) fn version_mismatch_is_explicit() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let raw = RawClient::connect(&machine, &beacon).await?;

        let other = PROTOCOL_VERSION + 1;
        let frame = raw
            .send(&Frame::new(other, 0x01, Vec::new()).encode())
            .await?;
        if frame.version() != PROTOCOL_VERSION {
            return Err(format!(
                "the refusal came under version {}, not {PROTOCOL_VERSION}",
                frame.version()
            ));
        }
        match Response::decode(&frame).map_err(|error| error.to_string())? {
            Response::Refused(Refusal::VersionMismatch) => {}
            answered => {
                return Err(format!(
                    "a version-{other} request was answered {answered:?}"
                ));
            }
        }

        let reply = Frame::new(other, 0x81, Vec::new()).encode();
        let rogue = RogueBeacon::start(&sim, beacon.identity(), Rogue::Reply(reply))
            .map_err(|error| error.to_string())?;
        let client = Beacon::new(
            machine.endpoint().map_err(|error| error.to_string())?,
            sim.clock().runtime(),
            rogue.address(),
            beacon.key(),
            machine.identity.clone(),
        );
        let session = within(&sim, BUDGET, client.connect())
            .await?
            .map_err(|error| error.to_string())?;
        match within(&sim, BUDGET, session.register()).await? {
            Err(BeaconError::VersionMismatch {
                beacon: found,
                spoken,
            }) if found == other && spoken == PROTOCOL_VERSION => Ok(()),
            answered => Err(format!(
                "a version-{other} answer was not reported as a mismatch: {answered:?}"
            )),
        }
    })
}

pub(crate) fn impostor_beacon_gives_no_answers() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let impostor = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;

        let client = Beacon::new(
            machine.endpoint().map_err(|error| error.to_string())?,
            sim.clock().runtime(),
            impostor.address(),
            beacon.key(),
            machine.identity.clone(),
        );
        let answered = match within(&sim, BUDGET, client.connect()).await? {
            Ok(session) => within(&sim, BUDGET, session.register()).await?.is_ok(),
            Err(_) => false,
        };
        if answered {
            return Err("an impostor without the pinned key gave a usable answer".to_owned());
        }
        for (side, registry) in [
            ("the impostor", impostor.registry()),
            ("the real beacon", beacon.registry()),
        ] {
            if !registry
                .lock()
                .expect("beacon registry is not poisoned")
                .is_empty()
            {
                return Err(format!("the client registered with {side}"));
            }
        }
        Ok(())
    })
}

pub(crate) fn unauthenticated_caller_gets_nothing() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;

        let config = client_config(
            &machine,
            beacon.key(),
            mahbot_peers::internals::beacon::ALPN,
            Some(Arc::new(NoCertificate)),
        )?;
        let answered = match within(
            &sim,
            BUDGET,
            RawClient::connect_with(&machine, beacon.address(), config),
        )
        .await?
        {
            Err(_) => false,
            Ok(raw) => within(&sim, BUDGET, raw.send(&Request::Register.encode()))
                .await?
                .is_ok(),
        };
        if answered {
            return Err("a caller that presented no key got an answer".to_owned());
        }
        if !beacon
            .registry()
            .lock()
            .expect("beacon registry is not poisoned")
            .is_empty()
        {
            return Err("a caller that presented no key was registered".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn addresses_round_trip() -> Result<(), String> {
    let mut addresses: Vec<SocketAddr> = ["127.0.0.1:443", "[::1]:443", "[2001:db8::1]:65535"]
        .iter()
        .map(|text| {
            text.parse()
                .map_err(|_| format!("{text} is not a socket address"))
        })
        .collect::<Result<_, _>>()?;
    addresses.push(SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
        4433,
        0x1234,
        7,
    )));
    for address in addresses {
        let frame = Frame::parse(&Response::Observed(address).encode())
            .map_err(|error| error.to_string())?;
        match Response::decode(&frame).map_err(|error| error.to_string())? {
            Response::Observed(decoded) if decoded == address => {}
            other => return Err(format!("{address} round-tripped as {other:?}")),
        }
    }
    Ok(())
}

pub(crate) fn tunnel_pairing() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let first = sim.machine().map_err(io_error)?;
        let second = sim.machine().map_err(io_error)?;
        let first_session = session(&sim, &beacon, &first).await?;
        let second_session = session(&sim, &beacon, &second).await?;
        let (first_tunnel, second_tunnel) = within(&sim, BUDGET, async {
            tokio::join!(
                first_session.tunnel_within(second.fingerprint(), BUDGET),
                second_session.tunnel_within(first.fingerprint(), BUDGET),
            )
        })
        .await?;
        let first_tunnel = first_tunnel
            .map_err(|error| error.to_string())?
            .ok_or("the beacon was silent within the tunnel budget")?;
        let second_tunnel = second_tunnel
            .map_err(|error| error.to_string())?
            .ok_or("the beacon was silent within the tunnel budget")?;
        let (mut first_send, mut first_recv, _) = first_tunnel.into_parts();
        let (mut second_send, mut second_recv, _) = second_tunnel.into_parts();
        let render = beacon
            .registry()
            .lock()
            .expect("the beacon registry is not poisoned")
            .render(sim.clock().elapsed());
        let lines: Vec<&str> = render.lines().collect();
        if lines.len() != 1 || !lines[0].contains("carried") {
            return Err(format!(
                "the registry does not show one carried tunnel: {render:?}"
            ));
        }
        if !beacon
            .registry()
            .lock()
            .expect("the beacon registry is not poisoned")
            .snapshot()
            .is_empty()
        {
            return Err("the beacon holds a registration for an unregistered client".to_owned());
        }
        let upward: Vec<u8> = (0..4096u32)
            .map(|index| u8::try_from(index % 251).expect("a byte below 251"))
            .collect();
        let downward: Vec<u8> = (0..3072u32)
            .map(|index| u8::try_from((index * 7) % 253).expect("a byte below 253"))
            .collect();
        within(&sim, Duration::from_secs(60), async {
            first_send
                .write_all(&upward)
                .await
                .map_err(|error| format!("the first side wrote nothing: {error}"))?;
            second_send
                .write_all(&downward)
                .await
                .map_err(|error| format!("the second side wrote nothing: {error}"))?;
            first_send
                .finish()
                .map_err(|error| format!("the first side could not finish: {error}"))?;
            second_send
                .finish()
                .map_err(|error| format!("the second side could not finish: {error}"))?;
            let mut at_second = vec![0u8; upward.len()];
            second_recv
                .read_exact(&mut at_second)
                .await
                .map_err(|error| format!("the second side read nothing: {error}"))?;
            if at_second != upward {
                return Err(
                    "the bytes the first side wrote are not the bytes the second read".to_owned(),
                );
            }
            let mut at_first = vec![0u8; downward.len()];
            first_recv
                .read_exact(&mut at_first)
                .await
                .map_err(|error| format!("the first side read nothing: {error}"))?;
            if at_first != downward {
                return Err(
                    "the bytes the second side wrote are not the bytes the first read".to_owned(),
                );
            }
            Ok::<(), String>(())
        })
        .await??;
        Ok(())
    })
}

/// The beacon holds a request for `TUNNEL_CONSENT` and then refuses it as not asked.
pub(crate) fn tunnel_consent() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let first = sim.machine().map_err(io_error)?;
        let second = sim.machine().map_err(io_error)?;
        let first_session = session(&sim, &beacon, &first).await?;
        let started = sim.clock().elapsed();
        let answer = within(
            &sim,
            BUDGET,
            first_session.tunnel_within(second.fingerprint(), BUDGET),
        )
        .await?;
        let spent = sim.clock().elapsed() - started;
        match answer {
            Err(BeaconError::Refused(Refusal::TunnelNotAsked)) => {}
            other => {
                return Err(format!(
                    "a lone request was answered {other:?}, not that the peer was not asking"
                ));
            }
        }
        if spent < TUNNEL_CONSENT {
            return Err(format!(
                "a lone request was refused after {spent:?}, before the {TUNNEL_CONSENT:?} window"
            ));
        }
        if spent > TUNNEL_CONSENT + Duration::from_secs(2) {
            return Err(format!(
                "a lone request was held for {spent:?}, past the {TUNNEL_CONSENT:?} window"
            ));
        }
        let render = beacon
            .registry()
            .lock()
            .expect("the beacon registry is not poisoned")
            .render(sim.clock().elapsed());
        if render.contains("waiting") || render.contains("carried") {
            return Err(format!(
                "the beacon still holds a refused request: {render:?}"
            ));
        }
        // A signature for another peer is this machine's consent for nobody, so the beacon refuses
        // it before holding anything.
        let elsewhere = detached_identity().map_err(io_error)?;
        let raw = RawClient::connect(&first, &beacon).await?;
        let wrong = Request::Tunnel {
            to: second.fingerprint(),
            signature: mahbot_peers::internals::beacon::tunnel_signature(
                &first.identity,
                elsewhere.fingerprint(),
            ),
        };
        let frame = within(&sim, BUDGET, raw.send(&wrong.encode())).await??;
        match Response::decode(&frame).map_err(|error| error.to_string())? {
            Response::Refused(Refusal::TunnelSignature) => {}
            other => {
                return Err(format!(
                    "a request with another peer's signature was answered {other:?}"
                ));
            }
        }
        let render = beacon
            .registry()
            .lock()
            .expect("the beacon registry is not poisoned")
            .render(sim.clock().elapsed());
        if render.contains("waiting") || render.contains("carried") {
            return Err(format!(
                "a refused signature left something in the registry: {render:?}"
            ));
        }
        Ok(())
    })
}

pub(crate) fn tunnel_capacity() -> Result<(), String> {
    block_on(async {
        let observed: SocketAddr = "192.0.2.1:1".parse().expect("a valid address");
        let now = Duration::ZERO;
        let mut registry = Registry::new();
        let caller = detached_identity().map_err(io_error)?;
        let mut peers = Vec::new();
        for index in 0..MAX_CARRIED_PER_CALLER {
            let peer = detached_identity().map_err(io_error)?;
            let first = Request::Tunnel {
                to: caller.fingerprint(),
                signature: tunnel_signature(&peer, caller.fingerprint()),
            };
            match registry.handle(
                peer.public_key(),
                ConnectionId(u64::try_from(index).expect("a tunnel index fits a u64") * 2),
                observed,
                now,
                first,
            ) {
                Action::Wait { .. } => {}
                other => {
                    return Err(format!(
                        "the peer of tunnel {index} was answered {other:?}, not held"
                    ));
                }
            }
            let second = Request::Tunnel {
                to: peer.fingerprint(),
                signature: tunnel_signature(&caller, peer.fingerprint()),
            };
            match registry.handle(
                caller.public_key(),
                ConnectionId(u64::try_from(index).expect("a tunnel index fits a u64") * 2 + 1),
                observed,
                now,
                second,
            ) {
                Action::Pair { .. } => {}
                other => {
                    return Err(format!(
                        "the caller's tunnel {index} was answered {other:?}, not paired"
                    ));
                }
            }
            peers.push(peer);
        }
        let carried = registry.render(now).matches(" carried ").count();
        if carried != MAX_CARRIED_PER_CALLER {
            return Err(format!(
                "one caller carries {carried} tunnels, not its share of {MAX_CARRIED_PER_CALLER}"
            ));
        }
        let extra = detached_identity().map_err(io_error)?;
        let first = Request::Tunnel {
            to: caller.fingerprint(),
            signature: tunnel_signature(&extra, caller.fingerprint()),
        };
        match registry.handle(
            extra.public_key(),
            ConnectionId(10_000),
            observed,
            now,
            first,
        ) {
            Action::Wait { .. } => {}
            other => {
                return Err(format!(
                    "the extra request was answered {other:?}, not held"
                ));
            }
        }
        let second = Request::Tunnel {
            to: extra.fingerprint(),
            signature: tunnel_signature(&caller, extra.fingerprint()),
        };
        match registry.handle(
            caller.public_key(),
            ConnectionId(10_001),
            observed,
            now,
            second,
        ) {
            Action::Reply(Response::Refused(Refusal::TunnelFull)) => {}
            other => {
                return Err(format!(
                    "a request past the caller's share was answered {other:?}, not full"
                ));
            }
        }
        if registry.render(now).matches(" carried ").count() != MAX_CARRIED_PER_CALLER {
            return Err("the refusal changed the caller's carried tunnels".to_owned());
        }
        let other_caller = detached_identity().map_err(io_error)?;
        let other_peer = detached_identity().map_err(io_error)?;
        let first = Request::Tunnel {
            to: other_caller.fingerprint(),
            signature: tunnel_signature(&other_peer, other_caller.fingerprint()),
        };
        match registry.handle(
            other_peer.public_key(),
            ConnectionId(10_002),
            observed,
            now,
            first,
        ) {
            Action::Wait { .. } => {}
            other => {
                return Err(format!(
                    "another caller's peer was answered {other:?}, not held"
                ));
            }
        }
        let second = Request::Tunnel {
            to: other_peer.fingerprint(),
            signature: tunnel_signature(&other_caller, other_peer.fingerprint()),
        };
        match registry.handle(
            other_caller.public_key(),
            ConnectionId(10_003),
            observed,
            now,
            second,
        ) {
            Action::Pair { .. } => {}
            other => {
                return Err(format!("another caller was answered {other:?}, not paired"));
            }
        }
        let mut asking_first = Registry::new();
        let waiting = detached_identity().map_err(io_error)?;
        for index in 0..MAX_CARRIED_PER_CALLER {
            let peer = detached_identity().map_err(io_error)?;
            let first = Request::Tunnel {
                to: peer.fingerprint(),
                signature: tunnel_signature(&waiting, peer.fingerprint()),
            };
            match asking_first.handle(
                waiting.public_key(),
                ConnectionId(u64::try_from(index).expect("a tunnel index fits a u64") * 2),
                observed,
                now,
                first,
            ) {
                Action::Wait { .. } => {}
                other => {
                    return Err(format!(
                        "the identity that asked first was answered {other:?}, not held"
                    ));
                }
            }
            let second = Request::Tunnel {
                to: waiting.fingerprint(),
                signature: tunnel_signature(&peer, waiting.fingerprint()),
            };
            match asking_first.handle(
                peer.public_key(),
                ConnectionId(u64::try_from(index).expect("a tunnel index fits a u64") * 2 + 1),
                observed,
                now,
                second,
            ) {
                Action::Pair { .. } => {}
                other => {
                    return Err(format!(
                        "the peer of tunnel {index} was answered {other:?}, not paired"
                    ));
                }
            }
        }
        let extra = detached_identity().map_err(io_error)?;
        let first = Request::Tunnel {
            to: extra.fingerprint(),
            signature: tunnel_signature(&waiting, extra.fingerprint()),
        };
        match asking_first.handle(
            waiting.public_key(),
            ConnectionId(11_000),
            observed,
            now,
            first,
        ) {
            Action::Wait { .. } => {}
            other => {
                return Err(format!(
                    "the identity that asked first past its share was answered {other:?}, not held"
                ));
            }
        }
        let second = Request::Tunnel {
            to: waiting.fingerprint(),
            signature: tunnel_signature(&extra, waiting.fingerprint()),
        };
        match asking_first.handle(
            extra.public_key(),
            ConnectionId(11_001),
            observed,
            now,
            second,
        ) {
            Action::Reply(Response::Refused(Refusal::TunnelFull)) => {}
            other => {
                return Err(format!(
                    "the peer of an identity that asked first past its share was answered \
                     {other:?}, not full"
                ));
            }
        }
        if asking_first.render(now).matches(" carried ").count() != MAX_CARRIED_PER_CALLER
            || asking_first.render(now).matches(" waiting ").count() != 1
        {
            return Err(format!(
                "the refusal past the share of the identity that asked first left {} carried and \
                 {} waiting",
                asking_first.render(now).matches(" carried ").count(),
                asking_first.render(now).matches(" waiting ").count()
            ));
        }
        // The honest residual: the share is of identities, not machines; a party that mints enough
        // keys can take every place.
        let mut party = Vec::new();
        for _ in 0..8 {
            party.push(detached_identity().map_err(io_error)?);
        }
        let mut shared = Vec::new();
        for _ in 0..MAX_CARRIED_PER_CALLER {
            shared.push(detached_identity().map_err(io_error)?);
        }
        let mut connection = 20_000;
        let mut index = 0usize;
        while registry.render(now).matches(" carried ").count() < MAX_TUNNELS {
            let holder = &party[index / shared.len()];
            let peer = &shared[index % shared.len()];
            let first = Request::Tunnel {
                to: holder.fingerprint(),
                signature: tunnel_signature(peer, holder.fingerprint()),
            };
            match registry.handle(
                peer.public_key(),
                ConnectionId(connection),
                observed,
                now,
                first,
            ) {
                Action::Wait { .. } => {}
                other => {
                    return Err(format!("a party's peer was answered {other:?}, not held"));
                }
            }
            let second = Request::Tunnel {
                to: peer.fingerprint(),
                signature: tunnel_signature(holder, peer.fingerprint()),
            };
            match registry.handle(
                holder.public_key(),
                ConnectionId(connection + 1),
                observed,
                now,
                second,
            ) {
                Action::Pair { .. } => {}
                other => {
                    return Err(format!(
                        "a party identity was answered {other:?}, not paired"
                    ));
                }
            }
            connection += 2;
            index += 1;
        }
        if registry.render(now).matches(" carried ").count() != MAX_TUNNELS {
            return Err(format!(
                "the party filled the beacon to {} tunnels, not {MAX_TUNNELS}",
                registry.render(now).matches(" carried ").count()
            ));
        }
        let fresh = detached_identity().map_err(io_error)?;
        let other = detached_identity().map_err(io_error)?;
        let first = Request::Tunnel {
            to: fresh.fingerprint(),
            signature: tunnel_signature(&other, fresh.fingerprint()),
        };
        match registry.handle(
            other.public_key(),
            ConnectionId(30_000),
            observed,
            now,
            first,
        ) {
            Action::Wait { .. } => {}
            other => return Err(format!("a full beacon answered {other:?}, not held")),
        }
        let second = Request::Tunnel {
            to: other.fingerprint(),
            signature: tunnel_signature(&fresh, other.fingerprint()),
        };
        match registry.handle(
            fresh.public_key(),
            ConnectionId(30_001),
            observed,
            now,
            second,
        ) {
            Action::Reply(Response::Refused(Refusal::TunnelFull)) => {}
            other => {
                return Err(format!(
                    "a pair past every carried place was answered {other:?}, not full"
                ));
            }
        }
        Ok(())
    })
}

/// A pair already carried is that fact and not a shortage of places: "full" would send a person
/// to look at capacity.
pub(crate) fn tunnel_carried() -> Result<(), String> {
    block_on(async {
        let first = detached_identity().map_err(io_error)?;
        let second = detached_identity().map_err(io_error)?;
        let observed: SocketAddr = "192.0.2.1:1".parse().expect("a valid address");
        let now = Duration::ZERO;
        let mut registry = Registry::new();
        let request = |me: &Identity, to: PeerId| Request::Tunnel {
            to,
            signature: tunnel_signature(me, to),
        };
        match registry.handle(
            first.public_key(),
            ConnectionId(1),
            observed,
            now,
            request(&first, second.fingerprint()),
        ) {
            Action::Wait { .. } => {}
            other => {
                return Err(format!(
                    "the first request for a peer was answered {other:?}, not held"
                ));
            }
        }
        match registry.handle(
            second.public_key(),
            ConnectionId(2),
            observed,
            now,
            request(&second, first.fingerprint()),
        ) {
            Action::Pair { .. } => {}
            other => {
                return Err(format!(
                    "the peer asking second was answered {other:?}, not paired"
                ));
            }
        }
        for (me, to, id) in [
            (&first, second.fingerprint(), ConnectionId(3)),
            (&second, first.fingerprint(), ConnectionId(4)),
        ] {
            match registry.handle(me.public_key(), id, observed, now, request(me, to)) {
                Action::Reply(Response::Refused(Refusal::TunnelCarried)) => {}
                other => {
                    return Err(format!(
                        "a second request for a carried pair was answered {other:?}, not that the \
                         pair is already carried"
                    ));
                }
            }
        }
        let render = registry.render(now);
        if render.matches(" carried ").count() != 1 {
            return Err(format!(
                "the registry carries {} tunnels for one pair: {render:?}",
                render.matches(" carried ").count()
            ));
        }
        let key = tunnel_key(first.fingerprint(), second.fingerprint());
        registry.tunnel_ended(
            key,
            Carried {
                first: ConnectionId(2),
                second: ConnectionId(1),
            },
        );
        if registry.render(now).matches(" carried ").count() != 1 {
            return Err("a pair the registry never carried freed its place".to_owned());
        }
        registry.tunnel_ended(
            key,
            Carried {
                first: ConnectionId(1),
                second: ConnectionId(2),
            },
        );
        match registry.handle(
            first.public_key(),
            ConnectionId(5),
            observed,
            now,
            request(&first, second.fingerprint()),
        ) {
            Action::Wait { .. } => {}
            other => {
                return Err(format!(
                    "a request for a pair whose tunnel ended was answered {other:?}, not held"
                ));
            }
        }
        Ok(())
    })
}

pub(crate) fn tunnel_abandoned() -> Result<(), String> {
    block_on(async {
        let first = detached_identity().map_err(io_error)?;
        let second = detached_identity().map_err(io_error)?;
        let observed: SocketAddr = "192.0.2.1:1".parse().expect("a valid address");
        let now = Duration::ZERO;
        let mut registry = Registry::new();
        let request = |me: &Identity, to: PeerId| Request::Tunnel {
            to,
            signature: tunnel_signature(me, to),
        };
        match registry.handle(
            first.public_key(),
            ConnectionId(1),
            observed,
            now,
            request(&first, second.fingerprint()),
        ) {
            Action::Wait { .. } => {}
            other => {
                return Err(format!(
                    "the first request for a peer was answered {other:?}, not held"
                ));
            }
        }
        registry.disconnect(ConnectionId(1));
        match registry.handle(
            second.public_key(),
            ConnectionId(2),
            observed,
            now,
            request(&second, first.fingerprint()),
        ) {
            Action::Wait { .. } => {}
            other => {
                return Err(format!(
                    "a peer asking after the other side went away was answered {other:?}, not held"
                ));
            }
        }
        let render = registry.render(now);
        if render.contains(" carried ") {
            return Err(format!(
                "a request whose machine went away was paired: {render:?}"
            ));
        }
        match registry.handle(
            first.public_key(),
            ConnectionId(3),
            observed,
            now,
            request(&first, second.fingerprint()),
        ) {
            Action::Pair { .. } => {}
            other => {
                return Err(format!(
                    "a machine asking again after it went away was answered {other:?}, not paired"
                ));
            }
        }
        Ok(())
    })
}

/// The beacon copies no faster than its rate, and resets a direction past its quota with
/// `TUNNEL_LIMIT_CODE`.
pub(crate) fn tunnel_limits() -> Result<(), String> {
    block_on(async {
        // Pacing: 1024 bytes a second, so four kilobytes take four seconds of virtual time.
        let sim = Sim::new().map_err(io_error)?;
        let paced = TestBeacon::start_with_tunnel(&sim, 1024, 1024 * 1024).map_err(io_error)?;
        let first = sim.machine().map_err(io_error)?;
        let second = sim.machine().map_err(io_error)?;
        let first_session = session(&sim, &paced, &first).await?;
        let second_session = session(&sim, &paced, &second).await?;
        let (first_tunnel, second_tunnel) = within(&sim, BUDGET, async {
            tokio::join!(
                first_session.tunnel_within(second.fingerprint(), BUDGET),
                second_session.tunnel_within(first.fingerprint(), BUDGET),
            )
        })
        .await?;
        let first_tunnel = first_tunnel
            .map_err(|error| error.to_string())?
            .ok_or("the beacon was silent within the tunnel budget")?;
        let second_tunnel = second_tunnel
            .map_err(|error| error.to_string())?
            .ok_or("the beacon was silent within the tunnel budget")?;
        let (mut first_send, _first_recv, _) = first_tunnel.into_parts();
        let (_second_send, mut second_recv, _) = second_tunnel.into_parts();
        let bytes = vec![0x5au8; 4096];
        let started = sim.clock().elapsed();
        within(&sim, Duration::from_secs(60), async {
            first_send
                .write_all(&bytes)
                .await
                .map_err(|error| format!("the paced side wrote nothing: {error}"))?;
            first_send
                .finish()
                .map_err(|error| format!("the paced side could not finish: {error}"))?;
            let mut got = vec![0u8; bytes.len()];
            second_recv
                .read_exact(&mut got)
                .await
                .map_err(|error| format!("the paced side read nothing: {error}"))?;
            Ok::<(), String>(())
        })
        .await??;
        let spent = sim.clock().elapsed() - started;
        if spent < Duration::from_secs(3) {
            return Err(format!(
                "four kilobytes at 1024 bytes a second took only {spent:?}"
            ));
        }
        let bounded = TestBeacon::start_with_tunnel(&sim, 1024 * 1024, 2048).map_err(io_error)?;
        let third = sim.machine().map_err(io_error)?;
        let fourth = sim.machine().map_err(io_error)?;
        let third_session = session(&sim, &bounded, &third).await?;
        let fourth_session = session(&sim, &bounded, &fourth).await?;
        let (third_tunnel, fourth_tunnel) = within(&sim, BUDGET, async {
            tokio::join!(
                third_session.tunnel_within(fourth.fingerprint(), BUDGET),
                fourth_session.tunnel_within(third.fingerprint(), BUDGET),
            )
        })
        .await?;
        let third_tunnel = third_tunnel
            .map_err(|error| error.to_string())?
            .ok_or("the beacon was silent within the tunnel budget")?;
        let fourth_tunnel = fourth_tunnel
            .map_err(|error| error.to_string())?
            .ok_or("the beacon was silent within the tunnel budget")?;
        let (mut third_send, _third_recv, _) = third_tunnel.into_parts();
        let (_fourth_send, mut fourth_recv, _) = fourth_tunnel.into_parts();
        let over = vec![0xa5u8; 8192];
        let ended = within(&sim, Duration::from_secs(60), async {
            third_send
                .write_all(&over)
                .await
                .map_err(|error| format!("the bounded side wrote nothing: {error}"))?;
            third_send
                .finish()
                .map_err(|error| format!("the bounded side could not finish: {error}"))?;
            let mut got = vec![0u8; over.len()];
            Ok::<_, String>(fourth_recv.read_exact(&mut got).await)
        })
        .await??;
        match ended {
            Err(quinn::ReadExactError::ReadError(quinn::ReadError::Reset(code)))
                if code.into_inner() == u64::from(TUNNEL_LIMIT_CODE) =>
            {
                Ok(())
            }
            other => Err(format!(
                "a direction past its quota was answered {other:?}, not a reset with the limit's \
                 code {TUNNEL_LIMIT_CODE}"
            )),
        }
    })
}

pub(crate) fn tunnel_nothing_stored() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let first = sim.machine().map_err(io_error)?;
        let second = sim.machine().map_err(io_error)?;
        let first_session = session(&sim, &beacon, &first).await?;
        let second_session = session(&sim, &beacon, &second).await?;
        let (first_tunnel, second_tunnel) = within(&sim, BUDGET, async {
            tokio::join!(
                first_session.tunnel_within(second.fingerprint(), BUDGET),
                second_session.tunnel_within(first.fingerprint(), BUDGET),
            )
        })
        .await?;
        let first_tunnel = first_tunnel
            .map_err(|error| error.to_string())?
            .ok_or("the beacon was silent within the tunnel budget")?;
        let second_tunnel = second_tunnel
            .map_err(|error| error.to_string())?
            .ok_or("the beacon was silent within the tunnel budget")?;
        if !beacon
            .registry()
            .lock()
            .expect("the beacon registry is not poisoned")
            .render(sim.clock().elapsed())
            .contains("carried")
        {
            return Err("the beacon did not record the tunnel it carries".to_owned());
        }
        drop(first_tunnel);
        drop(second_tunnel);
        let registry = beacon.registry();
        within(&sim, BUDGET, async {
            loop {
                let empty = {
                    let registry = registry
                        .lock()
                        .expect("the beacon registry is not poisoned");
                    !registry.render(sim.clock().elapsed()).contains("tunnel")
                };
                if empty {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        let registry = registry
            .lock()
            .expect("the beacon registry is not poisoned");
        if !registry.is_empty() {
            return Err("the beacon holds something after its one tunnel ended".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn wire_tunnel() -> Result<(), String> {
    if PROTOCOL_VERSION != 1 {
        return Err(format!(
            "the protocol speaks version {PROTOCOL_VERSION}, not 1"
        ));
    }
    let machine = detached_identity().map_err(io_error)?;
    let request = Request::Tunnel {
        to: machine.fingerprint(),
        signature: [7u8; SIGNATURE_LEN],
    };
    let frame = Frame::parse(&request.encode()).map_err(|error| error.to_string())?;
    if frame.version() != PROTOCOL_VERSION {
        return Err(format!(
            "a tunnel request travelled under version {}, not {PROTOCOL_VERSION}",
            frame.version()
        ));
    }
    let decoded = Request::decode(&frame).map_err(|error| error.to_string())?;
    if decoded != request {
        return Err("the tunnel request did not round-trip".to_owned());
    }
    let answer = Response::Tunneled;
    let frame = Frame::parse(&answer.encode()).map_err(|error| error.to_string())?;
    let decoded = Response::decode(&frame).map_err(|error| error.to_string())?;
    if decoded != answer {
        return Err(format!("the tunnel answer round-tripped as {decoded:?}"));
    }
    for refusal in [
        Refusal::TunnelNotAsked,
        Refusal::TunnelFull,
        Refusal::TunnelCarried,
        Refusal::TunnelSignature,
    ] {
        let answer = Response::Refused(refusal);
        let frame = Frame::parse(&answer.encode()).map_err(|error| error.to_string())?;
        let decoded = Response::decode(&frame).map_err(|error| error.to_string())?;
        if decoded != answer {
            return Err(format!(
                "the refusal {refusal:?} round-tripped as {decoded:?}"
            ));
        }
    }
    Ok(())
}

async fn session(sim: &Sim, beacon: &TestBeacon, machine: &Machine) -> Result<Session, String> {
    within(sim, BUDGET, beacon.client(machine)?.connect())
        .await?
        .map_err(|error| error.to_string())
}

async fn register(sim: &Sim, session: &Session) -> Result<Duration, String> {
    within(sim, BUDGET, session.register())
        .await?
        .map_err(|error| error.to_string())
}

async fn lookup(
    sim: &Sim,
    session: &Session,
    id: &PeerId,
) -> Result<Option<std::net::SocketAddr>, String> {
    within(sim, BUDGET, session.lookup(id))
        .await?
        .map_err(|error| error.to_string())
}

async fn introduce(
    sim: &Sim,
    session: &Session,
    to: PeerId,
    payload: &[u8],
) -> Result<(), BeaconError> {
    match within(sim, BUDGET, session.introduce(to, payload)).await {
        Ok(result) => result,
        Err(_) => Err(BeaconError::Transport(
            "no answer within the budget".to_owned(),
        )),
    }
}

async fn next_introduction(sim: &Sim, session: &Session) -> Result<Introduction, String> {
    match within(sim, BUDGET, session.next_introduction_within(BUDGET)).await? {
        Ok(Some(introduction)) => Ok(introduction),
        Ok(None) => Err("the beacon was silent within the budget".to_owned()),
        Err(error) => Err(error.to_string()),
    }
}

fn push(
    public: &PublicKey,
    to: PeerId,
    signature: &[u8; SIGNATURE_LEN],
    payload: Vec<u8>,
) -> Vec<u8> {
    Push::Introduction {
        public: public.clone(),
        to,
        signature: *signature,
        payload,
    }
    .encode()
}

async fn pushed(
    sim: &Sim,
    rogue: &RogueBeacon,
    machine: &Machine,
    key: mahbot_peers::identity::Fingerprint,
) -> Result<Result<Introduction, BeaconError>, String> {
    let client = Beacon::new(
        machine.endpoint().map_err(|error| error.to_string())?,
        sim.clock().runtime(),
        rogue.address(),
        key,
        machine.identity.clone(),
    );
    let session = within(sim, BUDGET, client.connect())
        .await?
        .map_err(|error| error.to_string())?;
    match within(sim, BUDGET, session.next_introduction_within(BUDGET)).await? {
        Ok(Some(introduction)) => Ok(Ok(introduction)),
        Ok(None) => Err("the rogue beacon pushed no introduction within the budget".to_owned()),
        Err(error) => Ok(Err(error)),
    }
}

async fn expect_refusal(raw: &RawClient, bytes: &[u8], expected: Refusal) -> Result<(), String> {
    match refused(raw, bytes).await? {
        refusal if refusal == expected => Ok(()),
        other => Err(format!(
            "the beacon refused the frame as {other:?}, not {expected:?}"
        )),
    }
}

async fn refused(raw: &RawClient, bytes: &[u8]) -> Result<Refusal, String> {
    let frame = raw.send(bytes).await?;
    if frame.version() != PROTOCOL_VERSION {
        return Err(format!(
            "the refusal came under version {}, not {PROTOCOL_VERSION}",
            frame.version()
        ));
    }
    match Response::decode(&frame).map_err(|error| error.to_string())? {
        Response::Refused(refusal) => Ok(refusal),
        other => Err(format!("the beacon answered {other:?} instead of refusing")),
    }
}

/// An unauthenticated caller gets nothing: a client that presents no key is refused.
#[derive(Debug)]
struct NoCertificate;

impl ResolvesClientCert for NoCertificate {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        None
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }

    fn has_certs(&self) -> bool {
        false
    }
}

/// A caller's introductions are limited to a stated burst, and another caller is unaffected.
pub(crate) fn the_beacon_limits_one_sender_to_a_stated_rate() -> Result<(), String> {
    let sender = detached_identity().map_err(io_error)?;
    let other = detached_identity().map_err(io_error)?;
    let recipient = detached_identity().map_err(io_error)?;
    let mut registry = Registry::new();
    registry.serve(1024);
    let now = Duration::ZERO;
    let observed = SocketAddr::from(([11, 0, 0, 1], 41000));
    let registered = registry.handle(
        recipient.public_key(),
        ConnectionId(1),
        observed,
        now,
        Request::Register,
    );
    if !matches!(registered, Action::Reply(Response::Registered { .. })) {
        return Err(format!("the recipient did not register: {registered:?}"));
    }
    let payload = vec![1u8, 2, 3];
    let introduce = |signature| Request::Introduce {
        to: recipient.fingerprint(),
        signature,
        payload: payload.clone(),
    };
    let mut delivered = 0usize;
    let mut refused = 0usize;
    for _ in 0..=INTRODUCE_BURST {
        match registry.handle(
            sender.public_key(),
            ConnectionId(2),
            SocketAddr::from(([11, 0, 0, 2], 41001)),
            now,
            introduce([0u8; SIGNATURE_LEN]),
        ) {
            Action::Deliver { .. } => delivered += 1,
            Action::Reply(Response::UnknownPeer(to)) if to == recipient.fingerprint() => {
                refused += 1;
            }
            other => return Err(format!("an introduction past the burst answered {other:?}")),
        }
    }
    if delivered != INTRODUCE_BURST as usize || refused != 1 {
        return Err(format!(
            "one sender got {delivered} introductions delivered and {refused} refused, not \
             {INTRODUCE_BURST} and one"
        ));
    }
    match registry.handle(
        other.public_key(),
        ConnectionId(3),
        SocketAddr::from(([11, 0, 0, 3], 41002)),
        now,
        introduce([0u8; SIGNATURE_LEN]),
    ) {
        Action::Deliver { .. } => {}
        answer => {
            return Err(format!(
                "another sender was refused by the burst: {answer:?}"
            ));
        }
    }
    Ok(())
}

/// A beacon that answers fast and closes at once cannot drive registration refreshes faster than
/// the stated floor.
pub(crate) fn the_beacon_cannot_drive_refresh_faster_than_the_floor() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let requests = Arc::new(AtomicUsize::new(0));
        let reply = Response::Registered {
            lifetime: Duration::ZERO,
        }
        .encode();
        let rogue = RogueBeacon::start(
            &sim,
            beacon.identity(),
            Rogue::ReplyAndClose {
                bytes: reply,
                requests: Arc::clone(&requests),
            },
        )
        .map_err(|error| error.to_string())?;
        let client = Beacon::new(
            machine.endpoint().map_err(|error| error.to_string())?,
            sim.clock().runtime(),
            rogue.address(),
            beacon.key(),
            machine.identity.clone(),
        );
        let presence = mahbot_peers::internals::peer::presence::open(client, machine.records());
        within(&sim, Duration::from_secs(2), async {
            loop {
                if requests.load(Ordering::SeqCst) > 0 {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        sim.clock().advance(Duration::from_secs(5)).await;
        let count = requests.load(Ordering::SeqCst);
        drop(presence);
        if count == 0 || count > 7 {
            return Err(format!(
                "a fast-closing beacon drove {count} registrations in five seconds"
            ));
        }
        Ok(())
    })
}

/// The presence reader takes a burst of introductions and then waits its stated floor between
/// reads, so a beacon pushing without pause cannot make it run faster.
pub(crate) fn the_reader_cannot_be_pushed_faster_than_its_floor() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let recipient = sim.machine().map_err(io_error)?;
        let store = recipient.records();
        let senders = READ_BURST as usize + 1;
        let mut machines = Vec::new();
        let mut pushes = Vec::new();
        for _ in 0..senders {
            let sender = sim.machine().map_err(io_error)?;
            store
                .record_pairing(sender.identity.public_key(), NOW)
                .map_err(|error| error.to_string())?;
            let payload =
                coordination_payload(&[sender.addr()]).ok_or("a candidate did not encode")?;
            let introduction = signed_introduction(&sender, &recipient, payload)?;
            let push = Push::Introduction {
                public: introduction.public_key().clone(),
                to: introduction.to(),
                signature: *introduction.signature(),
                payload: introduction.payload().to_vec(),
            };
            pushes.push(push.encode());
            machines.push(sender);
        }
        let reply = Response::Registered {
            lifetime: Duration::from_secs(120),
        }
        .encode();
        let rogue = RogueBeacon::start(
            &sim,
            beacon.identity(),
            Rogue::PushAfterRegister { reply, pushes },
        )
        .map_err(|error| error.to_string())?;
        let client = Beacon::new(
            recipient.endpoint().map_err(|error| error.to_string())?,
            sim.clock().runtime(),
            rogue.address(),
            beacon.key(),
            recipient.identity.clone(),
        );
        let presence = mahbot_peers::internals::peer::presence::open(client, store);
        let held = |presence: &mahbot_peers::internals::peer::Presence| -> Vec<bool> {
            machines
                .iter()
                .map(|sender| coordination_generation(presence, &sender.fingerprint()).is_some())
                .collect()
        };
        // The reader's burst is spent inside one floor, so wait for it without letting the clock
        // reach the floor; the condition is observable, not a fixed number of yields.
        let ready = sim
            .clock()
            .advance_until(
                PUSH_FLOOR - Duration::from_millis(1),
                Duration::from_millis(1),
                || held(&presence).iter().filter(|held| **held).count() == READ_BURST as usize,
            )
            .await;
        let before = held(&presence);
        let burst = before.iter().filter(|held| **held).count();
        if !ready || burst != READ_BURST as usize {
            return Err(format!(
                "the reader took {burst} introductions before its floor, not {READ_BURST}"
            ));
        }
        sim.clock().advance(PUSH_FLOOR).await;
        let after_floor = sim
            .clock()
            .advance_until(PUSH_FLOOR, Duration::from_millis(1), || {
                held(&presence) != before
            })
            .await;
        let after = held(&presence);
        drop(presence);
        if !after_floor || after == before {
            return Err("the reader took no introduction after one floor".to_owned());
        }
        Ok(())
    })
}

/// The beacon endpoint sheds a flood past one source's handshake burst and still admits another
/// source.
pub(crate) fn the_beacon_endpoint_sheds_a_handshake_flood() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let source = sim.machine().map_err(io_error)?;
        let other = sim.machine().map_err(io_error)?;
        let mut kept = Vec::new();
        for attempt in 0..=HANDSHAKE_SOURCE_BURST {
            let connecting = RawClient::start(&source, &beacon)?;
            let answer = within(&sim, BUDGET, connecting).await?;
            if attempt < HANDSHAKE_SOURCE_BURST {
                let connection = answer.map_err(|error| {
                    format!("handshake {attempt} of the beacon burst was refused: {error}")
                })?;
                kept.push(connection);
            } else if answer.is_ok() {
                return Err("the beacon admitted a handshake past one source's burst".to_owned());
            }
        }
        let connecting = RawClient::start(&other, &beacon)?;
        let connection = within(&sim, BUDGET, connecting)
            .await?
            .map_err(|error| format!("another source was starved by the beacon flood: {error}"))?;
        drop(kept);
        drop(connection);
        Ok(())
    })
}

/// The beacon endpoint refuses a handshake past its in-flight cap even after the rate has refilled.
pub(crate) fn the_beacon_endpoint_holds_the_in_flight_cap() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let source = sim.machine().map_err(io_error)?;
        let beacon_addr = beacon.address();
        sim.link().record_trace(true);
        let mut sources = Vec::new();
        let mut endpoints = Vec::new();
        for _ in 0..ACCEPT_IN_FLIGHT {
            let socket = sim.link().attach_next();
            let addr = socket.addr();
            sources.push(addr);
            sim.link().blocks(beacon_addr, addr);
            let endpoint = net::endpoint(
                &Transport::default(),
                Arc::clone(&socket) as Arc<dyn quinn::AsyncUdpSocket>,
                sim.clock().runtime(),
                &source.identity,
                Arc::new(TrustSet::default()),
            )
            .map_err(|error| error.to_string())?;
            endpoints.push(endpoint);
        }
        let mut attempts = Vec::new();
        for endpoint in endpoints {
            let config =
                mahbot_peers::internals::beacon::client_config(&source.identity, beacon.key())
                    .map_err(|error| error.to_string())?;
            attempts.push(tokio::spawn(async move {
                endpoint
                    .connect_with(
                        config,
                        beacon_addr,
                        mahbot_peers::internals::beacon::SERVER_NAME,
                    )
                    .map_err(|error| error.to_string())?
                    .await
                    .map_err(|error| error.to_string())
            }));
        }
        // Each distinct source has one blocked handshake; the beacon's response to every source is
        // observable on the link and proves that its in-flight place was taken.
        let reached = sim
            .clock()
            .advance_until(Duration::from_secs(1), Duration::from_millis(1), || {
                let trace = sim.link().trace();
                sources.iter().all(|source| {
                    trace
                        .iter()
                        .any(|event| event.from == beacon_addr && event.to == *source)
                })
            })
            .await;
        if !reached {
            for attempt in attempts {
                attempt.abort();
            }
            return Err(
                "not every unauthenticated handshake reached the beacon's in-flight cap".to_owned(),
            );
        }
        // The global bucket has refilled by now and the last source has a fresh per-source burst,
        // so only the in-flight cap can refuse it.
        sim.clock().advance(Duration::from_secs(1)).await;
        let last = sim.machine().map_err(io_error)?;
        let connecting = RawClient::start(&last, &beacon)?;
        let answer = within(&sim, BUDGET, connecting).await?;
        for attempt in attempts {
            attempt.abort();
        }
        if answer.is_ok() {
            return Err("the beacon admitted a handshake past its in-flight cap".to_owned());
        }
        Ok(())
    })
}
