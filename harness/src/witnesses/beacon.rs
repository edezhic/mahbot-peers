//! Beacon cases: the real server and the real client over the simulated link.
//!
//! Every case here is one acceptance criterion of the beacon: two clients find
//! each other, the address answer follows the peer path, a restart forgets
//! everything, registration is bound to the caller's key, an introduction is
//! signed and delivered live only, the message set is closed, the version is
//! explicit, and an impostor without the pinned key gets no answer. The tunnel's
//! own cases are here too: two clients pair, the consent window and the signature
//! are enforced, no machine pairs with itself, the capacity, the pending requests
//! and the rate and quota are bounded, the wire types round-trip, and a tunnel
//! that ends leaves nothing behind.

use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use mahbot_beacon::core::{
    Action, Carried, ConnectionId, MAX_CARRIED_PER_CALLER, MAX_TUNNELS, REGISTRATION_TTL, Registry,
    TUNNEL_CONSENT, tunnel_key,
};
use mahbot_beacon::server::SHUTDOWN_BOUND;
use mahbot_peers::identity::{Identity, PeerId};
use mahbot_peers::internals::beacon::{
    Beacon, BeaconError, Frame, Introduction, MAX_FRAME_BYTES, PROTOCOL_VERSION, Push, Refusal,
    Request, Response, Session, TUNNEL_LIMIT_CODE, tunnel_signature,
};
use mahbot_peers::internals::identity::{PublicKey, SIGNATURE_LEN};
use rustls::SignatureScheme;
use rustls::client::ResolvesClientCert;
use rustls::sign::CertifiedKey;

use crate::beacon::{TestBeacon, client_config};
use crate::clock::block_on;
use crate::machine::Machine;
use crate::raw::{RawClient, Rogue, RogueBeacon};
use crate::root::detached_identity;
use crate::sim::{Sim, within};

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

/// A beacon told to stop finishes with its connections before its run answers: with a live
/// connection holding the endpoint open, the run reports the transport drained, within the
/// beacon's shutdown bound. The report is the library's own — the endpoint exposes nothing else
/// to observe the wait by — and what a client makes of the close is
/// `a_stop_is_learned_at_once_and_rearms_after_the_return`'s.
pub(crate) fn an_orderly_stop_reports_the_drain() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        // A live session holds a connection on the endpoint, so the drain has something to wait
        // for.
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

        // The attacker registers itself. There is no id in the frame, so it can
        // only ever register the key the handshake proved.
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

        // A frame that asserts an address is not believed: the set has no such
        // field, so the frame is refused and nothing is recorded.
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

        // The beacon's whole memory is the two registrations.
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

        // A compromised beacon holds the beacon's key, so it passes the pin, and
        // still cannot speak for a machine: an altered payload is refused, and the
        // code never passes through the beacon, so an alteration cannot influence
        // what the two humans compare.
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

        // Every byte value, so a relay that rewrites, normalises or truncates
        // anything is visible.
        let payload: Vec<u8> = (0..=255u8).cycle().take(1024).collect();
        introduce(&sim, &sender_session, recipient.fingerprint(), &payload)
            .await
            .map_err(|error| error.to_string())?;
        let introduction = next_introduction(&sim, &recipient_session).await?;
        if introduction.payload() != payload.as_slice() {
            return Err("the payload did not arrive byte for byte".to_owned());
        }

        // The beacon's whole memory is the two registrations: no payload, no
        // queue, nothing about the message it just carried. The rendering names
        // every field the registry holds, and the renderer's own destructuring
        // stops compiling if a field is added, so a payload field cannot be added
        // silently.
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

        // A response and a push sent as a request are unknown in that direction.
        let response_kind = Frame::new(PROTOCOL_VERSION, 0x81, Vec::new()).encode();
        expect_refusal(&raw, &response_kind, Refusal::UnknownMessage).await?;
        let push_kind = Frame::new(PROTOCOL_VERSION, 0xC1, Vec::new()).encode();
        expect_refusal(&raw, &push_kind, Refusal::UnknownMessage).await?;

        // A body that is not the length its kind implies.
        let wrong_length = Frame::new(PROTOCOL_VERSION, 0x02, vec![0; 33]).encode();
        expect_refusal(&raw, &wrong_length, Refusal::Malformed).await?;

        // A second frame on the same stream: the set is closed per stream.
        let mut trailing = Request::Register.encode();
        trailing.push(0);
        expect_refusal(&raw, &trailing, Refusal::Malformed).await?;

        // A frame that announces more than the protocol reads, refused before its
        // body is buffered: only the header is sent.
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

        // The server answers under its own version and names the mismatch. The frame is written
        // under the next version, which is one this build does not speak.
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

        // The client names both versions instead of misreading a body.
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

        // The address is the impostor's; the pinned key is the real beacon's.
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
        // And the client never reached either service: nothing was registered.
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

        // A client that pins the beacon's key but presents no key of its own.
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
    // A link-local address is meaningless without its scope, so the codec must
    // carry both extra fields rather than decode a different address than it was
    // given.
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

/// Two clients ask the beacon for each other at once: both are answered `Tunneled`, what one
/// writes arrives at the other byte for byte in both directions, and the beacon's registry shows
/// one carried tunnel and no byte of what it carried.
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
        // The beacon's whole memory names the pair and the connection it is carried on; the bytes
        // it copied are nowhere in it, because there is no field to hold them. It is read while
        // the tunnel is live, before either side ends its stream.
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

/// One side asks alone: the beacon holds the request for [`TUNNEL_CONSENT`] and then refuses it
/// as not asked, and a request whose signature is for another peer is refused as a signature
/// failure before anything is held.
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
        // A signature for another peer is this machine's consent for nobody: the beacon refuses
        // it before holding anything. The signature is real — it is `first`'s own — so only the
        // transcript it covers, which names a third machine, can be what the beacon rejects.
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

/// With [`MAX_TUNNELS`] tunnels carried, a further pair whose two sides both ask is refused as
/// full, and the refusal leaves the carried tunnels and the pending request exactly as they were.
pub(crate) fn tunnel_capacity() -> Result<(), String> {
    block_on(async {
        let observed: SocketAddr = "192.0.2.1:1".parse().expect("a valid address");
        let now = Duration::ZERO;
        let mut registry = Registry::new();
        // One identity may be a side of only its share of the carried places, whichever side it
        // asks from. Here it is the second asker, so the share is charged to it: its sixteenth
        // pair is carried, its seventeenth is answered as the beacon having no room. The case
        // below asks first for the same number and is charged the same way.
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
        // The request past the caller's share is answered as the beacon having no room, and the
        // peer that asked first is still waiting for a tunnel it will not get.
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
        // Another caller still gets a place: the share is one identity's, not the beacon's.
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
        // The share is charged to both sides: an identity that asks *first* is a side of every
        // place it is paired into just the same, so asking first is not a way around it.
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
        // The identity that asked first is at its share of carried places. Its next request is
        // still held — waiting is not carrying — and the peer that answers it is refused, which
        // is the clause that charges the first asker: the peer's own share is untouched.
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
        // The honest residual: the share is of identities, not of machines. A party that mints
        // enough keys can still take every carried place — eight identities, each taking its
        // share, fill the rest of the beacon — which is why the share is not a defence against a
        // party and only against one machine with the one key it has.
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
        // Every place is taken: a fresh pair is refused as full, and nothing it asked is carried.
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

/// A pair the beacon already carries is answered as that fact and not as a shortage of places: a
/// second request for the same pair has nothing to pair with while the pair's own tunnel is live,
/// and calling it "full" would send a person to look at the beacon's capacity. A tunnel that ends
/// frees the place, so the same pair is held again rather than answered as carried for ever.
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
        // The pair has its tunnel: a second request for it, from either side and in either
        // direction, is that fact and not the beacon's capacity.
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
        // The removal is exact: a pair the registry never carried — the same two ids the other
        // way round — leaves the place taken, so a task whose tunnel ended late cannot free a
        // newer one's.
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
        // The pair's own record of itself frees it, and the same pair is held again.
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

/// A request whose machine has gone is dropped with its connection, so a peer that asks afterwards
/// is held rather than paired with streams nobody will read, and the place it left is usable again.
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
        // The machine that asked goes away without its peer ever asking: the connection closing is
        // what takes the request with it.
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
        // The place is not spent: the machine that came back asks, and the peer that is still
        // asking pairs with it.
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

/// A tunnel is paced and bounded: the beacon copies no faster than its rate, and a direction that
/// passes its quota is reset with [`TUNNEL_LIMIT_CODE`] so the pair can name the limit.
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
        // The limit: a fresh beacon whose quota is smaller than what is written.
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
        // The reset names the limit, which is one of the two things the beacon says inside a
        // tunnel.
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

/// After a tunnel ends the beacon holds nothing about it: no carried entry, no pending request and
/// no byte it copied.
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

/// The tunnel's wire types round-trip: the request and its answer, the refusal set, and the
/// protocol version the whole set travels under.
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

/// Connect a session for `machine` to `beacon`.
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

/// The push frame that carries an introduction's four fields.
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

/// Connect to a rogue beacon at `rogue` and read the introduction it pushes.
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

/// Send `bytes` and require the beacon to refuse them with `expected`.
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

/// A client that advertises raw public keys and presents none: the server must
/// refuse it, so an unauthenticated caller gets nothing.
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
