//! Beacon cases: the real server and the real client over the simulated link.

use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use mahbot_beacon::capacity::MAX_CONNECTIONS;
use mahbot_beacon::core::{
    Action, Carried, ConnectionId, INTRODUCE_BURST, MAX_CARRIED_PER_CONNECTION, MAX_HANDLES,
    MAX_HANDLES_PER_CONNECTION, MAX_PENDING_PER_CONNECTION, MAX_TUNNELS, REGISTRATION_TTL,
    Registry, TUNNEL_CONSENT, tunnel_key,
};
use mahbot_beacon::server::SHUTDOWN_BOUND;
use mahbot_peers::identity::PeerId;
use mahbot_peers::internals::beacon::{
    BEACON_REQUEST_TIMEOUT, Beacon, BeaconError, Found, Frame, HANDLE_EPOCH_SECS, HANDLE_LEN,
    Handle, Introduction, MAX_FRAME_BYTES, PROTOCOL_VERSION, Push, Refusal, Request, Response,
    Session, TUNNEL_LIMIT_CODE, handle_of, handles_for, tunnel_handles_for,
};
use mahbot_peers::internals::identity::{open_sealed_key, sealed_key};
use mahbot_peers::internals::net::{self, Transport};
use mahbot_peers::internals::peer::presence::coordination_generation;
use mahbot_peers::internals::peer::{
    ACCEPT_IN_FLIGHT, HANDSHAKE_SOURCE_BURST, PUSH_FLOOR, READ_BURST, Registration,
    coordination_payload,
};

use crate::beacon::TestBeacon;
use crate::clock::block_on;
use crate::connect::TrustSet;
use crate::machine::Machine;
use crate::raw::{RawClient, Rogue, RogueBeacon};
use crate::root::detached_identity;
use crate::sim::{Sim, within};

use super::peer::NOW;
use super::support::{
    BUDGET, holds_bytes, io_error, moment_now, open_session as session, register,
    signed_introduction,
};

pub(crate) fn two_clients_find_each_other() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let first = sim.machine().map_err(io_error)?;
        let second = sim.machine().map_err(io_error)?;
        let first_session = session(&sim, &beacon, &first).await?;
        let second_session = session(&sim, &beacon, &second).await?;

        let (_, registration) = register(&sim, &first_session, &first).await?;
        if registration != REGISTRATION_TTL {
            return Err(format!(
                "the beacon granted {registration:?}, not {REGISTRATION_TTL:?}"
            ));
        }
        register(&sim, &second_session, &second).await?;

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

pub(crate) fn registration_is_bound_to_its_handle() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let victim = sim.machine().map_err(io_error)?;
        let attacker = sim.machine().map_err(io_error)?;
        let victim_session = session(&sim, &beacon, &victim).await?;
        let victim_handle = handle_of(&victim.fingerprint(), moment_now(&sim));
        register(&sim, &victim_session, &victim).await?;

        let attacker_handle = handle_of(&attacker.fingerprint(), moment_now(&sim));
        let attacker_key = sealed_key(&attacker.fingerprint(), attacker.identity.public_key())
            .ok_or("the attacker's key did not seal")?;
        let raw = RawClient::connect(&attacker, &beacon).await?;
        let registration = Request::Register {
            handle: attacker_handle,
            key: attacker_key.clone(),
        };
        match Response::decode(&raw.send(&registration.encode()).await?)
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
            return Err("the attacker moved the victim's handle".to_owned());
        }
        if lookup(&sim, &victim_session, &attacker.fingerprint()).await? != Some(attacker.addr()) {
            return Err("the attacker was not registered at its own path".to_owned());
        }

        let mut claiming = registration.encode();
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
            (victim_handle, victim.addr()),
            (attacker_handle, attacker.addr()),
        ];
        expected.sort_by_key(|(handle, _)| *handle);
        if snapshot != expected {
            return Err(format!(
                "the beacon remembers {snapshot:?}, not the two registrations"
            ));
        }

        let found = within(&sim, BUDGET, victim_session.lookup(victim_handle))
            .await?
            .map_err(|error| error.to_string())?
            .ok_or("the victim's handle was not found")?;
        if found.address != victim.addr() {
            return Err("the victim's lookup did not return its address".to_owned());
        }
        if open_sealed_key(&victim.fingerprint(), &found.key)
            != Some(victim.identity.public_key().clone())
        {
            return Err("the stored key blob did not open to the victim's key".to_owned());
        }
        if open_sealed_key(&attacker.fingerprint(), &found.key).is_some() {
            return Err("the stored key blob opened with another fingerprint".to_owned());
        }
        Ok(())
    })
}

/// A connection holds a bounded number of handles: a new handle at the cap evicts the oldest,
/// while re-registering a handle already held evicts nothing, and another connection has its own
/// cap.
pub(crate) fn handle_cap_evicts_oldest() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let first = sim.machine().map_err(io_error)?;
        let second = sim.machine().map_err(io_error)?;
        let first_session = session(&sim, &beacon, &first).await?;
        let base = moment_now(&sim);
        let handles: Vec<Handle> = (0..=MAX_HANDLES_PER_CONNECTION as u64)
            .map(|i| handle_of(&first.fingerprint(), base + i * HANDLE_EPOCH_SECS))
            .collect();
        for handle in &handles[..MAX_HANDLES_PER_CONNECTION] {
            within(&sim, BUDGET, first_session.register(*handle))
                .await?
                .map_err(|error| error.to_string())?;
            sim.clock().advance(Duration::from_secs(1)).await;
        }
        let held = |beacon: &TestBeacon| -> Vec<Handle> {
            beacon
                .registry()
                .lock()
                .expect("the beacon registry is not poisoned")
                .snapshot()
                .into_iter()
                .map(|(handle, _)| handle)
                .collect()
        };
        let mut expected = handles[..MAX_HANDLES_PER_CONNECTION].to_vec();
        expected.sort_by_key(|handle| *handle);
        if held(&beacon) != expected {
            return Err(format!(
                "the beacon holds {:?}, not the {MAX_HANDLES_PER_CONNECTION} handles registered",
                held(&beacon)
            ));
        }
        within(&sim, BUDGET, first_session.register(handles[1]))
            .await?
            .map_err(|error| error.to_string())?;
        if held(&beacon) != expected {
            return Err(format!(
                "re-registering a held handle changed the snapshot to {:?}",
                held(&beacon)
            ));
        }
        within(
            &sim,
            BUDGET,
            first_session.register(handles[MAX_HANDLES_PER_CONNECTION]),
        )
        .await?
        .map_err(|error| error.to_string())?;
        let mut expected = handles[1..=MAX_HANDLES_PER_CONNECTION].to_vec();
        expected.sort_by_key(|handle| *handle);
        if held(&beacon) != expected {
            return Err(format!(
                "a new handle at the cap left {:?}, not the three newest and the new one",
                held(&beacon)
            ));
        }
        let second_session = session(&sim, &beacon, &second).await?;
        let second_base = moment_now(&sim);
        let second_handles: Vec<Handle> = (0..MAX_HANDLES_PER_CONNECTION as u64)
            .map(|i| handle_of(&second.fingerprint(), second_base + i * HANDLE_EPOCH_SECS))
            .collect();
        for handle in &second_handles {
            within(&sim, BUDGET, second_session.register(*handle))
                .await?
                .map_err(|error| error.to_string())?;
            sim.clock().advance(Duration::from_secs(1)).await;
        }
        let mut expected = handles[1..=MAX_HANDLES_PER_CONNECTION].to_vec();
        expected.extend(&second_handles);
        expected.sort_by_key(|handle| *handle);
        if held(&beacon) != expected {
            return Err(format!(
                "the second connection's cap disturbed the first: the beacon holds {:?}",
                held(&beacon)
            ));
        }
        // Taking over a handle another connection holds is a place for this one too: the second
        // connection evicts its oldest and the first refills, and the map does not grow.
        within(&sim, BUDGET, second_session.register(handles[1]))
            .await?
            .map_err(|error| error.to_string())?;
        let mut expected = handles[2..=MAX_HANDLES_PER_CONNECTION].to_vec();
        expected.extend(&second_handles[1..]);
        expected.push(handles[1]);
        expected.sort_by_key(|handle| *handle);
        if held(&beacon) != expected {
            return Err(format!(
                "taking over a held handle left {:?}, not the first's three and the second's four",
                held(&beacon)
            ));
        }
        let refill = handle_of(
            &first.fingerprint(),
            base + (MAX_HANDLES_PER_CONNECTION as u64 + 1) * HANDLE_EPOCH_SECS,
        );
        within(&sim, BUDGET, first_session.register(refill))
            .await?
            .map_err(|error| error.to_string())?;
        if held(&beacon).len() != 2 * MAX_HANDLES_PER_CONNECTION {
            return Err(format!(
                "the refill grew the map to {} handles, past the {} two connections own",
                held(&beacon).len(),
                2 * MAX_HANDLES_PER_CONNECTION
            ));
        }
        Ok(())
    })
}

/// The registry as a whole is capped: a registration at [`MAX_HANDLES`] evicts the oldest place,
/// whichever connection owns it.
pub(crate) fn global_handle_cap_evicts_the_oldest() -> Result<(), String> {
    block_on(async {
        let observed: SocketAddr = "192.0.2.1:1".parse().expect("a valid address");
        let handle = |n: u64| {
            let mut bytes = [0u8; HANDLE_LEN];
            bytes[..8].copy_from_slice(&n.to_be_bytes());
            Handle::from_digest(bytes)
        };
        let mut registry = Registry::new();
        let mut next = 0u64;
        for connection in 0..MAX_CONNECTIONS {
            let id = ConnectionId(u64::try_from(connection).expect("a connection index fits") + 1);
            for _ in 0..MAX_HANDLES_PER_CONNECTION {
                let now = if next == 0 {
                    Duration::ZERO
                } else {
                    Duration::from_secs(1)
                };
                registry.handle(
                    id,
                    observed,
                    now,
                    Request::Register {
                        handle: handle(next),
                        key: vec![1],
                    },
                );
                next += 1;
            }
        }
        if registry.snapshot().len() != MAX_HANDLES {
            return Err(format!(
                "the registry holds {} handles, not the {MAX_HANDLES} registered",
                registry.snapshot().len()
            ));
        }
        let newest = handle(next);
        let newest_connection = ConnectionId(
            u64::try_from(MAX_CONNECTIONS).expect("the connection ceiling fits a u64") + 1,
        );
        registry.handle(
            newest_connection,
            observed,
            Duration::from_secs(2),
            Request::Register {
                handle: newest,
                key: vec![1],
            },
        );
        let snapshot = registry.snapshot();
        if snapshot.len() != MAX_HANDLES {
            return Err(format!(
                "a registration past the global cap grew the registry to {} handles",
                snapshot.len()
            ));
        }
        if snapshot.iter().any(|(held, _)| *held == handle(0)) {
            return Err("the oldest handle survived a registration at the global cap".to_owned());
        }
        if !snapshot.iter().any(|(held, _)| *held == newest) {
            return Err("the newest handle is missing at the global cap".to_owned());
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
        register(&sim, &sender_session, &sender).await?;
        register(&sim, &recipient_session, &recipient).await?;

        let payload = b"an opaque key exchange".to_vec();
        introduce(&sim, &sender_session, &sender, &recipient, &payload)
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
        let mut altered_payload = payload.clone();
        altered_payload[0] ^= 0xff;
        let altered = Introduction::new(
            authentic.public_key().clone(),
            authentic.to(),
            authentic.signature(),
            altered_payload,
        )
        .map_err(|error| error.to_string())?
        .seal(recipient.identity.public_key())
        .map_err(|error| error.to_string())?;
        let rogue = RogueBeacon::start(&sim, beacon.identity(), Rogue::Push(push(altered)))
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

        let other = detached_identity().map_err(io_error)?;
        let misplaced = Introduction::signed(&sender.identity, other.fingerprint(), payload)
            .map_err(|error| error.to_string())?
            .seal(recipient.identity.public_key())
            .map_err(|error| error.to_string())?;
        let rogue = RogueBeacon::start(&sim, beacon.identity(), Rogue::Push(push(misplaced)))
            .map_err(|error| error.to_string())?;
        match pushed(&sim, &rogue, &recipient, beacon.key()).await? {
            Err(BeaconError::NotForThisMachine { intended, me })
                if intended == other.fingerprint() && me == recipient.fingerprint() => {}
            other => {
                return Err(format!(
                    "an introduction for another machine was answered {other:?}"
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
        let sender_handle = handle_of(&sender.fingerprint(), moment_now(&sim));
        let recipient_handle = handle_of(&recipient.fingerprint(), moment_now(&sim));
        register(&sim, &sender_session, &sender).await?;
        register(&sim, &recipient_session, &recipient).await?;

        let payload: Vec<u8> = (0..=255u8).cycle().take(1024).collect();
        introduce(&sim, &sender_session, &sender, &recipient, &payload)
            .await
            .map_err(|error| error.to_string())?;
        let introduction = next_introduction(&sim, &recipient_session).await?;
        if introduction.payload() != payload.as_slice() {
            return Err("the payload did not arrive byte for byte".to_owned());
        }

        let mut expected = [
            format!(
                "{sender_handle} at {} on ConnectionId(0) live",
                sender.addr()
            ),
            format!(
                "{recipient_handle} at {} on ConnectionId(1) live",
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

        let sealed = Introduction::sealed(
            &sender.identity,
            recipient.fingerprint(),
            recipient.identity.public_key(),
            payload.clone(),
        )
        .map_err(|error| error.to_string())?;
        let frame = Frame::parse(&Push::Introduction { blob: sealed }.encode())
            .map_err(|error| error.to_string())?;
        for needle in [
            payload.as_slice(),
            sender.fingerprint().as_bytes(),
            recipient.fingerprint().as_bytes(),
        ] {
            if holds_bytes(remembered.as_bytes(), needle) {
                return Err("the registry render carries plaintext or a fingerprint".to_owned());
            }
            if holds_bytes(frame.body(), needle) {
                return Err("a push frame body carries plaintext or a fingerprint".to_owned());
            }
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

        let handle = handle_of(&machine.fingerprint(), moment_now(&sim));
        let key = sealed_key(&machine.fingerprint(), machine.identity.public_key())
            .ok_or("the key did not seal")?;
        let mut trailing = Request::Register { handle, key }.encode();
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
        let handle = handle_of(&machine.fingerprint(), moment_now(&sim));
        let key = sealed_key(&machine.fingerprint(), machine.identity.public_key())
            .ok_or("the key did not seal")?;
        let register = Request::Register { handle, key };
        let parsed = Frame::parse(&register.encode()).map_err(|error| error.to_string())?;
        let wrong = Frame::new(other, parsed.kind(), parsed.body().to_vec());
        let frame = raw.send(&wrong.encode()).await?;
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
        match within(&sim, BUDGET, session.register(handle)).await? {
            Err(BeaconError::VersionMismatch {
                beacon: found,
                spoken,
            }) if found == other && spoken == PROTOCOL_VERSION => {}
            answered => {
                return Err(format!(
                    "a version-{other} answer was not reported as a mismatch: {answered:?}"
                ));
            }
        }
        drop(session);

        // A request that waits out its timeout while the presence holds the mismatch answers the
        // same disagreement. Wait for a retry gap longer than the request timeout so no session is
        // installed while the request waits.
        let moment = crate::messages::layer_moment(sim.clock().clone());
        let presence =
            mahbot_peers::internals::peer::presence::open(client, machine.records(), moment);
        within(&sim, Duration::from_secs(90), async {
            loop {
                if let Registration::VersionMismatch {
                    after,
                    beacon: found,
                    spoken,
                } = presence.state()
                    && found == other
                    && spoken == PROTOCOL_VERSION
                    && after > BEACON_REQUEST_TIMEOUT + Duration::from_secs(1)
                {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        let refused = within(
            &sim,
            BEACON_REQUEST_TIMEOUT + Duration::from_secs(5),
            presence.observed_address(),
        )
        .await?;
        match refused {
            Err(BeaconError::VersionMismatch {
                beacon: found,
                spoken,
            }) if found == other && spoken == PROTOCOL_VERSION => Ok(()),
            answered => Err(format!(
                "a request during a version-{other} mismatch answered {answered:?}, not the \
                 version disagreement"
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
            Ok(session) => {
                let handle = handle_of(&machine.fingerprint(), moment_now(&sim));
                within(&sim, BUDGET, session.register(handle))
                    .await?
                    .is_ok()
            }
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

pub(crate) fn the_beacon_asks_no_caller_for_a_key() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let handle = handle_of(&machine.fingerprint(), moment_now(&sim));
        let key = sealed_key(&machine.fingerprint(), machine.identity.public_key())
            .ok_or("the key did not seal")?;

        let config = mahbot_peers::internals::beacon::client_config(beacon.key())
            .map_err(|error| error.to_string())?;
        let raw = within(
            &sim,
            BUDGET,
            RawClient::connect_with(&machine, beacon.address(), config),
        )
        .await?
        .map_err(|error| format!("an anonymous caller was refused: {error}"))?;
        let frame = within(
            &sim,
            BUDGET,
            raw.send(&Request::Register { handle, key }.encode()),
        )
        .await??;
        match Response::decode(&frame).map_err(|error| error.to_string())? {
            Response::Registered { .. } => {}
            other => {
                return Err(format!(
                    "an anonymous caller's registration was answered {other:?}"
                ));
            }
        }

        let render = beacon
            .registry()
            .lock()
            .expect("beacon registry is not poisoned")
            .render(sim.clock().elapsed());
        let expected = format!("{handle} at {} on ConnectionId(0) live\n", machine.addr());
        if render != expected {
            return Err(format!(
                "the registry holds {render:?}, not just the handle and address"
            ));
        }
        for needle in [
            machine.fingerprint().as_bytes().as_slice(),
            machine.identity.public_key().as_bytes(),
        ] {
            if holds_bytes(render.as_bytes(), needle) {
                return Err("the registry render carries a fingerprint or public key".to_owned());
            }
        }

        let frame = within(&sim, BUDGET, raw.send(&Request::Lookup(handle).encode())).await??;
        let found = match Response::decode(&frame).map_err(|error| error.to_string())? {
            Response::Address(Some(found)) => found,
            other => return Err(format!("the anonymous lookup was answered {other:?}")),
        };
        if found.address != machine.addr() {
            return Err("the lookup did not return the caller's address".to_owned());
        }
        if open_sealed_key(&machine.fingerprint(), &found.key)
            != Some(machine.identity.public_key().clone())
        {
            return Err("the stored key blob did not open to the caller's key".to_owned());
        }
        let stranger = detached_identity().map_err(io_error)?;
        if open_sealed_key(&stranger.fingerprint(), &found.key).is_some() {
            return Err("the stored key blob opened without its fingerprint".to_owned());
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
        let found = Found {
            address,
            key: vec![1, 2, 3, 4],
        };
        let answer = Response::Address(Some(found.clone()));
        let frame = Frame::parse(&answer.encode()).map_err(|error| error.to_string())?;
        match Response::decode(&frame).map_err(|error| error.to_string())? {
            Response::Address(Some(decoded)) if decoded == found => {}
            other => return Err(format!("{address} with a key round-tripped as {other:?}")),
        }
    }
    let none = Response::Address(None);
    let frame = Frame::parse(&none.encode()).map_err(|error| error.to_string())?;
    match Response::decode(&frame).map_err(|error| error.to_string())? {
        Response::Address(None) => Ok(()),
        other => Err(format!("an empty address round-tripped as {other:?}")),
    }
}

pub(crate) fn tunnel_pairing() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let first = sim.machine().map_err(io_error)?;
        let second = sim.machine().map_err(io_error)?;
        let first_session = session(&sim, &beacon, &first).await?;
        let second_session = session(&sim, &beacon, &second).await?;
        let now = moment_now(&sim);
        let first_handle = handle_of(&first.fingerprint(), now);
        let second_handle = handle_of(&second.fingerprint(), now);
        let (first_tunnel, second_tunnel) = within(&sim, BUDGET, async {
            tokio::join!(
                first_session.tunnel_within(first_handle, second_handle, BUDGET),
                second_session.tunnel_within(second_handle, first_handle, BUDGET),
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
        let now = moment_now(&sim);
        let first_handle = handle_of(&first.fingerprint(), now);
        let second_handle = handle_of(&second.fingerprint(), now);
        let started = sim.clock().elapsed();
        let answer = within(
            &sim,
            BUDGET,
            first_session.tunnel_within(first_handle, second_handle, BUDGET),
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
        Ok(())
    })
}

/// Dropping a tunnel ask releases its waiting place at once, without waiting for consent.
pub(crate) fn abandoned_tunnel_wait_releases_at_once() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let first = sim.machine().map_err(io_error)?;
        let second = sim.machine().map_err(io_error)?;
        let session = session(&sim, &beacon, &first).await?;
        let now = moment_now(&sim);
        let first_handle = tunnel_handles_for(&first.fingerprint(), now)[0];
        let second_handle = tunnel_handles_for(&second.fingerprint(), now)[0];
        let registry = beacon.registry();
        let asking = tokio::spawn(async move {
            let _ = session
                .tunnel_within(first_handle, second_handle, BUDGET)
                .await;
        });
        let held = sim
            .clock()
            .advance_until(Duration::from_secs(1), Duration::from_millis(50), || {
                registry
                    .lock()
                    .expect("the beacon registry is not poisoned")
                    .render(sim.clock().elapsed())
                    .contains("waiting")
            })
            .await;
        if !held {
            asking.abort();
            return Err("a tunnel ask did not hold a waiting place".to_owned());
        }
        asking.abort();
        let _ = asking.await;
        let released = sim
            .clock()
            .advance_until(Duration::from_secs(1), Duration::from_millis(50), || {
                !registry
                    .lock()
                    .expect("the beacon registry is not poisoned")
                    .render(sim.clock().elapsed())
                    .contains("waiting")
            })
            .await;
        if !released {
            return Err(
                "a dropped tunnel ask still held its waiting place a second later".to_owned(),
            );
        }
        let retry_session = super::support::open_session(&sim, &beacon, &first).await?;
        let retry = tokio::spawn(async move {
            let _ = retry_session
                .tunnel_within(first_handle, second_handle, BUDGET)
                .await;
        });
        let held_again = sim
            .clock()
            .advance_until(Duration::from_secs(1), Duration::from_millis(50), || {
                registry
                    .lock()
                    .expect("the beacon registry is not poisoned")
                    .render(sim.clock().elapsed())
                    .contains("waiting")
            })
            .await;
        if !held_again {
            retry.abort();
            return Err("a retry after an abandoned ask did not hold its waiting place".to_owned());
        }
        retry.abort();
        let _ = retry.await;
        Ok(())
    })
}

/// An older wait task waking after a newer request on the same connection and pair cannot take the
/// newer request's place.
pub(crate) fn stale_tunnel_wait_cannot_steal_a_newer_wait() -> Result<(), String> {
    block_on(async {
        let first = detached_identity().map_err(io_error)?;
        let second = detached_identity().map_err(io_error)?;
        let observed: SocketAddr = "192.0.2.1:1".parse().expect("a valid address");
        let now = Duration::ZERO;
        let mut registry = Registry::new();
        let first_handle = tunnel_handles_for(&first.fingerprint(), 0)[0];
        let second_handle = tunnel_handles_for(&second.fingerprint(), 0)[0];
        let key = tunnel_key(first_handle, second_handle);
        let request = |from: Handle, to: Handle| Request::Tunnel { from, to };
        let first_token = match registry.handle(
            ConnectionId(1),
            observed,
            now,
            request(first_handle, second_handle),
        ) {
            Action::Wait { token, .. } => token,
            other => {
                return Err(format!(
                    "the first request for a peer was answered {other:?}, not held"
                ));
            }
        };
        let carried = match registry.handle(
            ConnectionId(2),
            observed,
            now,
            request(second_handle, first_handle),
        ) {
            Action::Pair { carried, .. } => carried,
            other => {
                return Err(format!(
                    "the peer's matching request was answered {other:?}, not paired"
                ));
            }
        };
        registry.tunnel_ended(key, carried);
        let second_token = match registry.handle(
            ConnectionId(1),
            observed,
            now,
            request(first_handle, second_handle),
        ) {
            Action::Wait { token, .. } => token,
            other => {
                return Err(format!(
                    "a request after the carried tunnel ended was answered {other:?}, not held"
                ));
            }
        };
        if second_token == first_token {
            return Err("a newer wait reused the older wait's token".to_owned());
        }
        if registry.give_up(key, ConnectionId(1), first_token) {
            return Err("an older wait task removed a newer waiting entry".to_owned());
        }
        if !registry.waiting(key, ConnectionId(1), second_token) {
            return Err("the newer waiting entry did not survive the older task's wake".to_owned());
        }
        if !registry.give_up(key, ConnectionId(1), second_token) {
            return Err("the newer wait could not give up its own entry".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn tunnel_capacity() -> Result<(), String> {
    block_on(async {
        let observed: SocketAddr = "192.0.2.1:1".parse().expect("a valid address");
        let now = Duration::ZERO;
        let handle = |n: u64| {
            let mut bytes = [0u8; HANDLE_LEN];
            bytes[..8].copy_from_slice(&n.to_be_bytes());
            Handle::from_digest(bytes)
        };
        let mut registry = Registry::new();
        let caller = ConnectionId(1);
        let caller_handle = handle(0);
        for index in 0..MAX_CARRIED_PER_CONNECTION {
            let index_u64 = u64::try_from(index).expect("a tunnel index fits a u64");
            let peer_handle = handle(index_u64 + 1);
            let peer = ConnectionId(1_000 + index_u64);
            match registry.handle(
                peer,
                observed,
                now,
                Request::Tunnel {
                    from: peer_handle,
                    to: caller_handle,
                },
            ) {
                Action::Wait { .. } => {}
                other => {
                    return Err(format!(
                        "the peer of tunnel {index} was answered {other:?}, not held"
                    ));
                }
            }
            match registry.handle(
                caller,
                observed,
                now,
                Request::Tunnel {
                    from: caller_handle,
                    to: peer_handle,
                },
            ) {
                Action::Pair { .. } => {}
                other => {
                    return Err(format!(
                        "the caller's tunnel {index} was answered {other:?}, not paired"
                    ));
                }
            }
        }
        let carried = registry.render(now).matches(" carried ").count();
        if carried != MAX_CARRIED_PER_CONNECTION {
            return Err(format!(
                "one connection carries {carried} tunnels, not its share of \
                 {MAX_CARRIED_PER_CONNECTION}"
            ));
        }
        let extra_handle = handle(100_000);
        let extra = ConnectionId(10_000);
        match registry.handle(
            extra,
            observed,
            now,
            Request::Tunnel {
                from: extra_handle,
                to: caller_handle,
            },
        ) {
            Action::Wait { .. } => {}
            other => {
                return Err(format!(
                    "the extra request was answered {other:?}, not held"
                ));
            }
        }
        match registry.handle(
            caller,
            observed,
            now,
            Request::Tunnel {
                from: caller_handle,
                to: extra_handle,
            },
        ) {
            Action::Reply(Response::Refused(Refusal::TunnelFull)) => {}
            other => {
                return Err(format!(
                    "a request past the connection's carried share was answered {other:?}, not \
                     full"
                ));
            }
        }
        if registry.render(now).matches(" carried ").count() != MAX_CARRIED_PER_CONNECTION {
            return Err("the refusal changed the connection's carried tunnels".to_owned());
        }
        let other_caller = ConnectionId(10_001);
        let other_caller_handle = handle(100_001);
        let other_peer = ConnectionId(10_002);
        let other_peer_handle = handle(100_002);
        match registry.handle(
            other_peer,
            observed,
            now,
            Request::Tunnel {
                from: other_peer_handle,
                to: other_caller_handle,
            },
        ) {
            Action::Wait { .. } => {}
            other => {
                return Err(format!(
                    "another caller's peer was answered {other:?}, not held"
                ));
            }
        }
        match registry.handle(
            other_caller,
            observed,
            now,
            Request::Tunnel {
                from: other_caller_handle,
                to: other_peer_handle,
            },
        ) {
            Action::Pair { .. } => {}
            other => {
                return Err(format!("another caller was answered {other:?}, not paired"));
            }
        }
        if registry.render(now).matches(" carried ").count() != MAX_CARRIED_PER_CONNECTION + 1 {
            return Err(
                "another connection did not pair while global capacity remained".to_owned(),
            );
        }

        let mut pending_registry = Registry::new();
        let asker = ConnectionId(20_000);
        let asker_handle = handle(200_000);
        for index in 0..MAX_PENDING_PER_CONNECTION {
            let index_u64 = u64::try_from(index).expect("a pending index fits a u64");
            let peer_handle = handle(200_001 + index_u64);
            match pending_registry.handle(
                asker,
                observed,
                now,
                Request::Tunnel {
                    from: asker_handle,
                    to: peer_handle,
                },
            ) {
                Action::Wait { .. } => {}
                other => {
                    return Err(format!(
                        "a waiting request {index} was answered {other:?}, not held"
                    ));
                }
            }
        }
        let waiting = pending_registry.render(now).matches(" waiting ").count();
        if waiting != MAX_PENDING_PER_CONNECTION {
            return Err(format!(
                "one connection waits on {waiting} tunnels, not its share of \
                 {MAX_PENDING_PER_CONNECTION}"
            ));
        }
        let extra_peer_handle = handle(300_000);
        match pending_registry.handle(
            asker,
            observed,
            now,
            Request::Tunnel {
                from: asker_handle,
                to: extra_peer_handle,
            },
        ) {
            Action::Reply(Response::Refused(Refusal::TunnelFull)) => {}
            other => {
                return Err(format!(
                    "a request past the connection's pending share was answered {other:?}, not \
                     full"
                ));
            }
        }
        let other_asker = ConnectionId(20_001);
        let other_asker_handle = handle(300_001);
        match pending_registry.handle(
            other_asker,
            observed,
            now,
            Request::Tunnel {
                from: other_asker_handle,
                to: extra_peer_handle,
            },
        ) {
            Action::Wait { .. } => {}
            other => {
                return Err(format!(
                    "another connection's waiting request was answered {other:?}, not held"
                ));
            }
        }
        if pending_registry.render(now).matches(" waiting ").count()
            != MAX_PENDING_PER_CONNECTION + 1
        {
            return Err(
                "another connection did not wait while global capacity remained".to_owned(),
            );
        }

        let mut connection = 30_000u64;
        let mut next_handle = 400_000u64;
        while registry.render(now).matches(" carried ").count() < MAX_TUNNELS {
            let holder = ConnectionId(connection);
            let holder_handle = handle(next_handle);
            let peer = ConnectionId(connection + 1);
            let peer_handle = handle(next_handle + 1);
            next_handle += 2;
            connection += 2;
            match registry.handle(
                peer,
                observed,
                now,
                Request::Tunnel {
                    from: peer_handle,
                    to: holder_handle,
                },
            ) {
                Action::Wait { .. } => {}
                other => {
                    return Err(format!("a party's peer was answered {other:?}, not held"));
                }
            }
            match registry.handle(
                holder,
                observed,
                now,
                Request::Tunnel {
                    from: holder_handle,
                    to: peer_handle,
                },
            ) {
                Action::Pair { .. } => {}
                other => {
                    return Err(format!(
                        "a party connection was answered {other:?}, not paired"
                    ));
                }
            }
        }
        if registry.render(now).matches(" carried ").count() != MAX_TUNNELS {
            return Err(format!(
                "the party filled the beacon to {} tunnels, not {MAX_TUNNELS}",
                registry.render(now).matches(" carried ").count()
            ));
        }
        let fresh_holder_handle = handle(next_handle);
        let fresh_peer_handle = handle(next_handle + 1);
        match registry.handle(
            ConnectionId(connection),
            observed,
            now,
            Request::Tunnel {
                from: fresh_holder_handle,
                to: fresh_peer_handle,
            },
        ) {
            Action::Wait { .. } => {}
            other => return Err(format!("a full beacon answered {other:?}, not held")),
        }
        match registry.handle(
            ConnectionId(connection + 1),
            observed,
            now,
            Request::Tunnel {
                from: fresh_peer_handle,
                to: fresh_holder_handle,
            },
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
        let first_handle = handle_of(&first.fingerprint(), 0);
        let second_handle = handle_of(&second.fingerprint(), 0);
        let request = |from: Handle, to: Handle| Request::Tunnel { from, to };
        match registry.handle(
            ConnectionId(1),
            observed,
            now,
            request(first_handle, second_handle),
        ) {
            Action::Wait { .. } => {}
            other => {
                return Err(format!(
                    "the first request for a peer was answered {other:?}, not held"
                ));
            }
        }
        match registry.handle(
            ConnectionId(2),
            observed,
            now,
            request(second_handle, first_handle),
        ) {
            Action::Pair { .. } => {}
            other => {
                return Err(format!(
                    "the peer asking second was answered {other:?}, not paired"
                ));
            }
        }
        for (from, to, id) in [
            (first_handle, second_handle, ConnectionId(3)),
            (second_handle, first_handle, ConnectionId(4)),
        ] {
            match registry.handle(id, observed, now, request(from, to)) {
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
        let key = tunnel_key(first_handle, second_handle);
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
            ConnectionId(5),
            observed,
            now,
            request(first_handle, second_handle),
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
        let first_handle = handle_of(&first.fingerprint(), 0);
        let second_handle = handle_of(&second.fingerprint(), 0);
        let request = |from: Handle, to: Handle| Request::Tunnel { from, to };
        match registry.handle(
            ConnectionId(1),
            observed,
            now,
            request(first_handle, second_handle),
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
            ConnectionId(2),
            observed,
            now,
            request(second_handle, first_handle),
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
            ConnectionId(3),
            observed,
            now,
            request(first_handle, second_handle),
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
        let now = moment_now(&sim);
        let first_handle = handle_of(&first.fingerprint(), now);
        let second_handle = handle_of(&second.fingerprint(), now);
        let (first_tunnel, second_tunnel) = within(&sim, BUDGET, async {
            tokio::join!(
                first_session.tunnel_within(first_handle, second_handle, BUDGET),
                second_session.tunnel_within(second_handle, first_handle, BUDGET),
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
        let now = moment_now(&sim);
        let third_handle = handle_of(&third.fingerprint(), now);
        let fourth_handle = handle_of(&fourth.fingerprint(), now);
        let (third_tunnel, fourth_tunnel) = within(&sim, BUDGET, async {
            tokio::join!(
                third_session.tunnel_within(third_handle, fourth_handle, BUDGET),
                fourth_session.tunnel_within(fourth_handle, third_handle, BUDGET),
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
        let now = moment_now(&sim);
        let first_handle = handle_of(&first.fingerprint(), now);
        let second_handle = handle_of(&second.fingerprint(), now);
        let (first_tunnel, second_tunnel) = within(&sim, BUDGET, async {
            tokio::join!(
                first_session.tunnel_within(first_handle, second_handle, BUDGET),
                second_session.tunnel_within(second_handle, first_handle, BUDGET),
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
    if PROTOCOL_VERSION != 2 {
        return Err(format!(
            "the protocol speaks version {PROTOCOL_VERSION}, not 2"
        ));
    }
    let machine = detached_identity().map_err(io_error)?;
    let other = detached_identity().map_err(io_error)?;
    let request = Request::Tunnel {
        from: handle_of(&machine.fingerprint(), 0),
        to: handle_of(&other.fingerprint(), 0),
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

async fn lookup(
    sim: &Sim,
    session: &Session,
    id: &PeerId,
) -> Result<Option<std::net::SocketAddr>, String> {
    let handles = handles_for(id, moment_now(sim));
    for handle in handles {
        let found = within(sim, BUDGET, session.lookup(handle))
            .await?
            .map_err(|error| error.to_string())?;
        if let Some(found) = found {
            if open_sealed_key(id, &found.key).is_none() {
                return Err(format!("the stored key for {id} did not open"));
            }
            return Ok(Some(found.address));
        }
    }
    Ok(None)
}

async fn introduce(
    sim: &Sim,
    session: &Session,
    from: &Machine,
    to: &Machine,
    payload: &[u8],
) -> Result<(), BeaconError> {
    let to_fp = to.fingerprint();
    let blob = Introduction::sealed(
        &from.identity,
        to_fp,
        to.identity.public_key(),
        payload.to_vec(),
    )?;
    let handle = handle_of(&to_fp, moment_now(sim));
    match within(sim, BUDGET, session.introduce(handle, &blob)).await {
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

fn push(blob: Vec<u8>) -> Vec<u8> {
    Push::Introduction { blob }.encode()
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

/// A caller's introductions are limited to a stated burst, and another caller is unaffected.
pub(crate) fn the_beacon_limits_one_sender_to_a_stated_rate() -> Result<(), String> {
    let recipient = detached_identity().map_err(io_error)?;
    let mut registry = Registry::new();
    registry.serve(1024);
    let now = Duration::ZERO;
    let observed = SocketAddr::from(([11, 0, 0, 1], 41000));
    let recipient_handle = handle_of(&recipient.fingerprint(), 0);
    let key = sealed_key(&recipient.fingerprint(), recipient.public_key())
        .ok_or("the recipient's key did not seal")?;
    let registered = registry.handle(
        ConnectionId(1),
        observed,
        now,
        Request::Register {
            handle: recipient_handle,
            key,
        },
    );
    if !matches!(registered, Action::Reply(Response::Registered { .. })) {
        return Err(format!("the recipient did not register: {registered:?}"));
    }
    let payload = vec![1u8, 2, 3];
    let introduce = || Request::Introduce {
        to: recipient_handle,
        blob: payload.clone(),
    };
    let mut delivered = 0usize;
    let mut refused = 0usize;
    for _ in 0..=INTRODUCE_BURST {
        match registry.handle(
            ConnectionId(2),
            SocketAddr::from(([11, 0, 0, 2], 41001)),
            now,
            introduce(),
        ) {
            Action::Deliver { .. } => delivered += 1,
            Action::Reply(Response::UnknownPeer(to)) if to == recipient_handle => {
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
        ConnectionId(3),
        SocketAddr::from(([11, 0, 0, 3], 41002)),
        now,
        introduce(),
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
        let moment = crate::messages::layer_moment(sim.clock().clone());
        let presence =
            mahbot_peers::internals::peer::presence::open(client, machine.records(), moment);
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
            let blob = introduction
                .seal(recipient.identity.public_key())
                .map_err(|error| error.to_string())?;
            pushes.push(push(blob));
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
        let moment = crate::messages::layer_moment(sim.clock().clone());
        let presence = mahbot_peers::internals::peer::presence::open(client, store, moment);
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
            let config = mahbot_peers::internals::beacon::client_config(beacon.key())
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
