//! What the beacon cannot see: pseudonymous handles, sealed key material, opaque flights and the
//! six symbols only the two machines compute.

use std::time::Duration;

use mahbot_beacon::core::REGISTRATION_TTL;
use mahbot_peers::internals::beacon::{
    BEACON_REQUEST_TIMEOUT, BeaconError, Found, Frame, HANDLE_EPOCH_SECS, Introduction, Push,
    Request, Response, handle_of, handles_for, tunnel_handles_for,
};
use mahbot_peers::internals::identity::{
    PUBLIC_KEY_LEN, PublicKey, SIGNING_KEY_LEN, open_sealed_key, sealed_key,
};
use mahbot_peers::internals::peer::Registration;
use mahbot_peers::internals::peer::presence::lookup_on;

use crate::beacon::TestBeacon;
use crate::clock::block_on;
use crate::link::FaultPlan;
use crate::machine::Machine;
use crate::sim::{Sim, within};

use super::peer::{NOW, Pairing, Shown, pair_together, paired};
use super::support::{
    BUDGET, holds_bytes, io_error, keep_findable, moment_now, open_session, register,
};

/// A handle is one-way over the fingerprint, changes with the epoch, and the beacon's stored
/// fields name no identity.
pub(crate) fn handles_are_one_way_and_rotate() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let session = open_session(&sim, &beacon, &machine).await?;
        let (handle, _) = register(&sim, &session, &machine).await?;
        let fingerprint = machine.fingerprint();
        if handle.as_bytes().as_slice() == fingerprint.as_bytes().as_slice() {
            return Err("a handle is the fingerprint itself".to_owned());
        }
        let snapshot = beacon
            .registry()
            .lock()
            .expect("the beacon registry is not poisoned")
            .snapshot();
        if snapshot.len() != 1 || snapshot[0].0 != handle {
            return Err(format!(
                "the beacon remembers {snapshot:?}, not the one handle it was given"
            ));
        }
        let now = moment_now(&sim);
        let around = handles_for(&fingerprint, now);
        if around[0] != handle {
            return Err("the current epoch's handle is not the one registered".to_owned());
        }
        if around[1] == around[0] || around[2] == around[0] || around[1] == around[2] {
            return Err("the handles around one moment are not distinct".to_owned());
        }
        let later = handle_of(&fingerprint, now + HANDLE_EPOCH_SECS);
        if later == handle {
            return Err("a handle outlived its epoch".to_owned());
        }
        let render = beacon
            .registry()
            .lock()
            .expect("the beacon registry is not poisoned")
            .render(sim.clock().elapsed());
        if render.contains(&fingerprint.to_string())
            || holds_bytes(render.as_bytes(), machine.identity.public_key().as_bytes())
        {
            return Err(format!(
                "the beacon's render carries the machine's identity: {render:?}"
            ));
        }
        Ok(())
    })
}

/// The key material the beacon serves is sealed under the fingerprint and checked against it, so a
/// substituted key cannot match.
pub(crate) fn beacon_serves_verified_key_material() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let sender = sim.machine().map_err(io_error)?;
        let recipient = sim.machine().map_err(io_error)?;
        let recipient_session = open_session(&sim, &beacon, &recipient).await?;
        register(&sim, &recipient_session, &recipient).await?;
        let session = open_session(&sim, &beacon, &sender).await?;
        let now = moment_now(&sim);
        let mut found = None;
        for handle in handles_for(&recipient.fingerprint(), now) {
            if let Some(answer) = within(&sim, BUDGET, session.lookup(handle))
                .await?
                .map_err(|error| error.to_string())?
            {
                found = Some(answer);
                break;
            }
        }
        let found = found.ok_or("the beacon served no key material for the fingerprint")?;
        if found.address != recipient.addr() {
            return Err("the lookup answered another address".to_owned());
        }
        let opened = open_sealed_key(&recipient.fingerprint(), &found.key)
            .ok_or("the served key material did not open under the fingerprint")?;
        if opened.as_bytes() != recipient.identity.public_key().as_bytes() {
            return Err("the served key material is not the machine's public key".to_owned());
        }
        if open_sealed_key(&sender.fingerprint(), &found.key).is_some() {
            return Err("another fingerprint opened the served key material".to_owned());
        }
        let mut tampered = found.key.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        if open_sealed_key(&recipient.fingerprint(), &tampered).is_some() {
            return Err("a tampered key blob opened".to_owned());
        }
        if holds_bytes(&found.key, recipient.identity.public_key().as_bytes()) {
            return Err("the beacon served the public key in the clear".to_owned());
        }
        Ok(())
    })
}

/// A pairing ceremony through the beacon leaves the beacon only handles and sealed blobs; the six
/// symbols still match on both machines and appear nowhere the beacon can read.
pub(crate) fn beacon_cannot_compute_the_pairing_symbols() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let right_store = right.records();
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let left_shown = Shown::accepting();
        let right_shown = Shown::accepting();
        let (left_outcome, right_outcome) = pair_together(
            &sim,
            Pairing {
                left: &left,
                right: &right,
                left_presence: &left_presence,
                right_presence: &right_presence,
                left_opens: mahbot_peers::peer::Opening::Initiate(right.fingerprint()),
                right_opens: mahbot_peers::peer::Opening::Respond,
                left_person: left_shown.clone(),
                right_person: right_shown.clone(),
                left_store: &left_store,
                right_store: &right_store,
            },
        )
        .await?;
        if !paired(&left_outcome) || !paired(&right_outcome) {
            return Err(format!(
                "the ceremony did not pair: {left_outcome:?} / {right_outcome:?}"
            ));
        }
        let here = left_shown.seen();
        let there = right_shown.seen();
        if here.len() != 1 || here != there {
            return Err(format!(
                "the two sides showed {here:?} and {there:?}, not the same six symbols"
            ));
        }
        let symbols = &here[0];
        let render = beacon
            .registry()
            .lock()
            .expect("the beacon registry is not poisoned")
            .render(sim.clock().elapsed());
        if render.contains(symbols) {
            return Err("the beacon's state carries the six symbols".to_owned());
        }
        for machine in [&left, &right] {
            if render.contains(&machine.fingerprint().to_string())
                || holds_bytes(render.as_bytes(), machine.identity.public_key().as_bytes())
            {
                return Err("the beacon's state carries a machine's identity".to_owned());
            }
        }
        let (_, opening) = mahbot_peers::internals::peer::pair::Ceremony::initiate(
            left.identity.public_key(),
            right.fingerprint(),
            Some(left.addr()),
            false,
            NOW,
        )
        .map_err(|error| error.to_string())?;
        let blob = Introduction::sealed(
            &left.identity,
            right.fingerprint(),
            right.identity.public_key(),
            opening.clone(),
        )
        .map_err(|error| error.to_string())?;
        if holds_bytes(&blob, &opening)
            || holds_bytes(&blob, left.identity.public_key().as_bytes())
            || holds_bytes(&blob, right.fingerprint().as_bytes())
        {
            return Err("a sealed opening carried its plaintext or a key in the clear".to_owned());
        }
        Ok(())
    })
}

/// Every beacon frame names handles and carries sealed blobs: no fingerprint and no public key
/// travels in it.
pub(crate) fn beacon_frames_name_handles_only() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let now = moment_now(&sim);
        let mine = handle_of(&machine.fingerprint(), now);
        let theirs = handle_of(&peer.fingerprint(), now);
        let key = sealed_key(&machine.fingerprint(), machine.identity.public_key())
            .ok_or("the machine's key does not seal")?;
        let register = Request::Register {
            handle: mine,
            key: key.clone(),
        }
        .encode();
        if !holds_bytes(&register, mine.as_bytes())
            || holds_bytes(&register, machine.fingerprint().as_bytes())
            || holds_bytes(&register, machine.identity.public_key().as_bytes())
        {
            return Err("a registration frame named an identity or lost its handle".to_owned());
        }
        let lookup = Request::Lookup(theirs).encode();
        if !holds_bytes(&lookup, theirs.as_bytes())
            || holds_bytes(&lookup, peer.fingerprint().as_bytes())
        {
            return Err("a lookup frame named a fingerprint or lost its handle".to_owned());
        }
        let blob = Introduction::sealed(
            &machine.identity,
            peer.fingerprint(),
            peer.identity.public_key(),
            b"payload".to_vec(),
        )
        .map_err(|error| error.to_string())?;
        let introduce = Request::Introduce {
            to: theirs,
            blob: blob.clone(),
        }
        .encode();
        if !holds_bytes(&introduce, theirs.as_bytes())
            || holds_bytes(&introduce, peer.fingerprint().as_bytes())
            || holds_bytes(&introduce, machine.fingerprint().as_bytes())
            || holds_bytes(&introduce, b"payload")
        {
            return Err("an introduction frame carried an identity or its payload".to_owned());
        }
        let tunnel = Request::Tunnel {
            from: mine,
            to: theirs,
        }
        .encode();
        if !holds_bytes(&tunnel, mine.as_bytes())
            || !holds_bytes(&tunnel, theirs.as_bytes())
            || holds_bytes(&tunnel, machine.fingerprint().as_bytes())
            || holds_bytes(&tunnel, peer.fingerprint().as_bytes())
        {
            return Err("a tunnel frame named a fingerprint or lost its handles".to_owned());
        }
        let response = Response::Address(Some(Found {
            address: machine.addr(),
            key,
        }))
        .encode();
        if holds_bytes(&response, machine.identity.public_key().as_bytes())
            || holds_bytes(&response, machine.fingerprint().as_bytes())
        {
            return Err("a lookup answer carried the plaintext key or the fingerprint".to_owned());
        }
        let push = Push::Introduction { blob }.encode();
        if holds_bytes(&push, peer.fingerprint().as_bytes()) || holds_bytes(&push, b"payload") {
            return Err("a pushed introduction carried an identity or its payload".to_owned());
        }
        let frame = Frame::parse(&register).map_err(|error| error.to_string())?;
        if frame.body().is_empty() {
            return Err("a registration frame has no body".to_owned());
        }
        Ok(())
    })
}

/// The fingerprint is the digest over the signing key and the encryption key together: substituting
/// the encryption key changes the name and no longer opens what was sealed to the machine.
pub(crate) fn fingerprint_covers_the_encryption_key() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let original = machine.identity.public_key();
        let mut mutated_bytes = original.as_bytes().to_vec();
        let encryption_at = 1 + SIGNING_KEY_LEN;
        mutated_bytes[encryption_at] ^= 0x01;
        let mutated = PublicKey::from_bytes(&mutated_bytes)
            .ok_or("a substituted encryption key did not parse")?;
        if mutated.fingerprint() == original.fingerprint() {
            return Err("a substituted encryption key kept the fingerprint".to_owned());
        }
        if mutated.as_bytes().len() != PUBLIC_KEY_LEN
            || mutated.as_bytes()[1..1 + SIGNING_KEY_LEN]
                != original.as_bytes()[1..1 + SIGNING_KEY_LEN]
        {
            return Err("the mutation touched more than the encryption key".to_owned());
        }
        let payload = b"a sealed payload".to_vec();
        let blob = Introduction::sealed(
            &peer.identity,
            machine.fingerprint(),
            original,
            payload.clone(),
        )
        .map_err(|error| error.to_string())?;
        let opened =
            Introduction::open(&machine.identity, &blob).map_err(|error| error.to_string())?;
        if opened.payload() != payload.as_slice() {
            return Err("a sealed introduction did not arrive byte for byte".to_owned());
        }
        let substituted =
            Introduction::sealed(&peer.identity, machine.fingerprint(), &mutated, payload)
                .map_err(|error| error.to_string())?;
        if Introduction::open(&machine.identity, &substituted).is_ok() {
            return Err("an introduction sealed to a substituted encryption key opened".to_owned());
        }
        if PublicKey::from_bytes(&original.as_bytes()[1..1 + SIGNING_KEY_LEN]).is_some() {
            return Err("a signing key alone parsed as a composite public key".to_owned());
        }
        Ok(())
    })
}

/// Re-registering the same handle seals fresh key material: the beacon serves two blobs that do
/// not link, both open to the machine's key, and the handle is held once.
pub(crate) fn repeated_registrations_are_unlinkable() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let session = open_session(&sim, &beacon, &machine).await?;
        let handle = handle_of(&machine.fingerprint(), moment_now(&sim));
        within(&sim, BUDGET, session.register(handle))
            .await?
            .map_err(|error| error.to_string())?;
        let found1 = within(&sim, BUDGET, session.lookup(handle))
            .await?
            .map_err(|error| error.to_string())?
            .ok_or("the beacon did not serve the first registration")?;
        within(&sim, BUDGET, session.register(handle))
            .await?
            .map_err(|error| error.to_string())?;
        let found2 = within(&sim, BUDGET, session.lookup(handle))
            .await?
            .map_err(|error| error.to_string())?
            .ok_or("the beacon did not serve the second registration")?;
        if found1.key == found2.key {
            return Err("two registrations of one handle sealed the same key blob".to_owned());
        }
        if found1.key.len() != found2.key.len() {
            return Err(format!(
                "the two key blobs differ in length: {} and {}",
                found1.key.len(),
                found2.key.len()
            ));
        }
        let public = machine.identity.public_key();
        for blob in [&found1.key, &found2.key] {
            let opened = open_sealed_key(&machine.fingerprint(), blob)
                .ok_or("a registration's key blob did not open under the fingerprint")?;
            if opened.as_bytes() != public.as_bytes() {
                return Err("a registration's key blob opened to another key".to_owned());
            }
            if holds_bytes(blob, public.as_bytes()) {
                return Err("the beacon served the public key in the clear".to_owned());
            }
        }
        let snapshot = beacon
            .registry()
            .lock()
            .expect("the beacon registry is not poisoned")
            .snapshot();
        if snapshot.len() != 1 || snapshot[0].0 != handle {
            return Err(format!(
                "the beacon remembers {snapshot:?}, not the one re-registered handle"
            ));
        }
        Ok(())
    })
}

/// A machine kept findable rotates its registration across an epoch boundary: the new epoch's
/// handle is served, the old one is gone, and a tunnel pairs over the new handles.
pub(crate) fn registrations_rotate_across_an_epoch() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let old = moment_now(&sim);
        sim.clock()
            .advance(Duration::from_secs(2 * HANDLE_EPOCH_SECS))
            .await;
        let mut extra = Duration::ZERO;
        let registered_on_current = |beacon: &TestBeacon, machine: &Machine, now: u64| {
            let snapshot = beacon
                .registry()
                .lock()
                .expect("the beacon registry is not poisoned")
                .snapshot();
            snapshot
                .iter()
                .any(|(handle, _)| *handle == handle_of(&machine.fingerprint(), now))
        };
        loop {
            let now = moment_now(&sim);
            let ready = left_presence.state() == Registration::Registered
                && right_presence.state() == Registration::Registered
                && registered_on_current(&beacon, &left, now)
                && registered_on_current(&beacon, &right, now);
            if ready {
                break;
            }
            if extra >= Duration::from_secs(HANDLE_EPOCH_SECS) {
                return Err(format!(
                    "the machines did not register on the new epoch: left reads `{}`, right \
                     reads `{}`",
                    left_presence.state(),
                    right_presence.state()
                ));
            }
            sim.clock().advance(Duration::from_secs(1)).await;
            extra += Duration::from_secs(1);
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
        }
        let left_session = open_session(&sim, &beacon, &left).await?;
        let right_session = open_session(&sim, &beacon, &right).await?;
        for (looker, looked) in [(&left_session, &right), (&right_session, &left)] {
            let now = moment_now(&sim);
            let mut any_found = false;
            for handle in handles_for(&looked.fingerprint(), now) {
                if let Some(answer) = within(&sim, BUDGET, looker.lookup(handle))
                    .await?
                    .map_err(|error| error.to_string())?
                {
                    any_found = true;
                    if answer.address != looked.addr() {
                        return Err(format!(
                            "a lookup of {} answered another address",
                            looked.fingerprint()
                        ));
                    }
                    let opened = open_sealed_key(&looked.fingerprint(), &answer.key)
                        .ok_or("a rotated registration's key blob did not open")?;
                    if opened.as_bytes() != looked.identity.public_key().as_bytes() {
                        return Err(
                            "a rotated registration's key blob opened to another key".to_owned()
                        );
                    }
                }
            }
            if !any_found {
                return Err(format!(
                    "no handle of {} was found on the new epoch",
                    looked.fingerprint()
                ));
            }
        }
        // Old-epoch handles are gone once their TTL runs out and the new epoch's registration has
        // taken their place.
        sim.clock()
            .advance(REGISTRATION_TTL + Duration::from_secs(1))
            .await;
        let now = moment_now(&sim);
        for (looker, looked) in [(&left_session, &right), (&right_session, &left)] {
            for handle in handles_for(&looked.fingerprint(), now) {
                within(&sim, BUDGET, looker.lookup(handle))
                    .await?
                    .map_err(|error| error.to_string())?;
            }
        }
        let snapshot = beacon
            .registry()
            .lock()
            .expect("the beacon registry is not poisoned")
            .snapshot();
        for machine in [&left, &right] {
            let current = handle_of(&machine.fingerprint(), now);
            let stale = handle_of(&machine.fingerprint(), old);
            if !snapshot.iter().any(|(handle, _)| *handle == current) {
                return Err(format!(
                    "the snapshot does not hold {}'s current-epoch handle",
                    machine.fingerprint()
                ));
            }
            if snapshot.iter().any(|(handle, _)| *handle == stale) {
                return Err(format!(
                    "the snapshot still holds {}'s handle from two epochs ago",
                    machine.fingerprint()
                ));
            }
        }
        let now = moment_now(&sim);
        let left_handles = tunnel_handles_for(&left.fingerprint(), now);
        let right_handles = tunnel_handles_for(&right.fingerprint(), now);
        let (left_tunnel, right_tunnel) = within(&sim, BUDGET, async {
            tokio::join!(
                left_session.tunnel_within(left_handles[0], right_handles[0], BUDGET),
                right_session.tunnel_within(right_handles[0], left_handles[0], BUDGET),
            )
        })
        .await?;
        let left_tunnel = left_tunnel
            .map_err(|error| error.to_string())?
            .ok_or("the beacon was silent within the tunnel budget")?;
        let right_tunnel = right_tunnel
            .map_err(|error| error.to_string())?
            .ok_or("the beacon was silent within the tunnel budget")?;
        let _held = (left_tunnel, right_tunnel);
        let render = beacon
            .registry()
            .lock()
            .expect("the beacon registry is not poisoned")
            .render(sim.clock().elapsed());
        if render.matches("carried between").count() != 1 {
            return Err(format!(
                "the registry does not show the carried tunnel: {render:?}"
            ));
        }
        Ok(())
    })
}

/// A tunnel handle and a registration handle for the same fingerprint and epoch are different
/// one-way values.
pub(crate) fn tunnel_handles_are_a_separate_domain() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let now = moment_now(&sim);
        let registration = handles_for(&machine.fingerprint(), now);
        let tunnel = tunnel_handles_for(&machine.fingerprint(), now);
        if tunnel.iter().any(|handle| registration.contains(handle)) {
            return Err("a tunnel handle is also a registration handle".to_owned());
        }
        if tunnel[0] == tunnel[1] || tunnel[0] == tunnel[2] || tunnel[1] == tunnel[2] {
            return Err("the tunnel handles around one moment are not distinct".to_owned());
        }
        Ok(())
    })
}

/// The three-handle lookup walk shares one request timeout, so a beacon answering each handle
/// slowly cannot make the lookup stage outlast it.
pub(crate) fn lookup_is_bounded_to_one_request_timeout() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let session = open_session(&sim, &beacon, &machine).await?;
        let now = moment_now(&sim);
        // Each datagram takes four seconds, so a round trip is eight: the first handle is answered
        // inside the timeout and the second is not, while three sequential lookups would outlast
        // the witness budget.
        sim.link()
            .set_plan(FaultPlan::Latency(Duration::from_secs(4)));
        let started = sim.clock().elapsed();
        let result = within(
            &sim,
            BEACON_REQUEST_TIMEOUT + Duration::from_secs(5),
            lookup_on(&session, &peer.fingerprint(), now),
        )
        .await?;
        let spent = sim.clock().elapsed() - started;
        match result {
            Err(BeaconError::Unavailable) => {}
            Err(error) => return Err(format!("a delayed lookup answered {error}")),
            Ok(_) => {
                return Err("a delayed lookup of an unregistered peer found something".to_owned());
            }
        }
        if spent > BEACON_REQUEST_TIMEOUT + Duration::from_secs(1) {
            return Err(format!(
                "the lookup walk took {spent:?}, past one request timeout"
            ));
        }
        Ok(())
    })
}

/// A sealed introduction the beacon could not hand over names the peer fingerprint, not the opaque
/// handle the beacon answered with.
pub(crate) fn introduction_delivery_names_the_peer() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let sender = sim.machine().map_err(io_error)?;
        let recipient = sim.machine().map_err(io_error)?;
        let session = open_session(&sim, &beacon, &sender).await?;
        let now = moment_now(&sim);
        let peer = recipient.fingerprint();
        let answer = within(
            &sim,
            BUDGET,
            session.introduce_sealed(peer, recipient.identity.public_key(), b"an opening", now),
        )
        .await?;
        let error = match answer {
            Err(error) => error,
            Ok(()) => return Err("the beacon delivered to an unregistered peer".to_owned()),
        };
        let text = error.to_string();
        let handle = handle_of(&peer, now).to_string();
        if text.contains(&handle) {
            return Err(format!(
                "a delivery failure named the opaque handle instead of the peer: {text:?}"
            ));
        }
        if !text.contains(&peer.to_string()) {
            return Err(format!(
                "a delivery failure did not name the peer fingerprint: {text:?}"
            ));
        }
        if !matches!(error, BeaconError::NotDelivered(reported) if reported == peer) {
            return Err(format!(
                "a delivery failure was {error:?}, not NotDelivered naming the peer"
            ));
        }
        Ok(())
    })
}

/// Consecutive epochs' registrations name different handles and share none, so the handles and key
/// blobs the beacon stores carry no protocol-level link across the rotation.
pub(crate) fn consecutive_registrations_share_no_handle() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let session = open_session(&sim, &beacon, &machine).await?;
        let first_now = moment_now(&sim);
        let first = handle_of(&machine.fingerprint(), first_now);
        within(&sim, BUDGET, session.register(first))
            .await?
            .map_err(|error| error.to_string())?;
        let snapshot = beacon
            .registry()
            .lock()
            .expect("the beacon registry is not poisoned")
            .snapshot();
        if snapshot.len() != 1 || snapshot[0].0 != first {
            return Err(format!(
                "one registration stored {snapshot:?}, not only the current epoch's handle"
            ));
        }
        let first_blob = within(&sim, BUDGET, session.lookup(first))
            .await?
            .map_err(|error| error.to_string())?
            .ok_or("the first registration was not served")?
            .key;
        sim.clock()
            .advance(Duration::from_secs(HANDLE_EPOCH_SECS))
            .await;
        let second_now = moment_now(&sim);
        let second = handle_of(&machine.fingerprint(), second_now);
        if second == first {
            return Err("the next epoch kept the previous epoch's handle".to_owned());
        }
        within(&sim, BUDGET, session.register(second))
            .await?
            .map_err(|error| error.to_string())?;
        let snapshot = beacon
            .registry()
            .lock()
            .expect("the beacon registry is not poisoned")
            .snapshot();
        let handles: Vec<_> = snapshot.iter().map(|(handle, _)| *handle).collect();
        if snapshot.len() != 1 || snapshot[0].0 != second {
            return Err(format!(
                "the next epoch's registration stored {handles:?}, not only its own handle"
            ));
        }
        let second_blob = within(&sim, BUDGET, session.lookup(second))
            .await?
            .map_err(|error| error.to_string())?
            .ok_or("the second registration was not served")?
            .key;
        if second_blob == first_blob {
            return Err("the next epoch's registration reused the previous key blob".to_owned());
        }
        Ok(())
    })
}

/// A lookup meets a peer whose clock is one epoch ahead or behind: the walk tries the neighbouring
/// epochs while the registration names only its own handle.
pub(crate) fn lookup_meets_a_clock_one_epoch_apart() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let session = open_session(&sim, &beacon, &machine).await?;
        let peer_session = open_session(&sim, &beacon, &peer).await?;
        let now = moment_now(&sim);
        register(&sim, &peer_session, &peer).await?;
        for shifted in [
            now.saturating_add(HANDLE_EPOCH_SECS),
            now.saturating_sub(HANDLE_EPOCH_SECS),
        ] {
            let (address, _) = within(
                &sim,
                BUDGET,
                lookup_on(&session, &peer.fingerprint(), shifted),
            )
            .await?
            .map_err(|error| error.to_string())?
            .ok_or_else(|| {
                format!("a lookup from a clock one epoch apart at {shifted} found nothing")
            })?;
            if address != peer.addr() {
                return Err(format!(
                    "a lookup from a clock one epoch apart answered {address} rather than {}",
                    peer.addr()
                ));
            }
        }
        Ok(())
    })
}

/// An introduction from a clock one epoch ahead or behind still reaches the one handle the
/// recipient registered.
pub(crate) fn introduction_meets_a_clock_one_epoch_apart() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let sender = sim.machine().map_err(io_error)?;
        let recipient = sim.machine().map_err(io_error)?;
        let sender_session = open_session(&sim, &beacon, &sender).await?;
        let recipient_session = open_session(&sim, &beacon, &recipient).await?;
        let now = moment_now(&sim);
        register(&sim, &recipient_session, &recipient).await?;
        for (index, shifted) in [
            now.saturating_add(HANDLE_EPOCH_SECS),
            now.saturating_sub(HANDLE_EPOCH_SECS),
        ]
        .into_iter()
        .enumerate()
        {
            let payload = format!("flight {index}").into_bytes();
            within(
                &sim,
                BUDGET,
                sender_session.introduce_sealed(
                    recipient.fingerprint(),
                    recipient.identity.public_key(),
                    &payload,
                    shifted,
                ),
            )
            .await?
            .map_err(|error| error.to_string())?;
            let introduction = within(
                &sim,
                BUDGET,
                recipient_session.next_introduction_within(BUDGET),
            )
            .await?
            .map_err(|error| error.to_string())?
            .ok_or("the recipient heard nothing within the budget")?;
            if introduction.from() != sender.fingerprint() {
                return Err("the recipient read another sender's introduction".to_owned());
            }
            if introduction.payload() != payload.as_slice() {
                return Err("the recipient read another payload".to_owned());
            }
        }
        Ok(())
    })
}
