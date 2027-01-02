//! What the beacon cannot see: pseudonymous handles, sealed key material, opaque flights and the
//! six symbols only the two machines compute.

use std::time::Duration;

use mahbot_beacon::core::REGISTRATION_TTL;
use mahbot_peers::internals::beacon::{
    BEACON_REQUEST_TIMEOUT, BeaconError, Found, Frame, HANDLE_EPOCH_SECS, Handle, Introduction,
    Push, Request, Response, epoch_of, invitation_handle, invitation_reply_handle, peer_handle,
    tunnel_handle,
};
use mahbot_peers::internals::identity::{
    PUBLIC_KEY_LEN, PublicKey, SIGNING_KEY_LEN, blob_key, open_sealed_key,
};
use mahbot_peers::internals::peer::presence::lookup_on;
use mahbot_peers::internals::peer::rendezvous::{SECRET_LEN, next_secret};
use mahbot_peers::internals::peer::{
    INVITATION_LIFETIME, Invitation, Opening, Registration, Timestamp,
};

use crate::beacon::TestBeacon;
use crate::clock::block_on;
use crate::link::FaultPlan;
use crate::machine::Machine;
use crate::sim::{Sim, within};

use super::peer::{NOW, Pairing, Shown, initiate_opening, pair_together, paired, run_one};
use super::support::{
    BUDGET, StrErr, holds_bytes, io_error, keep_findable, moment_now, open_session, paired_tunnels,
    record_pair, record_pair_both, register, rendered, snapshot, test_key, test_open_key,
    test_peer_handle, test_sealed_key, test_tunnel_handle, world,
};

/// A handle is one-way over a secret, a step and the fingerprint, changes with the epoch, and the
/// beacon's stored fields name no identity.
pub(crate) fn handles_are_one_way_and_rotate() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let machine = sim.machine().map_err(io_error)?;
        let session = open_session(&sim, &beacon, &machine).await?;
        let (handle, _) = register(&sim, &session, &machine).await?;
        let fingerprint = machine.fingerprint();
        if handle.as_bytes().as_slice() == fingerprint.as_bytes().as_slice() {
            return Err("a handle is the fingerprint itself".to_owned());
        }
        let held = snapshot(&beacon);
        if held.len() != 1 || held[0].0 != handle {
            return Err(format!(
                "the beacon remembers {held:?}, not the one handle it was given"
            ));
        }
        let now = moment_now(&sim);
        if test_peer_handle(&fingerprint, now) != handle {
            return Err("the current epoch's handle is not the one registered".to_owned());
        }
        let later = test_peer_handle(&fingerprint, now + HANDLE_EPOCH_SECS);
        if later == handle {
            return Err("a handle outlived its epoch".to_owned());
        }
        let render = rendered(&beacon, &sim);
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

/// The key material the beacon serves is sealed under a rendezvous secret's blob key and checked
/// against the fingerprint, so a substituted key cannot match.
pub(crate) fn beacon_serves_verified_key_material() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let sender = sim.machine().map_err(io_error)?;
        let recipient = sim.machine().map_err(io_error)?;
        let recipient_session = open_session(&sim, &beacon, &recipient).await?;
        let (handle, _) = register(&sim, &recipient_session, &recipient).await?;
        let session = open_session(&sim, &beacon, &sender).await?;
        let found = within(&sim, BUDGET, session.lookup_open(handle))
            .await?
            .str_err()?
            .ok_or("the beacon served no key material for the registration")?;
        if found.address != recipient.addr() {
            return Err("the lookup answered another address".to_owned());
        }
        let opened = test_open_key(&recipient.fingerprint(), &found.key)
            .ok_or("the served key material did not open under the test secret's blob key")?;
        if opened.as_bytes() != recipient.identity.public_key().as_bytes() {
            return Err("the served key material is not the machine's public key".to_owned());
        }
        if test_open_key(&sender.fingerprint(), &found.key).is_some() {
            return Err("another fingerprint opened the served key material".to_owned());
        }
        let mut tampered = found.key.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        if test_open_key(&recipient.fingerprint(), &tampered).is_some() {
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
        let (sim, beacon) = world()?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let left_shown = Shown::accepting();
        let right_shown = Shown::accepting();
        let (left_outcome, right_outcome) = pair_together(
            &sim,
            Pairing {
                left_person: left_shown.clone(),
                right_person: right_shown.clone(),
                ..Pairing::new(&left, &right, &left_presence, &right_presence)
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
        let render = rendered(&beacon, &sim);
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
        let opening = initiate_opening(&left, &right, Some(left.addr()), NOW)?;
        let blob = Introduction::sealed(
            &left.identity,
            right.fingerprint(),
            right.identity.public_key(),
            opening.clone(),
        )
        .str_err()?;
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
        let mine = test_peer_handle(&machine.fingerprint(), now);
        let theirs = test_peer_handle(&peer.fingerprint(), now);
        let key = test_sealed_key(machine.identity.public_key())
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
        .str_err()?;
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
        let frame = Frame::parse(&register).str_err()?;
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
        .str_err()?;
        let opened = Introduction::open(&machine.identity, &blob).str_err()?;
        if opened.payload() != payload.as_slice() {
            return Err("a sealed introduction did not arrive byte for byte".to_owned());
        }
        let substituted =
            Introduction::sealed(&peer.identity, machine.fingerprint(), &mutated, payload)
                .str_err()?;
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
        let (sim, beacon) = world()?;
        let machine = sim.machine().map_err(io_error)?;
        let session = open_session(&sim, &beacon, &machine).await?;
        let handle = test_peer_handle(&machine.fingerprint(), moment_now(&sim));
        within(&sim, BUDGET, session.register_open(handle, &test_key()))
            .await?
            .str_err()?;
        let found1 = within(&sim, BUDGET, session.lookup_open(handle))
            .await?
            .str_err()?
            .ok_or("the beacon did not serve the first registration")?;
        within(&sim, BUDGET, session.register_open(handle, &test_key()))
            .await?
            .str_err()?;
        let found2 = within(&sim, BUDGET, session.lookup_open(handle))
            .await?
            .str_err()?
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
            let opened = test_open_key(&machine.fingerprint(), blob)
                .ok_or("a registration's key blob did not open under the test secret's blob key")?;
            if opened.as_bytes() != public.as_bytes() {
                return Err("a registration's key blob opened to another key".to_owned());
            }
            if holds_bytes(blob, public.as_bytes()) {
                return Err("the beacon served the public key in the clear".to_owned());
            }
        }
        let held = snapshot(&beacon);
        if held.len() != 1 || held[0].0 != handle {
            return Err(format!(
                "the beacon remembers {held:?}, not the one re-registered handle"
            ));
        }
        Ok(())
    })
}

/// A pair's registrations rotate across an epoch boundary: the new epoch's peer and tunnel
/// handles are served, the old ones are gone, and a tunnel pairs over the new handles.
pub(crate) fn registrations_rotate_across_an_epoch() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        record_pair_both(&left, &right)?;
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let own = |machine: &Machine, peer: &Machine, now: u64| {
            let store = machine.records();
            let rendezvous = store
                .rendezvous(
                    &peer.fingerprint(),
                    &machine.fingerprint(),
                    Timestamp::from_unix_seconds(now),
                )
                .str_err()?
                .ok_or_else(|| format!("{} lost the pair record", machine.fingerprint()))?;
            Ok::<_, String>((rendezvous.own[0], rendezvous.own_tunnel[0]))
        };
        let old = moment_now(&sim);
        let old_left = own(&left, &right, old)?;
        let old_right = own(&right, &left, old)?;
        sim.clock()
            .advance(Duration::from_secs(2 * HANDLE_EPOCH_SECS))
            .await;
        let mut extra = Duration::ZERO;
        let registered_on_current =
            |beacon: &TestBeacon, machine: &Machine, peer: &Machine, now: u64| {
                let held = snapshot(beacon);
                let Ok((handle, tunnel)) = own(machine, peer, now) else {
                    return false;
                };
                held.iter().any(|(id, _)| *id == handle || *id == tunnel)
            };
        loop {
            let now = moment_now(&sim);
            let ready = left_presence.state() == Registration::Registered
                && right_presence.state() == Registration::Registered
                && registered_on_current(&beacon, &left, &right, now)
                && registered_on_current(&beacon, &right, &left, now);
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
        for (looker, looked, me) in [
            (&left_session, &right, &left),
            (&right_session, &left, &right),
        ] {
            let now = moment_now(&sim);
            let rendezvous = me
                .records()
                .rendezvous(
                    &looked.fingerprint(),
                    &me.fingerprint(),
                    Timestamp::from_unix_seconds(now),
                )
                .str_err()?
                .ok_or("a pair record vanished before the rotated lookup")?;
            let mut any_found = false;
            for (index, handle) in rendezvous.peer.iter().enumerate() {
                if let Some(answer) = within(&sim, BUDGET, looker.lookup_open(*handle))
                    .await?
                    .str_err()?
                {
                    any_found = true;
                    if answer.address != looked.addr() {
                        return Err(format!(
                            "a lookup of {} answered another address",
                            looked.fingerprint()
                        ));
                    }
                    let opened = open_sealed_key(
                        &rendezvous.keys[index],
                        &answer.key,
                        &looked.fingerprint(),
                    )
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
        let held = snapshot(&beacon);
        for (machine, peer, old_handles) in [(&left, &right, old_left), (&right, &left, old_right)]
        {
            let (current, current_tunnel) = own(machine, peer, now)?;
            for (label, handle) in [("peer", current), ("tunnel", current_tunnel)] {
                if !held.iter().any(|(id, _)| *id == handle) {
                    return Err(format!(
                        "the snapshot does not hold {}'s current-epoch {label} handle",
                        machine.fingerprint()
                    ));
                }
            }
            for old_handle in [old_handles.0, old_handles.1] {
                if held.iter().any(|(id, _)| *id == old_handle) {
                    return Err(format!(
                        "the snapshot still holds {}'s handle from two epochs ago",
                        machine.fingerprint()
                    ));
                }
            }
        }
        let now = moment_now(&sim);
        let left_tunnel_handle = own(&left, &right, now)?.1;
        let right_tunnel_handle = own(&right, &left, now)?.1;
        let (left_tunnel, right_tunnel) = paired_tunnels(
            &sim,
            &left_session,
            &right_session,
            left_tunnel_handle,
            right_tunnel_handle,
        )
        .await?;
        let _held = (left_tunnel, right_tunnel);
        let render = rendered(&beacon, &sim);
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
        let registration = test_peer_handle(&machine.fingerprint(), now);
        let tunnel = test_tunnel_handle(&machine.fingerprint(), now);
        if tunnel == registration {
            return Err("a tunnel handle is also a registration handle".to_owned());
        }
        let later = test_tunnel_handle(&machine.fingerprint(), now + HANDLE_EPOCH_SECS);
        if later == tunnel {
            return Err("a tunnel handle outlived its epoch".to_owned());
        }
        Ok(())
    })
}

/// The three-handle lookup walk shares one request timeout, so a beacon answering each handle
/// slowly cannot make the lookup stage outlast it.
pub(crate) fn lookup_is_bounded_to_one_request_timeout() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let store = machine.records();
        record_pair(&store, &peer)?;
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
            lookup_on(
                &session,
                &store,
                &machine.fingerprint(),
                &peer.fingerprint(),
                now,
            ),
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
        let (sim, beacon) = world()?;
        let sender = sim.machine().map_err(io_error)?;
        let recipient = sim.machine().map_err(io_error)?;
        let session = open_session(&sim, &beacon, &sender).await?;
        let now = moment_now(&sim);
        let peer = recipient.fingerprint();
        let handle = test_peer_handle(&peer, now);
        let answer = within(
            &sim,
            BUDGET,
            session.introduce_sealed_to_open(
                peer,
                recipient.identity.public_key(),
                b"an opening",
                &[handle, handle, handle],
            ),
        )
        .await?;
        let error = match answer {
            Err(error) => error,
            Ok(()) => return Err("the beacon delivered to an unregistered peer".to_owned()),
        };
        let text = error.to_string();
        let handle_text = handle.to_string();
        if text.contains(&handle_text) {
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
        let (sim, beacon) = world()?;
        let machine = sim.machine().map_err(io_error)?;
        let session = open_session(&sim, &beacon, &machine).await?;
        let first_now = moment_now(&sim);
        let first = test_peer_handle(&machine.fingerprint(), first_now);
        within(&sim, BUDGET, session.register_open(first, &test_key()))
            .await?
            .str_err()?;
        let held = snapshot(&beacon);
        if held.len() != 1 || held[0].0 != first {
            return Err(format!(
                "one registration stored {held:?}, not only the current epoch's handle"
            ));
        }
        let first_blob = within(&sim, BUDGET, session.lookup_open(first))
            .await?
            .str_err()?
            .ok_or("the first registration was not served")?
            .key;
        sim.clock()
            .advance(Duration::from_secs(HANDLE_EPOCH_SECS))
            .await;
        let second_now = moment_now(&sim);
        let second = test_peer_handle(&machine.fingerprint(), second_now);
        if second == first {
            return Err("the next epoch kept the previous epoch's handle".to_owned());
        }
        within(&sim, BUDGET, session.register_open(second, &test_key()))
            .await?
            .str_err()?;
        let held = snapshot(&beacon);
        let handles: Vec<_> = held.iter().map(|(handle, _)| *handle).collect();
        if held.len() != 1 || held[0].0 != second {
            return Err(format!(
                "the next epoch's registration stored {handles:?}, not only its own handle"
            ));
        }
        let second_blob = within(&sim, BUDGET, session.lookup_open(second))
            .await?
            .str_err()?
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
        let (sim, beacon) = world()?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let machine_store = machine.records();
        let peer_store = peer.records();
        record_pair_both(&machine, &peer)?;
        let session = open_session(&sim, &beacon, &machine).await?;
        let peer_session = open_session(&sim, &beacon, &peer).await?;
        let now = moment_now(&sim);
        let registered = peer_store
            .rendezvous(
                &machine.fingerprint(),
                &peer.fingerprint(),
                Timestamp::from_unix_seconds(now),
            )
            .str_err()?
            .ok_or("the peer lost its pair record")?;
        within(
            &sim,
            BUDGET,
            peer_session.register_open(registered.own[0], &registered.keys[0]),
        )
        .await?
        .str_err()?;
        for shifted in [
            now.saturating_sub(HANDLE_EPOCH_SECS),
            now.saturating_add(HANDLE_EPOCH_SECS),
        ] {
            let (address, _) = within(
                &sim,
                BUDGET,
                lookup_on(
                    &session,
                    &machine_store,
                    &machine.fingerprint(),
                    &peer.fingerprint(),
                    shifted,
                ),
            )
            .await?
            .str_err()?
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
        let (sim, beacon) = world()?;
        let sender = sim.machine().map_err(io_error)?;
        let recipient = sim.machine().map_err(io_error)?;
        let sender_store = sender.records();
        let recipient_store = recipient.records();
        record_pair_both(&sender, &recipient)?;
        let sender_session = open_session(&sim, &beacon, &sender).await?;
        let recipient_session = open_session(&sim, &beacon, &recipient).await?;
        let now = moment_now(&sim);
        let registered = recipient_store
            .rendezvous(
                &sender.fingerprint(),
                &recipient.fingerprint(),
                Timestamp::from_unix_seconds(now),
            )
            .str_err()?
            .ok_or("the recipient lost its pair record")?;
        within(
            &sim,
            BUDGET,
            recipient_session.register_open(registered.own[0], &registered.keys[0]),
        )
        .await?
        .str_err()?;
        for (index, shifted) in [
            now.saturating_sub(HANDLE_EPOCH_SECS),
            now.saturating_add(HANDLE_EPOCH_SECS),
        ]
        .into_iter()
        .enumerate()
        {
            let payload = format!("flight {index}").into_bytes();
            let handles = sender_store
                .rendezvous(
                    &recipient.fingerprint(),
                    &sender.fingerprint(),
                    Timestamp::from_unix_seconds(shifted),
                )
                .str_err()?
                .ok_or("the sender lost its pair record")?;
            within(
                &sim,
                BUDGET,
                sender_session.introduce_sealed_to_open(
                    recipient.fingerprint(),
                    recipient.identity.public_key(),
                    &payload,
                    &handles.peer,
                ),
            )
            .await?
            .str_err()?;
            let introduction = within(
                &sim,
                BUDGET,
                recipient_session.next_introduction_within(BUDGET),
            )
            .await?
            .str_err()?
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A handle is derived from a secret, a step and the fingerprint in its own domain: it changes
/// with each input, takes one epoch at a time, and the four domains stay apart.
pub(crate) fn handles_follow_secret_and_step() -> Result<(), String> {
    let first = crate::root::detached_identity().map_err(io_error)?;
    let second = crate::root::detached_identity().map_err(io_error)?;
    let secret = [0x21u8; SECRET_LEN];
    let other_secret = [0x22u8; SECRET_LEN];
    let fingerprint = first.fingerprint();
    let other_fingerprint = second.fingerprint();
    let epoch = epoch_of(0);
    if epoch != epoch_of(HANDLE_EPOCH_SECS - 1) || epoch_of(HANDLE_EPOCH_SECS) != epoch + 1 {
        return Err("one handle epoch is not a multiple of the epoch length".to_owned());
    }
    let base = peer_handle(&secret, epoch, &fingerprint);
    if base != peer_handle(&secret, epoch, &fingerprint) {
        return Err("the same handle inputs gave two handles".to_owned());
    }
    if base == peer_handle(&other_secret, epoch, &fingerprint) {
        return Err("a different secret gave the same handle".to_owned());
    }
    if base == peer_handle(&secret, epoch + 1, &fingerprint) {
        return Err("the next step gave the same handle".to_owned());
    }
    if base == peer_handle(&secret, epoch, &other_fingerprint) {
        return Err("a different fingerprint gave the same handle".to_owned());
    }
    let peer = peer_handle(&secret, 7, &fingerprint);
    let tunnel = tunnel_handle(&secret, 7, &fingerprint);
    let invitation = invitation_handle(&secret, 7);
    let reply = invitation_reply_handle(&secret, 7, &fingerprint);
    let other_reply = invitation_reply_handle(&secret, 7, &other_fingerprint);
    let handles = [peer, tunnel, invitation, reply];
    for left in 0..handles.len() {
        for right in left + 1..handles.len() {
            if handles[left] == handles[right] {
                return Err("two handle domains gave the same handle".to_owned());
            }
        }
    }
    if invitation == invitation_reply_handle(&other_secret, 7, &fingerprint) {
        return Err("the invitation handle did not come from its secret".to_owned());
    }
    if invitation == invitation_handle(&secret, 8) {
        return Err("the invitation handle did not come from its step".to_owned());
    }
    if reply == other_reply {
        return Err("the reply handle did not name the joining fingerprint".to_owned());
    }
    if reply == invitation_reply_handle(&secret, 8, &fingerprint) {
        return Err("the reply handle did not come from its step".to_owned());
    }
    let next = next_secret(&secret);
    if *next == secret || *next != *next_secret(&secret) {
        return Err("the chain step did not advance deterministically".to_owned());
    }
    Ok(())
}

/// A leaked fingerprint gives no handle, no lookup answer, no registration overwrite and no
/// pairing: every one of those needs a secret the fingerprint alone does not carry.
pub(crate) fn a_leaked_fingerprint_yields_no_handle() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let victim = sim.machine().map_err(io_error)?;
        let attacker = sim.machine().map_err(io_error)?;
        let victim_session = open_session(&sim, &beacon, &victim).await?;
        let attacker_session = open_session(&sim, &beacon, &attacker).await?;
        let now = moment_now(&sim);
        let victim_secret = [0x31u8; SECRET_LEN];
        let attacker_secret = [0x32u8; SECRET_LEN];
        let victim_handle = peer_handle(&victim_secret, epoch_of(now), &victim.fingerprint());
        let victim_key = blob_key(&victim_secret).ok_or("HKDF did not derive a blob key")?;
        within(
            &sim,
            BUDGET,
            victim_session.register_open(victim_handle, &victim_key),
        )
        .await?
        .str_err()?;

        let as_handle = Handle::from_bytes(victim.fingerprint().as_bytes())
            .ok_or("a fingerprint is not one handle long")?;
        if as_handle == victim_handle {
            return Err("a handle is the fingerprint itself".to_owned());
        }
        if within(&sim, BUDGET, victim_session.lookup_open(as_handle))
            .await?
            .str_err()?
            .is_some()
        {
            return Err("a lookup by the fingerprint's bytes found a registration".to_owned());
        }

        let guessed_handle = peer_handle(&attacker_secret, epoch_of(now), &victim.fingerprint());
        if guessed_handle == victim_handle {
            return Err("two secrets gave one handle".to_owned());
        }
        let guessed_key = blob_key(&attacker_secret).ok_or("HKDF did not derive a blob key")?;
        within(
            &sim,
            BUDGET,
            attacker_session.register_open(guessed_handle, &guessed_key),
        )
        .await?
        .str_err()?;
        within(
            &sim,
            BUDGET,
            attacker_session.register_open(as_handle, &guessed_key),
        )
        .await?
        .str_err()?;
        let found = within(&sim, BUDGET, victim_session.lookup_open(victim_handle))
            .await?
            .str_err()?
            .ok_or("another secret's registration displaced the victim's handle")?;
        if found.address != victim.addr() {
            return Err("a guessed registration moved the victim's handle".to_owned());
        }
        let opened = open_sealed_key(&victim_key, &found.key, &victim.fingerprint())
            .ok_or("the victim's served key material did not open")?;
        if opened.as_bytes() != victim.identity.public_key().as_bytes() {
            return Err("the victim's served key material opened to another key".to_owned());
        }

        let attacker_presence = keep_findable(&sim, &beacon, &attacker).await?;
        let expiry = NOW.unix_seconds() + INVITATION_LIFETIME.as_secs();
        let forged = format!(
            "mahbot-invite:{}{}{}",
            hex(&[0x99u8; SECRET_LEN]),
            hex(victim.fingerprint().as_bytes()),
            hex(&expiry.to_be_bytes())
        );
        let invitation = Invitation::parse(&forged)
            .ok_or("a forged invitation with the victim's name did not parse")?;
        let outcome = run_one(
            &sim,
            BUDGET,
            &attacker_presence,
            &attacker,
            Opening::Initiate(invitation),
        )
        .await?
        .str_err();
        if !matches!(outcome, Err(ref error) if error.contains("no registration")) {
            return Err(format!(
                "a forged invitation naming the victim ended {outcome:?}"
            ));
        }
        if attacker
            .records()
            .get(&victim.fingerprint())
            .is_some_and(|record| record.is_paired())
            || victim
                .records()
                .get(&attacker.fingerprint())
                .is_some_and(|record| record.is_paired())
        {
            return Err("a forged invitation paired without the victim's secret".to_owned());
        }
        Ok(())
    })
}
