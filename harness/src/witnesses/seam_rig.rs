//! The seam cases that need a closed item to arrange their state.
//!
//! These cases drive the same two runners a product does, but they set a record or read one
//! through `mahbot_peers::internals`: a start-up prune and a disproved pair are states of the
//! record, and nothing a consumer of the published crate calls writes them. This file's own text
//! names the mechanism; the seam's own file stays product-only, and the inventory refuses that
//! one file if its text names the mechanism as code.

use std::sync::Arc;
use std::time::Duration;

use mahbot_peers::peer::{
    Authority, Capability, Executor, Label, Link, NoFloor, Opening, Outcome, Pair, Recovery,
    Refusal, Registration, TunnelReason,
};

use crate::actions::Executions;
use crate::beacon::TestBeacon;
use crate::clock::block_on;
use crate::messages::NOW;
use crate::pairing::{LEFT_ASSISTANT, RIGHT_ASSISTANT, binding};
use crate::runner::{Runner, SEAM_BUDGET};
use crate::sim::{Sim, within};

use super::connection::closing_peer;
use super::peer::Shown;
use super::seam::person_name;
use super::support::io_error;

/// Opening the machine prunes an attempt whose lifetime passed, with no start-up call.
pub(crate) fn startup_prunes_expired_attempts() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let store = machine.records();
        store
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        let limits = mahbot_peers::peer::Limits {
            max_failures: 3,
            attempt_lifetime: Duration::from_secs(1),
        };
        let store = machine
            .records_with(limits)
            .map_err(|error| error.to_string())?;
        store
            .begin_attempt(&peer.fingerprint(), NOW)
            .map_err(|error| error.to_string())?;
        sim.clock().advance(Duration::from_secs(10)).await;
        let _runner = Runner::start(
            &sim,
            Some(&beacon),
            &machine,
            Arc::new(NoFloor),
            Executions::new(sim.clock().runtime()),
            Some(binding(LEFT_ASSISTANT)?),
        )?;
        let store = mahbot_peers::internals::peer::RecordStore::open(machine.root.path(), limits)
            .map_err(|error| error.to_string())?;
        let record = store
            .reread(&peer.fingerprint())
            .map_err(|error| error.to_string())?
            .ok_or("the record went away")?;
        if record.attempt().is_some() {
            return Err("the expired attempt survived start-up".to_owned());
        }
        Ok(())
    })
}

/// A pair whose remembered address answered with another machine's key keeps trying while a
/// beacon is configured: the wrong key is a fact about an address, not a verdict about the pair,
/// and the tunnel does not need the peer's registration.
///
/// The wrong key is arranged rather than waited for: the peer's address is handed to a third
/// machine, which this machine's record admits so the handshake completes and the key it proves
/// is the only thing that says whose connection it is. The peer's own runner is then dropped, so
/// its beacon registration goes with it; the dial after the wrong key falls back to the tunnel,
/// which cannot ask a peer that is not dialling, and the pair waits to try again.
pub(crate) fn a_disproved_pair_keeps_trying() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let impostor = sim.machine().map_err(io_error)?;
        let executions = Executions::new(sim.clock().runtime());
        let executor = || Arc::clone(&executions) as Arc<dyn Executor + Send + Sync>;
        let left_runner = Runner::start(
            &sim,
            Some(&beacon),
            &left,
            Arc::new(NoFloor),
            executor(),
            Some(binding(LEFT_ASSISTANT)?),
        )?;
        let peer_runner = Runner::start(
            &sim,
            Some(&beacon),
            &peer,
            Arc::new(NoFloor),
            executor(),
            Some(binding(RIGHT_ASSISTANT)?),
        )?;
        left_runner.run();
        peer_runner.run();
        within(&sim, SEAM_BUDGET, async {
            loop {
                if left_runner.state().registration == Some(Registration::Registered)
                    && peer_runner.state().registration == Some(Registration::Registered)
                {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        let (left_outcome, peer_outcome) = within(&sim, SEAM_BUDGET, async {
            tokio::join!(
                left_runner
                    .machine
                    .pair(Opening::Initiate(peer.fingerprint()), Shown::accepting()),
                peer_runner
                    .machine
                    .pair(Opening::Respond, Shown::accepting()),
            )
        })
        .await?;
        if !matches!(left_outcome, Ok(Outcome::Paired { .. })) {
            return Err(format!("the initiator did not pair: {left_outcome:?}"));
        }
        if !matches!(peer_outcome, Ok(Outcome::Paired { .. })) {
            return Err(format!("the responder did not pair: {peer_outcome:?}"));
        }
        // One keeper, and it is this machine's: a keeper on the peer would send its candidate
        // list, and a dial with a list to try is not one with nowhere left to look.
        left_runner.run_peer(&peer)?;
        within(&sim, SEAM_BUDGET, async {
            loop {
                if left_runner
                    .peer_state(&peer)
                    .is_some_and(|state| state.link == Link::Up)
                {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        // The address the connection taught this machine is where the peer was. The peer moves
        // off it and a third machine takes it, so the next dial to it meets another key.
        let remembered = peer.addr();
        peer.rebind_next();
        impostor
            .rebind(remembered)
            .map_err(|error| error.to_string())?;
        impostor.trust(&left);
        // This machine's record admits the impostor's key, so the handshake completes: without
        // that, the endpoint would refuse the certificate and no key would be proved at all.
        left.records()
            .record_pairing(impostor.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        let (_closer, accepted) = closing_peer(&sim, &impostor, |_, _| Duration::from_secs(60))?;
        // The peer goes away, and its beacon registration with it: the registration belongs to
        // the connection, so nothing is left to say where the peer is.
        drop(peer_runner);
        // This machine's own news closes the live connection and wakes the keeper at once.
        left_runner.machine.network_changed();
        // The wrong key is a fact about one address, not the pair: with a beacon configured the
        // tunnel does not need the peer's registration, so the runner keeps trying. The clock is
        // walked in quarter-seconds until the dial names the tunnel it could not ask.
        let named = sim
            .clock()
            .advance_until(Duration::from_secs(400), Duration::from_millis(250), || {
                left_runner.peer_state(&peer).is_some_and(|state| {
                    matches!(
                        state.last,
                        Some(Refusal::Tunnel {
                            reason: TunnelReason::NotAsked,
                        })
                    )
                })
            })
            .await;
        let state = left_runner
            .peer_state(&peer)
            .ok_or("the machine keeps no runner for the peer")?;
        if !named {
            return Err(format!(
                "the peer runner never named the tunnel after the wrong key: it reads `{:?}` with \
                 last `{:?}` after {accepted} wrong-key dial(s)",
                state.recovery,
                state.last,
                accepted = accepted.load(std::sync::atomic::Ordering::SeqCst),
            ));
        }
        if accepted.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            return Err("no dial reached the address that answered with another key".to_owned());
        }
        // The same window the stop used to arrive in: the runner is still going, because a beacon
        // can carry a pair whose remembered address proved another key.
        sim.clock().advance(Duration::from_secs(400)).await;
        let state = left_runner
            .peer_state(&peer)
            .ok_or("the machine keeps no runner for the peer")?;
        if left_runner.any_ended() {
            return Err(format!(
                "the peer runner stopped although a beacon can carry the pair: it reads `{:?}` \
                 with last `{:?}`",
                state.recovery, state.last
            ));
        }
        if matches!(state.recovery, Recovery::Stopped { .. }) {
            return Err(format!(
                "the peer runner stopped although a beacon can carry the pair: it reads `{:?}`",
                state.recovery
            ));
        }
        Ok(())
    })
}

/// One peer's unreadable record does not stop the machine's cadence for another: the corrupt
/// record is the one the sweep visits first, and the lapsed right on the peer after it is still
/// ended.
pub(crate) fn a_cadence_fault_does_not_stop_another_peer() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let one = sim.machine().map_err(io_error)?;
        let two = sim.machine().map_err(io_error)?;
        // The sweep visits the records in key order, so the corrupt record is the one that sorts
        // first: with the defect present the sweep stops there and the peer after it never ends.
        let (corrupt, expiring) = if one.fingerprint() < two.fingerprint() {
            (one, two)
        } else {
            (two, one)
        };
        let store = machine.records();
        store
            .record_pairing(expiring.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        store
            .record_pairing(corrupt.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        let assistant = Label::new(LEFT_ASSISTANT).map_err(|error| error.to_string())?;
        let pair = Pair::new(expiring.fingerprint(), &assistant);
        machine
            .rights()?
            .grant(
                &pair,
                Capability::WORK,
                Authority::Person(person_name("egor")?),
                Some(Duration::from_secs(1)),
                NOW,
            )
            .map_err(|error| error.to_string())?;
        let runner = Runner::start(
            &sim,
            Some(&beacon),
            &machine,
            Arc::new(NoFloor),
            Executions::new(sim.clock().runtime()),
            Some(binding(LEFT_ASSISTANT)?),
        )?;
        runner.run();
        // Let the spawned cadence take its first poll, which registers its thirty-second timer.
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        // Written after the machine opened, so the open is clean and the cadence meets it.
        machine
            .storage()
            .write_record(&corrupt.fingerprint(), b"not a record")
            .map_err(io_error)?;
        // Past the one-second term and the cadence's first thirty-second round.
        sim.clock().advance(Duration::from_secs(35)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        let ended = machine
            .rights()?
            .rights(&pair)
            .map_err(|error| error.to_string())?
            .into_iter()
            .any(|right| right.capability() == Capability::WORK && right.ended_at().is_some());
        if !ended {
            return Err("one peer's unreadable record stopped another peer's expiry".to_owned());
        }
        Ok(())
    })
}

/// One peer's unreadable record does not hide the other peers: every record is read on its own,
/// and the fault is shown on the peer it belongs to.
pub(crate) fn an_unreadable_record_does_not_hide_other_peers() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let before = sim.machine().map_err(io_error)?;
        let corrupt = sim.machine().map_err(io_error)?;
        let after = sim.machine().map_err(io_error)?;
        let store = machine.records();
        for peer in [&before, &corrupt, &after] {
            store
                .record_pairing(peer.identity.public_key(), NOW)
                .map_err(|error| error.to_string())?;
        }
        let runner = Runner::start(
            &sim,
            Some(&beacon),
            &machine,
            Arc::new(NoFloor),
            Executions::new(sim.clock().runtime()),
            Some(binding(LEFT_ASSISTANT)?),
        )?;
        runner.run();
        // Written after the machine opened, so the open is clean and the read meets it.
        machine
            .storage()
            .write_record(&corrupt.fingerprint(), b"not a record")
            .map_err(io_error)?;
        let state = runner.state();
        let shown = |peer: &crate::machine::Machine| {
            state
                .peers
                .iter()
                .find(|paired| paired.peer == peer.fingerprint())
        };
        for peer in [&before, &after] {
            match shown(peer) {
                Some(paired) if paired.trouble.is_none() => {}
                other => {
                    return Err(format!(
                        "the peer beside the unreadable record reads {other:?}, not a paired peer"
                    ));
                }
            }
        }
        match shown(&corrupt) {
            Some(paired) if paired.trouble.is_some() => Ok(()),
            other => Err(format!(
                "the unreadable record reads {other:?}, not a peer with its own trouble"
            )),
        }
    })
}

/// A stop whose record can no longer be read is still a stop: the read failed, so nothing says
/// the cause has gone, and the trouble beside the state says why the record could not be read.
pub(crate) fn an_unreadable_record_keeps_a_stop() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let runtime = sim.clock().runtime();
        let left_runner = Runner::start(
            &sim,
            Some(&beacon),
            &left,
            Arc::new(NoFloor),
            Executions::new(Arc::clone(&runtime)),
            Some(binding(LEFT_ASSISTANT)?),
        )?;
        let right_runner = Runner::start(
            &sim,
            Some(&beacon),
            &right,
            Arc::new(NoFloor),
            Executions::new(runtime),
            Some(binding(RIGHT_ASSISTANT)?),
        )?;
        left_runner.run();
        right_runner.run();
        let (paired, answered) = within(&sim, SEAM_BUDGET, async {
            tokio::join!(
                left_runner
                    .machine
                    .pair(Opening::Initiate(right.fingerprint()), Shown::accepting()),
                right_runner
                    .machine
                    .pair(Opening::Respond, Shown::accepting()),
            )
        })
        .await?;
        if !matches!(paired, Ok(Outcome::Paired { .. }))
            || !matches!(answered, Ok(Outcome::Paired { .. }))
        {
            return Err(format!(
                "the machines did not pair: {paired:?} / {answered:?}"
            ));
        }
        // The runner the product holds, kept across the record going unreadable.
        let runner = left_runner.peer(&right)?;
        left_runner.run_peer(&right)?;
        within(&sim, SEAM_BUDGET, async {
            loop {
                if runner
                    .state()
                    .is_some_and(|state| state.recovery == Recovery::Connected)
                {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        left_runner
            .machine
            .rights()
            .withdraw_trust(&right.fingerprint(), person_name("egor")?, NOW)
            .map_err(|error| error.to_string())?;
        within(&sim, SEAM_BUDGET, left_runner.wait_end())
            .await?
            .ok_or("the peer runner did not end")?;
        // The record can no longer be read, which says nothing about whether the person's
        // withdrawal still holds.
        left.storage()
            .write_record(&right.fingerprint(), b"not a record")
            .map_err(io_error)?;
        let state = runner.state().ok_or("the machine is gone")?;
        if !matches!(
            state.recovery,
            Recovery::Stopped {
                cause: Refusal::TrustWithdrawn
            }
        ) {
            return Err(format!(
                "an unreadable record turned a stop into `{:?}`, not a stop that still holds",
                state.recovery
            ));
        }
        if state.trouble.is_none() {
            return Err("the unreadable record is not reported beside the stop".to_owned());
        }
        Ok(())
    })
}

/// A start-up prune a momentary fault refused is shown in the machine's state, not dropped.
pub(crate) fn a_startup_prune_fault_is_reported() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let limits = mahbot_peers::peer::Limits {
            max_failures: 3,
            attempt_lifetime: Duration::from_secs(1),
        };
        let store = machine
            .records_with(limits)
            .map_err(|error| error.to_string())?;
        store
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        store
            .begin_attempt(&peer.fingerprint(), NOW)
            .map_err(|error| error.to_string())?;
        sim.clock().advance(Duration::from_secs(10)).await;
        // Hold the records' lock across the open, so the start-up prune answers a fault of the
        // moment rather than pruning.
        let lock = machine.storage().lock_record().map_err(io_error)?;
        lock.lock().map_err(io_error)?;
        let runner = Runner::start(
            &sim,
            Some(&beacon),
            &machine,
            Arc::new(NoFloor),
            Executions::new(sim.clock().runtime()),
            Some(binding(LEFT_ASSISTANT)?),
        )?;
        lock.unlock().map_err(io_error)?;
        let trouble = runner.state().trouble;
        if !matches!(trouble, Some(Refusal::Momentary { .. })) {
            return Err(format!(
                "the start-up prune fault reads `{trouble:?}`, not a fault of the moment"
            ));
        }
        Ok(())
    })
}
