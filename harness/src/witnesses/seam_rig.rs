//! The seam cases that need a closed item to arrange their state.
//!
//! They set or read a record through `mahbot_peers::internals`, which no consumer can call.

use std::time::Duration;

use mahbot_peers::internals::peer::keys;
use mahbot_peers::peer::{Label, Opening, Outcome, Pair, Recovery, Refusal, Retry};

use crate::clock::block_on;
use crate::messages::NOW;
use crate::pairing::{LEFT_LABEL, RIGHT_LABEL, binding};
use crate::runner::{Runner, SEAM_BUDGET};
use crate::sim::{poll_until, within};

use super::peer::Shown;
use super::seam::person_name;
use super::support::{StrErr, io_error, record_pair, world};

pub(crate) fn startup_prunes_expired_attempts() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let store = machine.records();
        record_pair(&store, &peer)?;
        let limits = mahbot_peers::peer::Limits::default()
            .with_max_failures(3)
            .with_attempt_lifetime(Duration::from_secs(1));
        let store = machine.records_with(limits)?;
        store
            .begin_attempt(NOW, &store.epoch(&peer.fingerprint()))
            .str_err()?;
        sim.clock().advance(Duration::from_secs(10)).await;
        let _runner = Runner::bare(&sim, Some(&beacon), &machine, Some(binding(LEFT_LABEL)?))?;
        let store = machine.records_with(limits)?;
        let record = store
            .reread(&peer.fingerprint())
            .str_err()?
            .ok_or("the record went away")?;
        if record.attempt().is_some() {
            return Err("the expired attempt survived start-up".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn a_cadence_fault_does_not_stop_another_peer() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let machine = sim.machine().map_err(io_error)?;
        let one = sim.machine().map_err(io_error)?;
        let two = sim.machine().map_err(io_error)?;
        // The sweep visits the records in key order, so the corrupt record sorts first.
        let (corrupt, expiring) = if one.fingerprint() < two.fingerprint() {
            (one, two)
        } else {
            (two, one)
        };
        let store = machine.records();
        record_pair(&store, &expiring)?;
        record_pair(&store, &corrupt)?;
        let label = Label::new(LEFT_LABEL).str_err()?;
        let pair = Pair::new(expiring.fingerprint(), &label);
        machine
            .rights()?
            .grant(
                &pair,
                crate::rights::work(),
                person_name("egor")?,
                Some(Duration::from_secs(1)),
            )
            .str_err()?;
        let runner = Runner::bare(&sim, Some(&beacon), &machine, Some(binding(LEFT_LABEL)?))?;
        runner.run();
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        machine
            .storage()
            .write_record(&corrupt.fingerprint(), b"not a record")
            .map_err(io_error)?;
        sim.clock().advance(Duration::from_secs(35)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        let ended = machine
            .rights()?
            .rights(&pair)
            .str_err()?
            .into_iter()
            .any(|right| right.name() == &crate::rights::work() && right.ended_at().is_some());
        if !ended {
            return Err("one peer's unreadable record stopped another peer's expiry".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn an_unreadable_record_does_not_hide_other_peers() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let machine = sim.machine().map_err(io_error)?;
        let before = sim.machine().map_err(io_error)?;
        let corrupt = sim.machine().map_err(io_error)?;
        let after = sim.machine().map_err(io_error)?;
        let store = machine.records();
        for peer in [&before, &corrupt, &after] {
            record_pair(&store, peer)?;
        }
        machine
            .storage()
            .write_record(&corrupt.fingerprint(), b"not a record")
            .map_err(io_error)?;
        let bad_key = format!("{}not-a-peer", keys::peer_prefix());
        machine
            .root
            .write_key(&bad_key, b"not a record")
            .map_err(io_error)?;
        let runner = Runner::bare(&sim, Some(&beacon), &machine, Some(binding(LEFT_LABEL)?))?;
        runner.run();
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        let state = runner.state();
        let trouble = state
            .trouble
            .as_ref()
            .ok_or("the badly named record was not reported at open")?
            .to_string();
        if !trouble.contains(&bad_key) || !trouble.contains("deleting the record") {
            return Err(format!(
                "the badly named record reads `{trouble}`, not its record key and repair"
            ));
        }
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
            Some(paired) if paired.trouble.is_some() => {}
            other => {
                return Err(format!(
                    "the unreadable record reads {other:?}, not a peer with its own trouble"
                ));
            }
        }
        if runner.machine.peer(&before.fingerprint()).is_err() {
            return Err(
                "an intact peer was refused after opening beside a damaged record".to_owned(),
            );
        }
        runner
            .machine
            .send(
                &before.fingerprint(),
                crate::messages::reference("still here"),
            )
            .map_err(|error| {
                format!("an intact peer could not queue a message beside a damaged record: {error}")
            })?;
        let pending = runner
            .machine
            .messages()
            .pending(&before.fingerprint())
            .map_err(|error| format!("the intact peer's queue could not be read: {error}"))?;
        if pending.len() != 1 {
            return Err(format!(
                "the intact peer queued {} messages, not one",
                pending.len()
            ));
        }
        machine.root.delete_key(&bad_key).map_err(io_error)?;
        sim.clock().advance(Duration::from_secs(35)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        if let Some(trouble) = runner.state().trouble
            && trouble.to_string().contains(&bad_key)
        {
            return Err(format!(
                "deleting the badly named record left its report behind: {trouble}"
            ));
        }
        let corrupt_key = machine
            .root
            .record_name(&corrupt.fingerprint())
            .map_err(io_error)?;
        match runner.machine.peer(&corrupt.fingerprint()) {
            Err(Refusal::RecordUnusable { detail })
                if detail.contains(&corrupt_key)
                    && detail.contains("the repair is deleting the record") =>
            {
                Ok(())
            }
            other => Err(format!(
                "the damaged peer answered {other:?}, not a damaged record with its repair"
            )),
        }
    })
}

pub(crate) fn an_unreadable_record_keeps_a_stop() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_runner = Runner::bare(&sim, Some(&beacon), &left, Some(binding(LEFT_LABEL)?))?;
        let right_runner = Runner::bare(&sim, Some(&beacon), &right, Some(binding(RIGHT_LABEL)?))?;
        left_runner.run();
        right_runner.run();
        let invitation = within(&sim, SEAM_BUDGET, right_runner.machine.invitation())
            .await?
            .map_err(|error| error.to_string())?;
        let (paired, answered) = within(&sim, SEAM_BUDGET, async {
            tokio::join!(
                left_runner
                    .machine
                    .pair(Opening::Initiate(invitation.clone()), Shown::accepting()),
                right_runner
                    .machine
                    .pair(Opening::Respond(invitation), Shown::accepting()),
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
        let runner = left_runner.peer(&right)?;
        left_runner.run_peer(&right)?;
        poll_until(&sim, SEAM_BUDGET, || {
            Ok(runner
                .state()
                .is_some_and(|state| state.recovery == Recovery::Connected)
                .then_some(()))
        })
        .await?;
        let good = left
            .storage()
            .read_record(&right.fingerprint())
            .map_err(io_error)?;
        left_runner
            .machine
            .rights()
            .withdraw_trust(&right.fingerprint(), person_name("egor")?)
            .str_err()?;
        within(&sim, SEAM_BUDGET, left_runner.wait_end())
            .await?
            .ok_or("the peer runner did not end")?;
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
        // A repaired, trusted record leaves the pair idle and eligible for a keeper again.
        left.storage()
            .write_record(&right.fingerprint(), &good)
            .map_err(io_error)?;
        let repaired = runner.state().ok_or("the machine is gone")?;
        if !matches!(repaired.recovery, Recovery::Idle) {
            return Err(format!(
                "a repaired record still reads `{:?}`, not idle",
                repaired.recovery
            ));
        }
        if repaired.trouble.is_some() {
            return Err(format!(
                "a repaired record still reports `{:?}` as trouble",
                repaired.trouble
            ));
        }
        if repaired.last.is_some() {
            return Err(format!(
                "a repaired record still names `{:?}` as last",
                repaired.last
            ));
        }
        if left_runner.machine.peer(&right.fingerprint()).is_err() {
            return Err("a repaired, trusted pair refused its runner".to_owned());
        }
        // A removed record leaves the peer unpaired: a trouble and not a stop the library keeps.
        left.storage()
            .remove_record(&right.fingerprint())
            .map_err(io_error)?;
        let unpaired = runner.state().ok_or("the machine is gone")?;
        if !matches!(unpaired.recovery, Recovery::Idle) {
            return Err(format!(
                "a removed record reads `{:?}`, not idle",
                unpaired.recovery
            ));
        }
        if !matches!(unpaired.trouble, Some(Refusal::NotPaired)) {
            return Err(format!(
                "a removed record reports `{:?}`, not an unpaired pair",
                unpaired.trouble
            ));
        }
        match left_runner.machine.peer(&right.fingerprint()) {
            Err(Refusal::NotPaired) => {}
            other => {
                return Err(format!(
                    "a removed record answered {other:?}, not not-paired"
                ));
            }
        }
        Ok(())
    })
}

pub(crate) fn a_startup_prune_fault_is_reported() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let limits = mahbot_peers::peer::Limits::default()
            .with_max_failures(3)
            .with_attempt_lifetime(Duration::from_secs(1));
        let store = machine.records_with(limits)?;
        record_pair(&store, &peer)?;
        store
            .begin_attempt(NOW, &store.epoch(&peer.fingerprint()))
            .str_err()?;
        sim.clock().advance(Duration::from_secs(10)).await;
        machine.storage().fail_writes(keys::peer_prefix());
        let runner = Runner::bare(&sim, Some(&beacon), &machine, Some(binding(LEFT_LABEL)?))?;
        machine.storage().allow_all();
        let state = runner.state();
        if state
            .trouble
            .as_ref()
            .is_some_and(|trouble| trouble.to_string().contains("injected write failure"))
        {
            return Err(
                "a peer-owned start-up prune fault was repeated on MachineState.trouble".to_owned(),
            );
        }
        let trouble = state
            .peers
            .iter()
            .find(|entry| entry.peer == peer.fingerprint())
            .and_then(|entry| entry.trouble.as_ref());
        if !matches!(
            trouble,
            Some(Refusal::Momentary {
                retry: Retry::Now,
                ..
            })
        ) {
            return Err(format!(
                "the peer's start-up prune fault reads `{trouble:?}`, not a momentary store fault \
                 a retry may pass"
            ));
        }
        Ok(())
    })
}
