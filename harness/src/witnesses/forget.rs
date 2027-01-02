//! Forgetting a pair: the person's act that erases every record family of one peer, clears every
//! in-memory trace, ends its keeper and connection, and reports the drop of its queued messages.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahbot_peers::internals::peer::{Label, Pair, RecordError, Refusal, RightsError, codec, keys};
use mahbot_peers::peer::{
    ActionId, Deliveries, Executed, Execution, ExecutionFuture, Executor, Floor, MessageFields,
    MessageOutcomeKind, MessageOutcomeReason, MessageProvider, Outcomes, PersonName, Recovery,
    RightName, Rights, StreamHandler,
};

use crate::clock::block_on;
use crate::messages::{Collected, NOW, reference};
use crate::pairing::{self, LEFT_LABEL, RIGHT_LABEL, binding};
use crate::runner::{Runner, SEAM_BUDGET, Supplies};
use crate::sim::{Sim, poll_until, within};
use crate::streams::Accepted;

use super::peer::Shown;
use super::support::{Captured, StrErr, io_error, named, pair_secret, record_pair};

fn listed(machine: &crate::machine::Machine, prefix: &str) -> Result<Vec<String>, String> {
    machine.storage().list_keys(prefix).map_err(io_error)
}

fn expects_not_paired(result: Result<(), RightsError>, what: &str) -> Result<(), String> {
    match result {
        Err(RightsError::Refused(Refusal::NotPaired)) => Ok(()),
        other => Err(format!("{what} answered {other:?}, not not-paired")),
    }
}

fn person(name: &str) -> Result<PersonName, String> {
    PersonName::new(name).str_err()
}

/// The public machine-attached rights handle over `home`'s root: a machine opened without running
/// it, so every forget in these cases goes through the machine's own coordinator.
fn attached(sim: &Sim, home: &crate::machine::Machine) -> Result<Arc<Runner>, String> {
    Runner::start_without_executor(sim, None, home, Supplies::default(), None)
}

/// A person forgets a pair: the record and every recognised message and action key for that
/// fingerprint are erased, the identity and other pairs stay, and a second call or an unknown
/// fingerprint is refused as not paired.
pub(crate) fn forget_erases_every_family_and_keeps_the_rest() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let home = sim.machine().map_err(io_error)?;
        let partner = sim.machine().map_err(io_error)?;
        let other = sim.machine().map_err(io_error)?;
        let unseen = sim.machine().map_err(io_error)?;
        let address_only = sim.machine().map_err(io_error)?;
        let partner_id = partner.fingerprint();
        let other_id = other.fingerprint();
        let address_only_id = address_only.fingerprint();
        let store = home.records();
        record_pair(&store, &partner)?;
        record_pair(&store, &other)?;
        store
            .record_address(address_only.addr(), NOW, &store.epoch(&address_only_id))
            .str_err()?;

        let seconds = NOW.unix_seconds();
        let partner_queue = keys::message_queue(&partner_id, 1, seconds, seconds, &[1u8; 16]);
        let partner_meta = keys::message_meta(&partner_id);
        let partner_taken = keys::message_taken(&partner_id, 0);
        let partner_executed = keys::action_executed(&partner_id, 0);
        let partner_unknown = keys::action_unknown(&partner_id, 0);
        for (key, bytes) in [
            (partner_meta.clone(), codec::message_meta(2, 1)),
            (partner_queue.clone(), codec::message_queue("one", None)),
            (
                partner_taken.clone(),
                codec::message_taken(&[([1u8; 16], seconds)]),
            ),
            (
                partner_executed.clone(),
                codec::action_bucket(false, &[([2u8; 16], seconds)]),
            ),
            (
                partner_unknown.clone(),
                codec::action_bucket(true, &[([3u8; 16], seconds)]),
            ),
        ] {
            home.storage().write_key(&key, &bytes).map_err(io_error)?;
        }
        let other_meta = keys::message_meta(&other_id);
        let other_executed = keys::action_executed(&other_id, 0);
        home.storage()
            .write_key(&other_meta, &codec::message_meta(1, 0))
            .map_err(io_error)?;
        home.storage()
            .write_key(
                &other_executed,
                &codec::action_bucket(false, &[([4u8; 16], seconds)]),
            )
            .map_err(io_error)?;
        let unknown_message = format!("{}not-a-record", keys::message_peer_prefix(&partner_id));
        let unknown_action = format!("{}not-a-record", keys::action_peer_prefix(&partner_id));
        let unknown_peer = format!("{}/extra", keys::peer(&partner_id));
        for key in [&unknown_message, &unknown_action, &unknown_peer] {
            home.storage()
                .write_key(key, b"unrecognised")
                .map_err(io_error)?;
        }

        let machine = attached(&sim, &home)?;
        let rights = machine.machine.rights();
        rights.forget(&partner_id).str_err()?;
        if machine
            .machine
            .state()
            .peers
            .iter()
            .any(|peer| peer.peer == partner_id)
        {
            return Err(
                "the forgotten peer is still in the attached machine's peer list".to_owned(),
            );
        }
        if !matches!(machine.machine.peer(&partner_id), Err(Refusal::NotPaired)) {
            return Err(
                "the attached machine still answers the forgotten peer's keeper".to_owned(),
            );
        }
        let all = listed(&home, "")?;
        for kept in [
            keys::IDENTITY,
            &keys::peer(&other_id).to_string(),
            &other_meta,
            &other_executed,
            &unknown_message,
            &unknown_action,
            &unknown_peer,
        ] {
            if !all.iter().any(|key| key == kept) {
                return Err(format!("forgetting the pair erased `{kept}`"));
            }
        }
        if all
            .iter()
            .any(|key| keys::peer_of(key) == Some(partner_id) && keys::recognised(key))
        {
            return Err(format!(
                "a recognised record of the forgotten peer survived: {:?}",
                all.iter()
                    .filter(|key| keys::peer_of(key) == Some(partner_id))
                    .collect::<Vec<_>>()
            ));
        }
        if let Some(extra) = all
            .iter()
            .find(|key| **key == keys::peer(&partner_id) || **key == partner_meta)
        {
            return Err(format!("`{extra}` survived the forget"));
        }
        expects_not_paired(rights.forget(&partner_id), "a second forget")?;

        // Unpaired state left by an address fact is forgettable like a pair record.
        rights.forget(&address_only_id).str_err()?;
        if listed(&home, "")?
            .iter()
            .any(|key| keys::peer_of(key) == Some(address_only_id))
        {
            return Err("an unpaired address-fact record survived the forget".to_owned());
        }

        // A fingerprint the machine holds nothing at all for is refused as not paired.
        expects_not_paired(
            rights.forget(&unseen.fingerprint()),
            "an unknown fingerprint",
        )?;
        Ok(())
    })
}

/// Damaged peer and queue records, orphan message and action records with no peer record, and
/// keys that merely look peer-shaped: the damaged and orphan records go, the unrecognised key
/// stays and is not mistaken for the pair.
pub(crate) fn forget_takes_damaged_and_orphan_records_not_unknown_keys() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let home = sim.machine().map_err(io_error)?;
        let damaged = sim.machine().map_err(io_error)?;
        let orphan = sim.machine().map_err(io_error)?;
        let shaped = sim.machine().map_err(io_error)?;
        let damaged_id = damaged.fingerprint();
        let orphan_id = orphan.fingerprint();
        let shaped_id = shaped.fingerprint();
        let seconds = NOW.unix_seconds();

        let damaged_record = keys::peer(&damaged_id);
        home.storage()
            .write_key(&damaged_record, b"not a peer record")
            .map_err(io_error)?;
        let damaged_meta = keys::message_meta(&damaged_id);
        let damaged_queue = keys::message_queue(&damaged_id, 1, seconds, seconds, &[5u8; 16]);
        home.storage()
            .write_key(&damaged_meta, &codec::message_meta(1, 0))
            .map_err(io_error)?;
        home.storage()
            .write_key(&damaged_queue, b"not a queued record")
            .map_err(io_error)?;

        let orphan_meta = keys::message_meta(&orphan_id);
        let orphan_queue = keys::message_queue(&orphan_id, 1, seconds, seconds, &[6u8; 16]);
        let orphan_executed = keys::action_executed(&orphan_id, 0);
        home.storage()
            .write_key(&orphan_meta, &codec::message_meta(1, 0))
            .map_err(io_error)?;
        home.storage()
            .write_key(&orphan_queue, &codec::message_queue("orphan", None))
            .map_err(io_error)?;
        home.storage()
            .write_key(
                &orphan_executed,
                &codec::action_bucket(false, &[([6u8; 16], seconds)]),
            )
            .map_err(io_error)?;

        let shaped_key = format!("{}shaped", keys::message_peer_prefix(&shaped_id));
        home.storage()
            .write_key(&shaped_key, b"looks peer-shaped")
            .map_err(io_error)?;

        let outcomes = Collected::new();
        let machine = Runner::start_without_executor(
            &sim,
            None,
            &home,
            Supplies {
                outcomes: Some(Arc::clone(&outcomes) as Arc<dyn Outcomes>),
                ..Supplies::default()
            },
            None,
        )?;
        let rights = machine.machine.rights();
        let captured = Captured::default();
        let _guard = tracing::subscriber::set_default(captured.clone());
        rights.forget(&damaged_id).str_err()?;
        if listed(&home, "")?
            .iter()
            .any(|key| keys::peer_of(key) == Some(damaged_id))
        {
            return Err("a damaged peer record or its queue survived the forget".to_owned());
        }
        if !outcomes.outcomes().is_empty() {
            return Err("a damaged queue record reported an outcome it could not name".to_owned());
        }
        let events = captured.events();
        let dropped = named(&events, "message_dropped");
        let peer = format!("peer={damaged_id}");
        if !dropped
            .iter()
            .any(|fields| fields.contains(&peer) && fields.contains("reason=\"forgotten\""))
        {
            return Err(format!(
                "the damaged queue record emitted {dropped:?}, not a forgotten drop event"
            ));
        }
        rights.forget(&orphan_id).str_err()?;
        if listed(&home, "")?
            .iter()
            .any(|key| keys::peer_of(key) == Some(orphan_id))
        {
            return Err("orphan message or action records survived the forget".to_owned());
        }
        expects_not_paired(rights.forget(&shaped_id), "a peer-shaped unrecognised key")?;
        if !listed(&home, "")?.iter().any(|key| key == &shaped_key) {
            return Err("an unrecognised peer-shaped key was erased".to_owned());
        }
        Ok(())
    })
}

/// A store failure during the erase is reported, not swallowed; a retry finishes the remaining
/// keys and a further call answers not paired.
pub(crate) fn forget_reports_a_store_failure_and_a_retry_finishes() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let home = sim.machine().map_err(io_error)?;
        let partner = sim.machine().map_err(io_error)?;
        let partner_id = partner.fingerprint();
        let store = home.records();
        record_pair(&store, &partner)?;
        let seconds = NOW.unix_seconds();
        let queue = keys::message_queue(&partner_id, 1, seconds, seconds, &[8u8; 16]);
        let meta = keys::message_meta(&partner_id);
        home.storage()
            .write_key(&meta, &codec::message_meta(1, 0))
            .map_err(io_error)?;
        home.storage()
            .write_key(&queue, &codec::message_queue("queued", None))
            .map_err(io_error)?;

        let machine = attached(&sim, &home)?;
        let rights = machine.machine.rights();
        home.storage()
            .fail_deletes(&keys::message_peer_prefix(&partner_id));
        let first = rights.forget(&partner_id);
        if !matches!(first, Err(RightsError::Record(_))) {
            return Err(format!(
                "a failed delete answered {first:?}, not a record failure"
            ));
        }
        if !listed(&home, "")?.iter().any(|key| key == &queue) {
            return Err("the failed delete lost the queue record".to_owned());
        }
        home.storage().allow_all();
        rights.forget(&partner_id).str_err()?;
        if listed(&home, "")?
            .iter()
            .any(|key| keys::peer_of(key) == Some(partner_id))
        {
            return Err("a retry left a record of the forgotten peer behind".to_owned());
        }
        expects_not_paired(rights.forget(&partner_id), "a forget after the retry")?;
        Ok(())
    })
}

/// A running keeper ends as not paired, the live connection and its streams close, the queued
/// message's outcome reports the forget, nothing is delivered, and no record of the peer is left.
pub(crate) fn forget_ends_the_keeper_and_reports_queued_drops() -> Result<(), String> {
    block_on(async {
        let outcomes = Collected::new();
        let right_deliveries = Collected::new();
        let left_supplies = Supplies {
            outcomes: Some(Arc::clone(&outcomes) as Arc<dyn Outcomes>),
            ..Supplies::default()
        };
        let right_supplies = Supplies {
            deliveries: Some(Arc::clone(&right_deliveries) as Arc<dyn Deliveries>),
            ..Supplies::default()
        };
        let scaffold = pairing::scaffold()?;
        let (left_runner, right_runner) = pairing::runners(
            &scaffold,
            left_supplies,
            right_supplies,
            Some(binding(LEFT_LABEL)?),
            Some(binding(RIGHT_LABEL)?),
        )?;
        pairing::registered(&scaffold.sim, &left_runner, &right_runner).await?;
        pairing::ceremony(
            &scaffold.sim,
            &left_runner,
            &right_runner,
            Shown::accepting(),
            Shown::accepting(),
        )
        .await?;
        let left_id = scaffold.left.fingerprint();
        let right_id = scaffold.right.fingerprint();
        let queued = left_runner
            .machine
            .send(&right_id, reference("forget-this-message"))
            .str_err()?;
        let seconds = NOW.unix_seconds();
        scaffold
            .left
            .storage()
            .write_key(
                &keys::message_queue(&right_id, 2, seconds, seconds, &[12u8; 16]),
                &codec::message_queue("forget-decided", Some(MessageOutcomeReason::Invalid)),
            )
            .map_err(io_error)?;
        scaffold
            .left
            .storage()
            .write_key(
                &keys::action_executed(&right_id, 0),
                &codec::action_bucket(false, &[([9u8; 16], seconds)]),
            )
            .map_err(io_error)?;
        scaffold
            .left
            .storage()
            .write_key(
                &keys::action_unknown(&right_id, 0),
                &codec::action_bucket(true, &[([10u8; 16], seconds)]),
            )
            .map_err(io_error)?;
        scaffold
            .left
            .storage()
            .write_key(
                &keys::message_taken(&right_id, 0),
                &codec::message_taken(&[([11u8; 16], seconds)]),
            )
            .map_err(io_error)?;
        let held = left_runner.peer(&scaffold.right)?;
        left_runner.run_peer(&scaffold.right)?;

        left_runner.machine.rights().forget(&right_id).str_err()?;

        let outcomes_seen = outcomes.outcomes();
        if outcomes_seen.len() != 2 {
            return Err(format!(
                "forgetting reported {} outcomes, not the two queued messages",
                outcomes_seen.len()
            ));
        }
        let outcome = outcomes_seen
            .iter()
            .find(|outcome| outcome.reference == "forget-this-message")
            .ok_or("forgetting did not report the queued message")?;
        if outcome.peer != right_id
            || outcome.id != queued.id()
            || outcome.reason != MessageOutcomeReason::Forgotten
            || outcome.reason.kind() != MessageOutcomeKind::Dropped
        {
            return Err(format!(
                "forgetting reported {:?} for {:?}, not a forgotten drop of the queued message",
                outcome, queued
            ));
        }
        let decided = outcomes_seen
            .iter()
            .find(|outcome| outcome.reference == "forget-decided")
            .ok_or("forgetting did not report the already-decided message")?;
        if decided.reason != MessageOutcomeReason::Invalid {
            return Err(format!(
                "forgetting overwrote the recorded decision with {:?}",
                decided.reason
            ));
        }
        if !right_deliveries.is_empty() {
            return Err(format!(
                "a forgotten message was delivered: {} deliveries",
                right_deliveries.len()
            ));
        }

        let reason = within(&scaffold.sim, SEAM_BUDGET, left_runner.wait_end())
            .await?
            .ok_or("the forgotten pair's runner did not end")?;
        if reason != Refusal::NotPaired {
            return Err(format!(
                "the forgotten pair's runner ended as {reason}, not not-paired"
            ));
        }
        let state = held.state().ok_or("the held peer has no state")?;
        if !matches!(state.recovery, Recovery::Idle)
            || !matches!(state.trouble, Some(Refusal::NotPaired))
            || state.route.is_some()
            || state.last.is_some()
            || !state.held_rights.is_empty()
            || state.waiting != 0
        {
            return Err(format!(
                "a forgotten pair left {:?}, not an idle unpaired state",
                state
            ));
        }
        match left_runner.machine.peer(&right_id) {
            Err(Refusal::NotPaired) => {}
            other => return Err(format!("a forgotten pair's peer answered {other:?}")),
        }
        if left_runner
            .state()
            .peers
            .iter()
            .any(|peer| peer.peer == right_id)
        {
            return Err("the forgotten peer is still in the machine's peer list".to_owned());
        }
        if listed(&scaffold.left, "")?
            .iter()
            .any(|key| keys::peer_of(key) == Some(right_id))
        {
            return Err("a record of the forgotten peer survived".to_owned());
        }
        if !listed(&scaffold.right, keys::peer_prefix())?
            .iter()
            .any(|key| key == &keys::peer(&left_id))
        {
            return Err("forgetting one side erased the other machine's record".to_owned());
        }
        Ok(())
    })
}

/// A live stream on the forgotten pair closes with its connection, no record reappears as time
/// passes, and the machine keeps its identity.
pub(crate) fn forget_closes_a_live_stream_and_dials_nothing_more() -> Result<(), String> {
    block_on(async {
        let left_streams = Arc::new(Accepted::new());
        let right_streams = Arc::new(Accepted::new());
        let left_supplies = Supplies {
            streams: Some(Arc::clone(&left_streams) as Arc<dyn StreamHandler>),
            ..Supplies::default()
        };
        let right_supplies = Supplies {
            streams: Some(Arc::clone(&right_streams) as Arc<dyn StreamHandler>),
            ..Supplies::default()
        };
        let scaffold = pairing::scaffold()?;
        let (left_runner, right_runner) =
            pairing::paired(&scaffold, left_supplies, right_supplies).await?;
        let left_id = scaffold.left.fingerprint();
        let right_id = scaffold.right.fingerprint();
        let pair_right = Pair::new(left_id, &Label::new(RIGHT_LABEL).str_err()?);
        right_runner
            .machine
            .rights()
            .grant(
                &pair_right,
                crate::rights::take_files(),
                person("egor")?,
                None,
            )
            .str_err()?;
        let opened = within(
            &scaffold.sim,
            SEAM_BUDGET,
            left_runner.machine.stream(&right_id),
        )
        .await?
        .str_err()?;
        let _accepted = poll_until(&scaffold.sim, SEAM_BUDGET, || Ok(right_streams.take())).await?;
        let held = left_runner.peer(&scaffold.right)?;
        // The far machine's own connection handle, to see the close cause it observes.
        let far = mahbot_peers::internals::peer::traffic(&right_runner.machine, &left_id)
            .ok_or("the far machine held no live connection before the forget")?;

        left_runner.machine.rights().forget(&right_id).str_err()?;

        match within(
            &scaffold.sim,
            Duration::from_secs(30),
            far.connection().closed(),
        )
        .await?
        {
            quinn::ConnectionError::ApplicationClosed(close)
                if close.reason.as_ref() == b"the pair's connection ended" => {}
            other => {
                return Err(format!(
                    "the far machine observed {other:?}, not the neutral connection-ended cause"
                ));
            }
        }

        let mut byte = [0u8; 1];
        let read = within(
            &scaffold.sim,
            Duration::from_secs(30),
            opened.read(&mut byte),
        )
        .await?;
        if !read.is_err() {
            return Err(format!(
                "a stream on the forgotten pair answered {read:?}, not a closed-stream error"
            ));
        }
        let reason = within(&scaffold.sim, SEAM_BUDGET, left_runner.wait_end())
            .await?
            .ok_or("the forgotten pair's runner did not end")?;
        if reason != Refusal::NotPaired {
            return Err(format!(
                "the forgotten pair's runner ended as {reason}, not not-paired"
            ));
        }
        let state = held.state().ok_or("the held peer has no state")?;
        if !matches!(state.recovery, Recovery::Idle)
            || !matches!(state.trouble, Some(Refusal::NotPaired))
            || state.route.is_some()
            || !state.held_rights.is_empty()
        {
            return Err(format!("a forgotten pair left {:?}, not unpaired", state));
        }
        if listed(&scaffold.left, "")?
            .iter()
            .any(|key| keys::recognised(key) && keys::peer_of(key) == Some(right_id))
        {
            return Err("a recognised record of the forgotten peer survived".to_owned());
        }
        if scaffold
            .left
            .storage()
            .read_key(keys::IDENTITY)
            .map_err(io_error)?
            .is_none()
        {
            return Err("forgetting a pair erased the machine's identity".to_owned());
        }
        scaffold.sim.clock().advance(Duration::from_secs(120)).await;
        if left_runner
            .state()
            .peers
            .iter()
            .any(|peer| peer.peer == right_id)
            || listed(&scaffold.left, "")?
                .iter()
                .any(|key| keys::peer_of(key) == Some(right_id))
        {
            return Err("the forgotten pair came back after time passed".to_owned());
        }
        // A stream error names no protocol message; nothing was pushed to the far side by the
        // forget itself. Its own record stays as it was.
        if !listed(&scaffold.right, keys::peer_prefix())?
            .iter()
            .any(|key| key == &keys::peer(&left_id))
        {
            return Err("forgetting erased the far machine's record".to_owned());
        }
        Ok(())
    })
}

/// A forget that lands while the product's delivery callback is running: the callback finishes,
/// nothing of the message or the pair is kept, and the right machine sees the peer gone.
pub(crate) fn forget_during_a_delivery_callback_keeps_nothing() -> Result<(), String> {
    block_on(async {
        let right_deliveries = Collected::new();
        let right_supplies = Supplies {
            deliveries: Some(Arc::clone(&right_deliveries) as Arc<dyn Deliveries>),
            ..Supplies::default()
        };
        let scaffold = pairing::scaffold()?;
        let (left_runner, right_runner) =
            pairing::paired(&scaffold, Supplies::default(), right_supplies).await?;
        let left_id = scaffold.left.fingerprint();
        let right_id = scaffold.right.fingerprint();
        let pair_right = Pair::new(left_id, &Label::new(RIGHT_LABEL).str_err()?);
        right_runner
            .machine
            .rights()
            .grant(&pair_right, crate::rights::write(), person("egor")?, None)
            .str_err()?;
        let right_rights = Arc::clone(right_runner.machine.rights());
        let completed = Arc::new(std::sync::Mutex::new(None));
        let recorded = Arc::clone(&completed);
        right_deliveries.during_next_delivery(move || {
            let result = right_rights.forget(&left_id);
            *recorded.lock().expect("the forget result is not poisoned") = Some(result.is_ok());
        });
        let sent = left_runner
            .machine
            .send(&right_id, reference("forget-during-delivery"))
            .str_err()?;
        poll_until(&scaffold.sim, SEAM_BUDGET, || {
            let done = *completed.lock().expect("the forget result is not poisoned");
            Ok((done.is_some() && !right_deliveries.is_empty()).then_some(done))
        })
        .await?;
        if *completed.lock().expect("the forget result is not poisoned") != Some(true) {
            return Err("forgetting from the delivery callback did not succeed".to_owned());
        }
        let delivered = right_deliveries.deliveries();
        if delivered.len() != 1 || delivered[0].envelope.id() != sent.id() {
            return Err(format!(
                "the in-flight delivery left {} deliveries, not the one already running",
                delivered.len()
            ));
        }
        if listed(&scaffold.right, "")?
            .iter()
            .any(|key| keys::recognised(key) && keys::peer_of(key) == Some(left_id))
        {
            return Err(
                "a recognised record of the peer survived a forget during delivery".to_owned(),
            );
        }
        if right_runner
            .state()
            .peers
            .iter()
            .any(|peer| peer.peer == left_id)
        {
            return Err("the peer is still in the right machine's peer list".to_owned());
        }
        match right_runner.machine.peer(&left_id) {
            Err(Refusal::NotPaired) => {}
            other => return Err(format!("the forgotten peer answered {other:?}")),
        }
        expects_not_paired(
            right_runner.machine.rights().forget(&left_id),
            "a second forget after a delivery-time forget",
        )?;
        Ok(())
    })
}

/// A forget that lands while the host's floor is deciding a message: the offer reaches the
/// receiver, the floor's answer is overtaken, and no delivery callback starts afterwards.
pub(crate) fn forget_during_the_floor_decision_refuses_the_delivery() -> Result<(), String> {
    block_on(async {
        let right_deliveries = Collected::new();
        let floor_rights: Arc<std::sync::Mutex<Option<Arc<Rights>>>> =
            Arc::new(std::sync::Mutex::new(None));
        let fired = Arc::new(AtomicBool::new(false));
        let result = Arc::new(std::sync::Mutex::new(None));
        let cell = Arc::clone(&floor_rights);
        let floor_fired = Arc::clone(&fired);
        let floor_result = Arc::clone(&result);
        let left_fingerprint = Arc::new(std::sync::Mutex::new(
            None::<mahbot_peers::identity::Fingerprint>,
        ));
        let floor_left = Arc::clone(&left_fingerprint);
        let floor: Arc<dyn Floor> =
            Arc::new(move |_pair: &Pair, _right: &RightName| -> Option<String> {
                if !floor_fired.swap(true, Ordering::SeqCst) {
                    let rights = cell
                        .lock()
                        .expect("the floor rights are not poisoned")
                        .clone();
                    let peer = *floor_left
                        .lock()
                        .expect("the floor peer is not poisoned")
                        .as_ref()
                        .expect("the floor knows the peer");
                    if let Some(rights) = rights {
                        let outcome = rights.forget(&peer);
                        *floor_result
                            .lock()
                            .expect("the forget result is not poisoned") = Some(outcome.is_ok());
                    }
                }
                None
            });
        let right_supplies = Supplies {
            deliveries: Some(Arc::clone(&right_deliveries) as Arc<dyn Deliveries>),
            floor,
            ..Supplies::default()
        };
        let scaffold = pairing::scaffold()?;
        let (left_runner, right_runner) = pairing::runners(
            &scaffold,
            Supplies::default(),
            right_supplies,
            Some(binding(LEFT_LABEL)?),
            Some(binding(RIGHT_LABEL)?),
        )?;
        let left_id = scaffold.left.fingerprint();
        let right_id = scaffold.right.fingerprint();
        *floor_rights
            .lock()
            .expect("the floor rights are not poisoned") =
            Some(Arc::clone(right_runner.machine.rights()));
        *left_fingerprint
            .lock()
            .expect("the floor peer is not poisoned") = Some(left_id);
        pairing::registered(&scaffold.sim, &left_runner, &right_runner).await?;
        pairing::ceremony(
            &scaffold.sim,
            &left_runner,
            &right_runner,
            Shown::accepting(),
            Shown::accepting(),
        )
        .await?;
        left_runner.run_peer(&scaffold.right)?;
        right_runner.run_peer(&scaffold.left)?;
        pairing::connected(
            &scaffold.sim,
            &left_runner,
            &right_runner,
            &scaffold.left,
            &scaffold.right,
        )
        .await?;
        let pair_right = Pair::new(left_id, &Label::new(RIGHT_LABEL).str_err()?);
        right_runner
            .machine
            .rights()
            .grant(&pair_right, crate::rights::write(), person("egor")?, None)
            .str_err()?;
        left_runner
            .machine
            .send(&right_id, reference("forget-during-floor"))
            .str_err()?;
        poll_until(&scaffold.sim, SEAM_BUDGET, || {
            let done = *result.lock().expect("the forget result is not poisoned");
            Ok((done.is_some()).then_some(done))
        })
        .await?;
        if *result.lock().expect("the forget result is not poisoned") != Some(true) {
            return Err("forgetting from the floor did not succeed".to_owned());
        }
        scaffold.sim.clock().advance(Duration::from_secs(2)).await;
        if !right_deliveries.is_empty() {
            return Err(format!(
                "a message overtaken by forgetting was delivered: {} deliveries",
                right_deliveries.len()
            ));
        }
        if listed(&scaffold.right, "")?
            .iter()
            .any(|key| keys::recognised(key) && keys::peer_of(key) == Some(left_id))
        {
            return Err(
                "a recognised record of the peer survived a forget during the floor decision"
                    .to_owned(),
            );
        }
        if right_runner
            .state()
            .peers
            .iter()
            .any(|peer| peer.peer == left_id)
        {
            return Err("the peer is still in the right machine's peer list".to_owned());
        }
        Ok(())
    })
}

/// Forgetting both sides and pairing the same fingerprints again starts wholly fresh: the old
/// queue is gone, the ceremony succeeds and the new pair connects.
pub(crate) fn forget_then_pair_again_starts_fresh() -> Result<(), String> {
    block_on(async {
        let scaffold = pairing::scaffold()?;
        let (left_runner, right_runner) =
            pairing::paired(&scaffold, Supplies::default(), Supplies::default()).await?;
        let left_id = scaffold.left.fingerprint();
        let right_id = scaffold.right.fingerprint();
        left_runner
            .machine
            .send(&right_id, reference("old-before-forget"))
            .str_err()?;
        left_runner.machine.rights().forget(&right_id).str_err()?;
        right_runner.machine.rights().forget(&left_id).str_err()?;
        if !left_runner
            .machine
            .messages()
            .pending(&right_id)
            .str_err()?
            .is_empty()
        {
            return Err("the forgotten queue still held the old message".to_owned());
        }
        let _ = within(&scaffold.sim, SEAM_BUDGET, left_runner.wait_end()).await?;
        let _ = within(&scaffold.sim, SEAM_BUDGET, right_runner.wait_end()).await?;
        pairing::ceremony(
            &scaffold.sim,
            &left_runner,
            &right_runner,
            Shown::accepting(),
            Shown::accepting(),
        )
        .await?;
        left_runner.run_peer(&scaffold.right)?;
        right_runner.run_peer(&scaffold.left)?;
        pairing::connected(
            &scaffold.sim,
            &left_runner,
            &right_runner,
            &scaffold.left,
            &scaffold.right,
        )
        .await?;
        if !listed(&scaffold.left, keys::peer_prefix())?
            .iter()
            .any(|key| key == &keys::peer(&right_id))
            || !listed(&scaffold.right, keys::peer_prefix())?
                .iter()
                .any(|key| key == &keys::peer(&left_id))
        {
            return Err("pairing again after forgetting wrote no fresh record".to_owned());
        }
        Ok(())
    })
}

/// Forgetting clears a closed pair's failure counter and an unpaired pending attempt, and a stale
/// held runner answers not-paired without leaving a per-peer change signal behind.
pub(crate) fn forget_erases_closed_and_attempt_state_and_a_stale_runner() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let home = sim.machine().map_err(io_error)?;
        let closed = sim.machine().map_err(io_error)?;
        let machine_closed = sim.machine().map_err(io_error)?;
        let attempted = sim.machine().map_err(io_error)?;
        let partner = sim.machine().map_err(io_error)?;
        let store = home.records();
        let closed_id = closed.fingerprint();
        let machine_closed_id = machine_closed.fingerprint();
        let attempted_id = attempted.fingerprint();
        let partner_id = partner.fingerprint();
        record_pair(&store, &closed)?;
        record_pair(&store, &machine_closed)?;
        record_pair(&store, &partner)?;
        let max = store.limits().max_failures();
        for _ in 0..max {
            store.record_failure(&store.epoch(&closed_id)).str_err()?;
            store
                .record_failure(&store.epoch(&machine_closed_id))
                .str_err()?;
        }
        if !store.is_closed(&closed_id) || !store.is_closed(&machine_closed_id) {
            return Err("the records did not reach their failure limit".to_owned());
        }
        let machine = attached(&sim, &home)?;
        let rights = machine.machine.rights();
        rights.forget(&closed_id).str_err()?;
        if listed(&home, keys::peer_prefix())?
            .iter()
            .any(|key| key == &keys::peer(&closed_id))
        {
            return Err("a closed pair's record survived forgetting".to_owned());
        }
        // The attached machine's path clears an unpaired key's pending attempt too.
        mahbot_peers::internals::peer::begin_attempt(&machine.machine, &attempted_id, NOW)
            .str_err()?;
        if !matches!(
            mahbot_peers::internals::peer::begin_attempt(&machine.machine, &attempted_id, NOW),
            Err(RecordError::AttemptInProgress { .. })
        ) {
            return Err("the unpaired attempt was not held in memory".to_owned());
        }
        rights.forget(&attempted_id).str_err()?;
        mahbot_peers::internals::peer::begin_attempt(&machine.machine, &attempted_id, NOW)
            .str_err()?;
        rights.forget(&attempted_id).str_err()?;
        expects_not_paired(
            rights.forget(&attempted_id),
            "a second forget of a cleared pending attempt",
        )?;
        let held = machine.peer(&partner)?;
        rights.forget(&machine_closed_id).str_err()?;
        rights.forget(&partner_id).str_err()?;
        let task = tokio::spawn(held.run());
        let ended = within(&sim, SEAM_BUDGET, async { task.await.ok().flatten() }).await?;
        if ended != Some(Refusal::NotPaired) {
            return Err(format!(
                "a stale held runner ended as {ended:?}, not not-paired"
            ));
        }
        expects_not_paired(
            rights.forget(&partner_id),
            "a forget after a stale held runner",
        )?;
        let state = machine.state();
        if state.peers.iter().any(|peer| {
            peer.peer == partner_id
                || peer.peer == closed_id
                || peer.peer == machine_closed_id
                || peer.peer == attempted_id
        }) {
            return Err("a forgotten peer stayed in the machine's peer list".to_owned());
        }
        if listed(&home, "")?.iter().any(|key| {
            keys::recognised(key)
                && matches!(
                    keys::peer_of(key),
                    Some(peer)
                        if peer == closed_id
                            || peer == machine_closed_id
                            || peer == attempted_id
                            || peer == partner_id
                )
        }) {
            return Err("a forgotten peer left records behind".to_owned());
        }
        Ok(())
    })
}

/// An explicitly withdrawn pair is forgotten like any other: its record, rights and the rest of
/// its families go, and a second forget answers not paired.
pub(crate) fn forget_erases_an_explicitly_withdrawn_pair() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let home = sim.machine().map_err(io_error)?;
        let partner = sim.machine().map_err(io_error)?;
        let partner_id = partner.fingerprint();
        let store = home.records();
        record_pair(&store, &partner)?;
        let seconds = NOW.unix_seconds();
        home.storage()
            .write_key(&keys::message_meta(&partner_id), &codec::message_meta(1, 0))
            .map_err(io_error)?;
        home.storage()
            .write_key(
                &keys::action_executed(&partner_id, 0),
                &codec::action_bucket(false, &[([7u8; 16], seconds)]),
            )
            .map_err(io_error)?;
        let machine = attached(&sim, &home)?;
        let rights = machine.machine.rights();
        rights
            .withdraw_trust(&partner_id, person("egor")?)
            .str_err()?;
        rights.forget(&partner_id).str_err()?;
        expects_not_paired(
            rights.forget(&partner_id),
            "a second forget of a withdrawn pair",
        )?;
        if machine
            .state()
            .peers
            .iter()
            .any(|peer| peer.peer == partner_id)
        {
            return Err("a forgotten withdrawn pair stayed in the peer list".to_owned());
        }
        if listed(&home, "")?
            .iter()
            .any(|key| keys::recognised(key) && keys::peer_of(key) == Some(partner_id))
        {
            return Err("a forgotten withdrawn pair left recognised records behind".to_owned());
        }
        Ok(())
    })
}

/// Forgetting emits its `forgotten` event with the peer and no pair fields, because no pair is
/// left.
pub(crate) fn forget_emits_the_forgotten_event() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let home = sim.machine().map_err(io_error)?;
        let partner = sim.machine().map_err(io_error)?;
        let partner_id = partner.fingerprint();
        record_pair(&home.records(), &partner)?;
        let machine = attached(&sim, &home)?;
        let captured = Captured::default();
        let _guard = tracing::subscriber::set_default(captured.clone());
        machine.machine.rights().forget(&partner_id).str_err()?;
        let events = captured.events();
        let forgotten = named(&events, "forgotten");
        if forgotten.len() != 1 {
            return Err(format!(
                "forgetting emitted {} forgotten events, not one",
                forgotten.len()
            ));
        }
        let fields = forgotten[0];
        let peer = format!("peer={partner_id}");
        if !fields.contains("event=\"forgotten\"")
            || !fields.contains(&peer)
            || fields.contains("label=")
            || fields.contains("right=")
        {
            return Err(format!(
                "the forgotten event carried {fields:?}, not just the peer and the event name"
            ));
        }
        Ok(())
    })
}

/// A pairing that started before the forget cannot write its record after it: the captured epoch
/// is stale and the store stays empty.
pub(crate) fn forget_refuses_a_stale_pairing() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let home = sim.machine().map_err(io_error)?;
        let partner = sim.machine().map_err(io_error)?;
        let partner_id = partner.fingerprint();
        record_pair(&home.records(), &partner)?;
        let machine = attached(&sim, &home)?;
        let store = mahbot_peers::internals::peer::machine_records(&machine.machine);
        let epoch = store.epoch(&partner_id);
        machine.machine.rights().forget(&partner_id).str_err()?;
        let secret = pair_secret(&home.fingerprint(), &partner_id);
        let result = store.record_pairing(partner.identity.public_key(), NOW, &secret, &epoch);
        if !matches!(result, Err(RecordError::Unpaired { .. })) {
            return Err(format!(
                "a stale pairing write answered {result:?}, not unpaired"
            ));
        }
        if listed(&home, keys::peer_prefix())?
            .iter()
            .any(|key| key == &keys::peer(&partner_id))
        {
            return Err("a stale pairing write recreated the peer record".to_owned());
        }
        expects_not_paired(
            machine.machine.rights().forget(&partner_id),
            "a forget after a stale pairing write",
        )?;
        Ok(())
    })
}

/// A held address fact from before the forget cannot write after it: the old epoch is stale and no
/// unpaired record is left behind.
pub(crate) fn forget_refuses_a_stale_address_fact() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let home = sim.machine().map_err(io_error)?;
        let partner = sim.machine().map_err(io_error)?;
        let partner_id = partner.fingerprint();
        record_pair(&home.records(), &partner)?;
        let machine = attached(&sim, &home)?;
        let store = mahbot_peers::internals::peer::machine_records(&machine.machine);
        let epoch = store.epoch(&partner_id);
        machine.machine.rights().forget(&partner_id).str_err()?;
        let result = store.record_address(partner.addr(), NOW, &epoch);
        if !matches!(result, Err(RecordError::Unpaired { .. })) {
            return Err(format!(
                "a stale address fact answered {result:?}, not unpaired"
            ));
        }
        if listed(&home, keys::peer_prefix())?
            .iter()
            .any(|key| key == &keys::peer(&partner_id))
        {
            return Err("a stale address fact left an unpaired record behind".to_owned());
        }
        expects_not_paired(
            machine.machine.rights().forget(&partner_id),
            "a forget after a stale address fact",
        )?;
        Ok(())
    })
}

/// An action whose executor forgets the pair during its run leaves no record, no action memory and
/// no memory of the pair once the forget returns.
struct ForgettingExecutor {
    rights: Arc<Mutex<Option<Arc<Rights>>>>,
    peer: Arc<Mutex<Option<mahbot_peers::identity::Fingerprint>>>,
    result: Arc<Mutex<Option<bool>>>,
}

impl Executor for ForgettingExecutor {
    fn execute(&self, _execution: Execution) -> ExecutionFuture<'_> {
        if let Some(rights) = self
            .rights
            .lock()
            .expect("the executor rights are not poisoned")
            .clone()
        {
            let peer = *self
                .peer
                .lock()
                .expect("the executor peer is not poisoned")
                .as_ref()
                .expect("the executor knows its peer");
            let outcome = rights.forget(&peer);
            *self
                .result
                .lock()
                .expect("the executor result is not poisoned") = Some(outcome.is_ok());
        }
        Box::pin(async {
            Executed::Ran {
                result: b"ran".to_vec(),
            }
        })
    }
}

pub(crate) fn forget_during_an_action_keeps_nothing() -> Result<(), String> {
    block_on(async {
        let scaffold = pairing::scaffold()?;
        let left_id = scaffold.left.fingerprint();
        let rights = Arc::new(Mutex::new(None));
        let peer = Arc::new(Mutex::new(None));
        let result = Arc::new(Mutex::new(None));
        let executor: Arc<dyn Executor> = Arc::new(ForgettingExecutor {
            rights: Arc::clone(&rights),
            peer: Arc::clone(&peer),
            result: Arc::clone(&result),
        });
        let left_runner = pairing::runner(
            &scaffold.sim,
            &scaffold.beacon,
            &scaffold.left,
            Supplies::default(),
            Some(binding(LEFT_LABEL)?),
            &scaffold.executions,
        )?;
        let right_runner = Runner::start_with(
            &scaffold.sim,
            Some(&scaffold.beacon),
            &scaffold.right,
            Supplies::default(),
            executor,
            Some(binding(RIGHT_LABEL)?),
        )?;
        left_runner.run();
        right_runner.run();
        pairing::registered(&scaffold.sim, &left_runner, &right_runner).await?;
        pairing::ceremony(
            &scaffold.sim,
            &left_runner,
            &right_runner,
            Shown::accepting(),
            Shown::accepting(),
        )
        .await?;
        left_runner.run_peer(&scaffold.right)?;
        right_runner.run_peer(&scaffold.left)?;
        pairing::connected(
            &scaffold.sim,
            &left_runner,
            &right_runner,
            &scaffold.left,
            &scaffold.right,
        )
        .await?;
        let pair_right = Pair::new(left_id, &Label::new(RIGHT_LABEL).str_err()?);
        right_runner
            .machine
            .rights()
            .grant(&pair_right, crate::rights::work(), person("egor")?, None)
            .str_err()?;
        *rights.lock().expect("the executor rights are not poisoned") =
            Some(Arc::clone(right_runner.machine.rights()));
        *peer.lock().expect("the executor peer is not poisoned") = Some(left_id);

        let caller = Arc::clone(&left_runner.machine);
        let right_id = scaffold.right.fingerprint();
        let task = tokio::spawn(async move {
            caller
                .request(
                    &right_id,
                    ActionId::from_bytes([0x5a; 16]),
                    b"forget-during-action",
                )
                .await
        });
        let outcome = poll_until(&scaffold.sim, SEAM_BUDGET, || {
            Ok(result
                .lock()
                .expect("the executor result is not poisoned")
                .as_ref()
                .copied())
        })
        .await?;
        if !outcome {
            return Err("forgetting from the executor did not succeed".to_owned());
        }
        let _ = within(&scaffold.sim, SEAM_BUDGET, task).await;
        if listed(&scaffold.right, "")?
            .iter()
            .any(|key| keys::recognised(key) && keys::peer_of(key) == Some(left_id))
        {
            return Err(
                "a recognised record of the peer survived an action-time forget".to_owned(),
            );
        }
        if right_runner
            .machine
            .state()
            .peers
            .iter()
            .any(|peer| peer.peer == left_id)
        {
            return Err("the peer stayed in the peer list after an action-time forget".to_owned());
        }
        expects_not_paired(
            right_runner.machine.rights().forget(&left_id),
            "a second forget after an action-time forget",
        )?;
        Ok(())
    })
}

/// A queued message whose provider callback forgets the pair never leaves the queue and is never
/// delivered.
struct ForgettingProvider {
    rights: Arc<Mutex<Option<Arc<Rights>>>>,
    peer: Arc<Mutex<Option<mahbot_peers::identity::Fingerprint>>>,
    result: Arc<Mutex<Option<bool>>>,
}

impl MessageProvider for ForgettingProvider {
    fn fields(&self, _reference: &str) -> Option<MessageFields> {
        if let Some(rights) = self
            .rights
            .lock()
            .expect("the provider rights are not poisoned")
            .clone()
        {
            let peer = *self
                .peer
                .lock()
                .expect("the provider peer is not poisoned")
                .as_ref()
                .expect("the provider knows its peer");
            let outcome = rights.forget(&peer);
            *self
                .result
                .lock()
                .expect("the provider result is not poisoned") = Some(outcome.is_ok());
        }
        Some(crate::messages::text_fields("forget-during-offer"))
    }
}

pub(crate) fn forget_overtakes_an_offer() -> Result<(), String> {
    block_on(async {
        let right_deliveries = Collected::new();
        let rights = Arc::new(Mutex::new(None));
        let peer = Arc::new(Mutex::new(None));
        let result = Arc::new(Mutex::new(None));
        let provider: Arc<dyn MessageProvider> = Arc::new(ForgettingProvider {
            rights: Arc::clone(&rights),
            peer: Arc::clone(&peer),
            result: Arc::clone(&result),
        });
        let left_supplies = Supplies {
            provider: Some(provider),
            ..Supplies::default()
        };
        let right_supplies = Supplies {
            deliveries: Some(Arc::clone(&right_deliveries) as Arc<dyn Deliveries>),
            ..Supplies::default()
        };
        let scaffold = pairing::scaffold()?;
        let (left_runner, right_runner) =
            pairing::paired(&scaffold, left_supplies, right_supplies).await?;
        let right_id = scaffold.right.fingerprint();
        let pair_right = Pair::new(
            scaffold.left.fingerprint(),
            &Label::new(RIGHT_LABEL).str_err()?,
        );
        right_runner
            .machine
            .rights()
            .grant(&pair_right, crate::rights::write(), person("egor")?, None)
            .str_err()?;
        left_runner
            .machine
            .send(&right_id, reference("forget-during-offer"))
            .str_err()?;
        *rights.lock().expect("the provider rights are not poisoned") =
            Some(Arc::clone(left_runner.machine.rights()));
        *peer.lock().expect("the provider peer is not poisoned") = Some(right_id);
        let outcome = poll_until(&scaffold.sim, SEAM_BUDGET, || {
            Ok(result
                .lock()
                .expect("the provider result is not poisoned")
                .as_ref()
                .copied())
        })
        .await?;
        if !outcome {
            return Err("forgetting from the provider did not succeed".to_owned());
        }
        scaffold.sim.clock().advance(Duration::from_secs(2)).await;
        if !right_deliveries.is_empty() {
            return Err(format!(
                "a message whose offer was overtaken by forgetting was delivered: {} deliveries",
                right_deliveries.len()
            ));
        }
        if !left_runner
            .machine
            .messages()
            .pending(&right_id)
            .str_err()?
            .is_empty()
        {
            return Err("a forgotten queue still held the offered message".to_owned());
        }
        if listed(&scaffold.left, "")?
            .iter()
            .any(|key| keys::recognised(key) && keys::peer_of(key) == Some(right_id))
        {
            return Err("a record of the peer survived an offer-time forget".to_owned());
        }
        expects_not_paired(
            left_runner.machine.rights().forget(&right_id),
            "a second forget after an offer-time forget",
        )?;
        Ok(())
    })
}

/// A second forget after a successful one answers not paired, deterministically.
pub(crate) fn forget_twice_answers_not_paired() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let home = sim.machine().map_err(io_error)?;
        let partner = sim.machine().map_err(io_error)?;
        let partner_id = partner.fingerprint();
        record_pair(&home.records(), &partner)?;
        let machine = attached(&sim, &home)?;
        let rights = machine.machine.rights();
        rights.forget(&partner_id).str_err()?;
        expects_not_paired(rights.forget(&partner_id), "a second forget after success")?;
        Ok(())
    })
}

/// A forget of a fingerprint with nothing held still advances its generation: a pairing already in
/// flight for it is refused, and a second forget after a successful one answers not paired.
pub(crate) fn forget_advances_an_unseen_fingerprints_generation() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let home = sim.machine().map_err(io_error)?;
        let partner = sim.machine().map_err(io_error)?;
        let unseen = sim.machine().map_err(io_error)?;
        let partner_id = partner.fingerprint();
        let unseen_id = unseen.fingerprint();
        record_pair(&home.records(), &partner)?;
        let machine = attached(&sim, &home)?;
        let store = mahbot_peers::internals::peer::machine_records(&machine.machine);
        let epoch = store.epoch(&unseen_id);
        expects_not_paired(
            machine.machine.rights().forget(&unseen_id),
            "a forget of an unseen fingerprint",
        )?;
        let secret = pair_secret(&home.fingerprint(), &unseen_id);
        let result = store.record_pairing(unseen.identity.public_key(), NOW, &secret, &epoch);
        if !matches!(result, Err(RecordError::Unpaired { .. })) {
            return Err(format!(
                "a pairing in flight for a forgotten unseen fingerprint answered {result:?}, \
                 not unpaired"
            ));
        }
        if listed(&home, keys::peer_prefix())?
            .iter()
            .any(|key| key == &keys::peer(&unseen_id))
        {
            return Err("a stale pairing recreated the unseen fingerprint's record".to_owned());
        }
        expects_not_paired(
            machine.machine.rights().forget(&unseen_id),
            "a second forget of an unseen fingerprint",
        )?;
        machine.machine.rights().forget(&partner_id).str_err()?;
        expects_not_paired(
            machine.machine.rights().forget(&partner_id),
            "a second forget after success",
        )?;
        Ok(())
    })
}

/// The far machine still holding its pair record approaches the machine that forgot it and is
/// refused as an untrusted unknown peer, leaving nothing behind.
pub(crate) fn forget_refuses_the_far_machines_later_approach() -> Result<(), String> {
    block_on(async {
        let scaffold = pairing::scaffold()?;
        let (left_runner, right_runner) =
            pairing::paired(&scaffold, Supplies::default(), Supplies::default()).await?;
        let right_id = scaffold.right.fingerprint();
        left_runner.machine.rights().forget(&right_id).str_err()?;
        if listed(&scaffold.left, "")?
            .iter()
            .any(|key| keys::recognised(key) && keys::peer_of(key) == Some(right_id))
        {
            return Err("a recognised record of the forgotten peer survived".to_owned());
        }
        // Stop the keepers so the far machine's later approach is the handshake the case drives.
        left_runner.abort_machine();
        right_runner.abort_machine();
        left_runner.cancel_peer_and_wait().await;
        right_runner.cancel_peer_and_wait().await;
        match crate::connect::connect(&scaffold.right, &scaffold.left).await {
            Err(crate::connect::ConnectError::Connection(error)) => {
                let refusal = mahbot_peers::internals::net::refusal(&error);
                if refusal != Some(mahbot_peers::internals::tls::Refusal::Untrusted) {
                    return Err(format!(
                        "the far machine's later approach was refused as {refusal:?}, not as an \
                         untrusted unknown peer"
                    ));
                }
            }
            Ok(_) => {
                return Err("the far machine's later approach completed a handshake".to_owned());
            }
            Err(other) => {
                return Err(format!("the refusal came from the wrong layer: {other}"));
            }
        }
        if left_runner
            .machine
            .state()
            .peers
            .iter()
            .any(|peer| peer.peer == right_id)
        {
            return Err(
                "the far machine's approach put the forgotten peer back in the list".to_owned(),
            );
        }
        if right_runner.machine.state().peers.is_empty() {
            return Err("the far machine lost its own pair record".to_owned());
        }
        Ok(())
    })
}
