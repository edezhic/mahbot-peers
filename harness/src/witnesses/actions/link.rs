//! The action layer over the link: the shared connection, the wire format, the throttle, the
//! dial a request makes and what the keeper makes of it.

use std::sync::Arc;
use std::time::Duration;

use mahbot_peers::internals::net::MAX_STREAMS;
use mahbot_peers::internals::peer::actions;
use mahbot_peers::internals::peer::messages;
use mahbot_peers::internals::peer::{
    ACTION_BUDGET, ACTION_WINDOW, ActionAnswer, ActionError, ConnectFailure, EXECUTION_BUDGET,
    MAX_ACTION_BODY_BYTES, MAX_ACTIONS_PER_WINDOW, MAX_RESULT_BYTES, NoFloor, Recovery, Refusal,
    Route, Step,
};
#[cfg(unix)]
use mahbot_peers::internals::peer::{ActionId, REQUEST_RECORD_READ, Retry, TRUST_POLL};
use mahbot_peers::peer::Moment;

use crate::clock::{block_on, block_on_slow};
use crate::link::{FaultPlan, Rates};
use crate::messages::{Messaging, reference, wait_for};
use crate::sim::{Sim, within, within_by};

use super::super::connection::Managed;
use super::super::rights::{label, person};
#[cfg(unix)]
use super::super::support::Ready;
#[cfg(unix)]
use super::super::support::carries;
use super::super::support::{
    StrErr, io_error, keep_findable, main_binding, pair, pair_both, ready_without_tunnel, socket,
    spawn_keeper, wait_live, world,
};
use super::{
    ACTION_FORM, ACTION_MAGIC, LONG, NOW, PROMPT, RUN_STEP, action_field, action_frame, id,
    offer_bytes, ran_with, ready, ready_tunnelled, request, wait_for_executions,
};

pub(crate) fn a_message_and_an_action_share_one_connection() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready
            .laptop
            .rights()?
            .grant(
                &pair(&ready.main, &label("admin")?),
                crate::rights::write(),
                person("egor")?,
                None,
            )
            .str_err()?;
        sim.link().set_plan(FaultPlan::Seeded {
            seed: 7,
            rates: Rates {
                drop: 5,
                delay: 5,
                duplicate: 0,
                reorder: 10,
            },
        });
        messages::send(
            &ready.laptop_messages.messages,
            &ready.main.fingerprint(),
            reference("a message"),
        )
        .str_err()?;
        messages::send(
            &ready.main_messages.messages,
            &ready.laptop.fingerprint(),
            reference("a message"),
        )
        .str_err()?;
        ready.main_messages.executions.run(b"done");
        ready.laptop_messages.executions.run(b"other");
        ready.serve_laptop();
        ready.serve_main();
        let there = within(&sim, LONG, request(&ready, id(1), b"a command")).await??;
        if !ran_with(&there, b"done") {
            return Err(format!(
                "the action the laptop sent was answered `{there:?}`"
            ));
        }
        let back = within(
            &sim,
            LONG,
            actions::request(
                &ready.main_messages.actions,
                &ready.main_managed.connections,
                &ready.main_managed.endpoint,
                &ready.laptop.fingerprint(),
                id(2),
                b"a command",
            ),
        )
        .await?
        .str_err()?;
        if !ran_with(&back, b"other") {
            return Err(format!("the action the main sent was answered `{back:?}`"));
        }
        let delivered = wait_for(&sim, &ready.main_messages.collected, 1, LONG).await?;
        if delivered[0].text.clone() != "a message"
            || delivered[0].sender != ready.laptop.fingerprint()
        {
            return Err(format!(
                "the main's message sink was handed `{}` from {}",
                delivered[0].text, delivered[0].sender
            ));
        }
        let returned = wait_for(&sim, &ready.laptop_messages.collected, 1, LONG).await?;
        if returned[0].text.clone() != "a message" || returned[0].sender != ready.main.fingerprint()
        {
            return Err(format!(
                "the laptop's message sink was handed `{}` from {}",
                returned[0].text, returned[0].sender
            ));
        }
        let handed = wait_for_executions(&sim, &ready.main_messages.executions, 1, LONG).await?;
        if handed.len() != 1 || handed[0].id != id(1) {
            return Err(format!(
                "the main's own code was handed {} actions, not the one the laptop sent",
                handed.len()
            ));
        }
        let handed_back =
            wait_for_executions(&sim, &ready.laptop_messages.executions, 1, LONG).await?;
        if handed_back.len() != 1 || handed_back[0].id != id(2) {
            return Err(format!(
                "the laptop's own code was handed {} actions, not the one the main sent",
                handed_back.len()
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_malformed_action_is_answered_unreadable() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.main_messages.executions.run(b"done");
        ready.serve_main();
        let connection = wait_live(
            &sim,
            &ready.laptop_managed.connections,
            &ready.main.fingerprint(),
        )
        .await?;
        // A frame that declares more than the receiver reads is refused from its header alone.
        let mut oversized = ACTION_MAGIC.to_vec();
        oversized.push(ACTION_FORM);
        oversized.extend_from_slice(
            &u32::try_from(MAX_ACTION_BODY_BYTES * 2)
                .expect("twice the cap fits a u32")
                .to_be_bytes(),
        );
        let shapes = [
            action_frame(&[action_field(0x01, b"abc")]),
            action_frame(&[action_field(0x03, b"a body")]),
            oversized,
            // A body one byte over its own cap inside a frame the receiver can still read whole:
            // the body field refuses it, not the frame's length.
            action_frame(&[
                action_field(0x01, id(8).as_bytes()),
                action_field(0x03, &vec![b'x'; MAX_ACTION_BODY_BYTES + 1]),
            ]),
        ];
        for bytes in shapes {
            let answer = within(&sim, LONG, offer_bytes(&connection, &bytes)).await??;
            if answer != ActionAnswer::Unreadable {
                return Err(format!(
                    "{} bytes the receiver cannot read were answered `{answer:?}`, not unreadable",
                    bytes.len()
                ));
            }
        }
        if ready.main_messages.executions.count() != 0 {
            return Err(format!(
                "the receiver's own code was handed {} actions from frames it could not read",
                ready.main_messages.executions.count()
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_flood_of_actions_is_throttled_and_messages_are_unaffected() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.main_messages.executions.run(b"ok");
        ready.serve_main();
        // A burst of hundreds of actions in one minute is admitted and run.
        const BURST: usize = 300;
        for n in 1..=BURST {
            let outcome = within(&sim, LONG, request(&ready, id(n as u64), b"an action")).await??;
            if !ran_with(&outcome, b"ok") {
                return Err(format!(
                    "action {n} of the burst was answered `{outcome:?}`, not a run"
                ));
            }
        }
        if ready.main_messages.executions.count() != BURST {
            return Err(format!(
                "the receiver's code was handed {} actions, not the {BURST} the burst made",
                ready.main_messages.executions.count()
            ));
        }
        // Fill the rest of the receiver's window, then one real action meets its end.
        let now = ready.main_messages.moment.now();
        if actions::spend_window(
            &ready.main_messages.actions,
            &ready.laptop.fingerprint(),
            now,
            MAX_ACTIONS_PER_WINDOW,
        )
        .is_none()
        {
            return Err("the action window was not filled at its limit".to_owned());
        }
        let throttled = within(
            &sim,
            LONG,
            request(&ready, id(BURST as u64 + 1), b"one too many"),
        )
        .await??;
        let ActionAnswer::SlowDown { .. } = throttled else {
            return Err(format!(
                "the action past the window was answered `{throttled:?}`, not a slow-down"
            ));
        };
        // Only an answer that means the receiver accepted the operation is the pair's traffic.
        let traffic = ready
            .laptop_managed
            .connections
            .traffic(&ready.main.fingerprint())
            .ok_or("the pair has no live connection after the flood")?;
        if traffic.taken() != BURST as u64 || traffic.rounds() != 0 {
            return Err(format!(
                "a slow-down after {BURST} accepted actions is measured as {} takes and {} \
                 rounds, not {BURST} takes and no round",
                traffic.taken(),
                traffic.rounds()
            ));
        }
        if ready.main_messages.executions.count() != BURST {
            return Err(format!(
                "the receiver's code was handed {} actions, not the {BURST} its window allows",
                ready.main_messages.executions.count()
            ));
        }
        ready.serve_laptop();
        messages::send(
            &ready.laptop_messages.messages,
            &ready.main.fingerprint(),
            reference("a message beside the flood"),
        )
        .str_err()?;
        let delivered = wait_for(&sim, &ready.main_messages.collected, 1, LONG).await?;
        if delivered[0].text.clone() != "a message beside the flood" {
            return Err(format!(
                "the message beside the flood arrived as `{}`",
                delivered[0].text
            ));
        }
        // A new window admits another call once the minute has passed.
        ready
            .main_messages
            .moment
            .shift(ACTION_WINDOW + Duration::from_secs(1));
        let after = within(
            &sim,
            LONG,
            request(&ready, id(BURST as u64 + 2), b"after the window"),
        )
        .await??;
        if !ran_with(&after, b"ok") {
            return Err(format!(
                "an action after the window passed was answered `{after:?}`, not a run"
            ));
        }
        Ok(())
    })
}

pub(crate) fn an_action_to_a_peer_that_is_not_there_names_the_failure() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready_without_tunnel(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.keeper.abort();
        ready
            .laptop_managed
            .connections
            .disconnect(&ready.main.fingerprint());
        sim.clock().advance(Duration::from_secs(1)).await;
        sim.clock().settle().await;
        sim.link().silence(ready.main.addr());
        let before = match ready
            .laptop_managed
            .connections
            .recovery(&ready.main.fingerprint())
        {
            Recovery::Waiting { dial, .. } | Recovery::Exhausted { dials: dial, .. } => dial,
            other => {
                return Err(format!(
                    "the pair reads `{other}` before the ask, not a wait after the connection"
                ));
            }
        };
        let actions = Arc::clone(&ready.laptop_messages.actions);
        let connections = Arc::clone(&ready.laptop_managed.connections);
        let endpoint = ready.laptop_managed.endpoint.clone();
        let peer = ready.main.fingerprint();
        let asked = tokio::spawn(async move {
            actions::request(
                &actions,
                &connections,
                &endpoint,
                &peer,
                id(1),
                b"a command",
            )
            .await
        });
        let answered = within(&sim, LONG, asked)
            .await?
            .map_err(|error| format!("the request's task did not finish: {error}"))?;
        match &answered {
            Err(ActionError::Refused(Refusal::BeaconUnreachable { cause })) => {
                if cause.is_empty() {
                    return Err("the failure names no cause for the dial".to_owned());
                }
            }
            other => {
                return Err(format!(
                    "an action to a peer that is not there was answered `{other:?}`, not the \
                     pair's own failure"
                ));
            }
        }
        match ready
            .laptop_managed
            .connections
            .recovery(&ready.main.fingerprint())
        {
            Recovery::Waiting { dial, .. } if dial == before.saturating_add(1) => {}
            other => {
                return Err(format!(
                    "one ask left the pair reading `{other}`, not one more dial in the episode it \
                     already had ({before})"
                ));
            }
        }
        let marks = ready
            .laptop_messages
            .actions
            .unknown(&ready.main.fingerprint())
            .str_err()?;
        if !marks.is_empty() {
            return Err(format!(
                "an ask that never left left {} marks on the sender's memory",
                marks.len()
            ));
        }
        if ready.main_messages.executions.count() != 0 {
            return Err("an action nothing carried still ran on the receiver".to_owned());
        }
        sim.link().resume(ready.main.addr());
        Ok(())
    })
}

pub(crate) fn a_slow_execution_is_unknown_and_another_pair_is_unaffected() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        let third = sim.machine().map_err(io_error)?;
        pair_both(&ready.main, &third)?;
        let admin = label("admin")?;
        ready
            .main
            .rights()?
            .bind(&third.fingerprint(), main_binding(&admin)?)
            .str_err()?;
        ready
            .main
            .rights()?
            .grant(
                &pair(&third, &admin),
                crate::rights::work(),
                person("egor")?,
                None,
            )
            .str_err()?;
        let third_managed = Managed::start(&sim, &beacon, &third, &third.records())?;
        let third_messages = Messaging::open(&sim, &third, Arc::new(NoFloor))?;
        let _third_keeper = spawn_keeper(&third_managed, &ready.main);
        wait_live(&sim, &third_managed.connections, &ready.main.fingerprint()).await?;
        wait_live(&sim, &ready.main_managed.connections, &third.fingerprint()).await?;
        ready.serve_main();
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &third);
        ready.main_messages.executions.hold_for(
            &ready.laptop.fingerprint(),
            EXECUTION_BUDGET * 2,
            b"slow",
        );
        ready
            .main_messages
            .executions
            .run_for(&third.fingerprint(), b"fast");
        let actions = Arc::clone(&ready.laptop_messages.actions);
        let connections = Arc::clone(&ready.laptop_managed.connections);
        let endpoint = ready.laptop_managed.endpoint.clone();
        let peer = ready.main.fingerprint();
        let slow = tokio::spawn(async move {
            actions::request(
                &actions,
                &connections,
                &endpoint,
                &peer,
                id(1),
                b"a slow command",
            )
            .await
            .str_err()
        });
        wait_for_executions(&sim, &ready.main_messages.executions, 1, LONG).await?;
        let fast = within(
            &sim,
            LONG,
            actions::request(
                &third_messages.actions,
                &third_managed.connections,
                &third_managed.endpoint,
                &ready.main.fingerprint(),
                id(2),
                b"a fast command",
            ),
        )
        .await?
        .str_err()?;
        if !ran_with(&fast, b"fast") {
            return Err(format!(
                "the other pair's action was answered `{fast:?}`, not the run it asked for"
            ));
        }
        let slow = within_by(&sim, EXECUTION_BUDGET + PROMPT, RUN_STEP, slow)
            .await?
            .map_err(|error| format!("the slow request's task did not finish: {error}"))??;
        if slow != ActionAnswer::Unknown {
            return Err(format!(
                "an execution past its budget was answered `{slow:?}`, not unknown"
            ));
        }
        let marks = ready
            .laptop_messages
            .actions
            .unknown(&ready.main.fingerprint())
            .str_err()?;
        let Some(mark) = marks.iter().find(|mark| mark.id == id(1)) else {
            return Err(format!(
                "a receiver-composed unknown left no durable mark: {marks:?}"
            ));
        };
        // The mark is dated from the start of the action, not from the end of the run.
        if mark.at.unix_seconds() > NOW.unix_seconds() + 60 {
            return Err(format!(
                "the unknown mark is dated at {}, past the start of a run that spent {:?}",
                mark.at.unix_seconds(),
                EXECUTION_BUDGET
            ));
        }
        let repeat = within(&sim, LONG, request(&ready, id(1), b"a slow command")).await?;
        if repeat != Ok(ActionAnswer::Unknown) {
            return Err(format!(
                "a repeat of an unknown identifier was answered `{repeat:?}`, not unknown"
            ));
        }
        if ready.main_messages.executions.count() != 2 {
            return Err(format!(
                "a repeat of an unknown identifier was handed to the receiver's own code ({} executions)",
                ready.main_messages.executions.count()
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_damaged_action_memory_blocks_actions_and_the_service_continues()
-> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.main_messages.executions.run(b"done");
        ready.serve_main();
        let first = within(&sim, LONG, request(&ready, id(1), b"echo")).await??;
        if !ran_with(&first, b"done") {
            return Err(format!(
                "the first action was answered `{first:?}`, not a run, so the service was \
                 already failing"
            ));
        }
        let name =
            mahbot_peers::internals::peer::keys::action_executed(&ready.laptop.fingerprint(), 0);
        let damaged = b"not an action memory".to_vec();
        ready
            .main
            .root
            .write_key(&name, &damaged)
            .map_err(io_error)?;
        let asked = within(&sim, LONG, request(&ready, id(2), b"echo")).await??;
        if asked != ActionAnswer::Unknown {
            return Err(format!(
                "an action over a damaged memory was answered `{asked:?}`, not `Unknown`"
            ));
        }
        if ready.main_messages.executions.count() != 1 {
            return Err(format!(
                "the receiver's own code was handed {} actions, not the one it took before the \
                 memory was replaced",
                ready.main_messages.executions.count()
            ));
        }
        if ready
            .main
            .root
            .read_key(&name)
            .map_err(io_error)?
            .as_deref()
            != Some(damaged.as_slice())
        {
            return Err(format!(
                "the request over a damaged memory rewrote `{name}`"
            ));
        }
        // Deleting the damaged record repairs the peer: the service still runs and the next
        // action runs.
        ready.main.root.delete_key(&name).map_err(io_error)?;
        let next = within(&sim, LONG, request(&ready, id(3), b"echo")).await??;
        if !ran_with(&next, b"done") || ready.main_messages.executions.count() != 2 {
            return Err(format!(
                "the repaired service answered `{next:?}` after {} runs, not a second run",
                ready.main_messages.executions.count()
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_request_that_never_left_is_not_spent() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.serve_main();
        let connection = ready
            .laptop_managed
            .connections
            .traffic(&ready.main.fingerprint())
            .ok_or("the pair has no live connection")?
            .connection()
            .clone();
        let mut held = Vec::new();
        loop {
            match within(&sim, Duration::from_millis(100), connection.open_bi()).await {
                Ok(Ok((send, _recv))) => held.push(send),
                Ok(Err(error)) => return Err(format!("opening a stream failed: {error}")),
                Err(_) => break,
            }
            if held.len() > MAX_STREAMS as usize {
                return Err("the peer never stopped granting streams".to_owned());
            }
        }
        let refused = within_by(
            &sim,
            ACTION_BUDGET + PROMPT,
            RUN_STEP,
            request(&ready, id(1), b"a command"),
        )
        .await?;
        match refused {
            Err(error) if error.contains("may not have left") => {}
            other => {
                return Err(format!(
                    "a starved request was answered `{other:?}`, not `not sent`"
                ));
            }
        }
        let marks = ready
            .laptop_messages
            .actions
            .unknown(&ready.main.fingerprint())
            .str_err()?;
        if marks.iter().any(|mark| mark.id == id(1)) {
            return Err("a request that never left was marked unknown".to_owned());
        }
        drop(held);
        ready.main_messages.executions.run(b"done");
        let ran = within(&sim, LONG, request(&ready, id(1), b"a command")).await?;
        if !matches!(ran, Ok(ActionAnswer::Ran { .. })) {
            return Err(format!(
                "the same operation after `not sent` was answered `{ran:?}`, not a run"
            ));
        }
        if ready.main_messages.executions.count() != 1 {
            return Err(format!(
                "the receiver's own code was handed {} actions, not one",
                ready.main_messages.executions.count()
            ));
        }
        Ok(())
    })
}

/// One request has one total bound: the record read and the dial are capped at 185 seconds
/// together, and the offer that follows keeps only what is left of `ACTION_BUDGET`.
pub(crate) fn one_request_has_one_total_budget() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        let _main_presence = keep_findable(&sim, &beacon, &ready.main).await?;
        ready
            .laptop
            .records()
            .record_address(
                socket(9999),
                NOW,
                &ready.laptop.records().epoch(&ready.main.fingerprint()),
            )
            .str_err()?;
        ready
            .laptop_managed
            .connections
            .disconnect(&ready.main.fingerprint());
        ready.keeper.abort();
        sim.clock().advance(Duration::from_secs(1)).await;
        sim.clock().settle().await;
        let margin = Duration::from_secs(2);
        match within_by(
            &sim,
            ACTION_BUDGET + margin,
            RUN_STEP,
            request(&ready, id(1), b"cmd"),
        )
        .await
        {
            Ok(Ok(ActionAnswer::Unknown)) => Ok(()),
            Ok(Ok(other)) => Err(format!(
                "a request whose dial spent most of the budget was answered `{other:?}`"
            )),
            Ok(Err(error)) => Err(format!("the request failed: {error}")),
            Err(_) => Err(
                "the request outlived one ACTION_BUDGET: the dial and the answer each got a \
                 full one"
                    .to_owned(),
            ),
        }
    })
}

#[cfg(unix)]
pub(crate) fn a_transient_record_fault_defers_an_action() -> Result<(), String> {
    block_on_slow(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.serve_main();
        ready.keeper.abort();
        if let Some(live) = ready
            .laptop_managed
            .connections
            .live(&ready.main.fingerprint())
        {
            within(&sim, Duration::from_secs(10), carries(&live)).await??;
        }
        ready
            .laptop_managed
            .connections
            .disconnect(&ready.main.fingerprint());
        sim.clock().advance(Duration::from_secs(1)).await;
        sim.clock().settle().await;
        let hidden = ready
            .laptop
            .storage()
            .hide_records_dir()
            .map_err(io_error)?;
        let asked = ask(&ready, id(1));
        let spent = spend_budget(&sim, &asked).await?;
        let reserved = REQUEST_RECORD_READ;
        let rounds = reserved.as_nanos().div_ceil(TRUST_POLL.as_nanos());
        let expected = TRUST_POLL * u32::try_from(rounds).expect("the reservation is a few rounds");
        if spent != expected {
            return Err(format!(
                "an ask answered a record fault after {spent:?}, not the {expected:?} its read \
                 reserves: the reservation is not the record read's window"
            ));
        }
        let answered = asked
            .await
            .map_err(|error| format!("the request's task failed: {error}"))?;
        match &answered {
            Err(error @ ActionError::Refused(Refusal::Layer { detail, .. })) => {
                if !detail.contains("could not be read") {
                    return Err(format!(
                        "the store fault does not name the record: {detail}"
                    ));
                }
                if error.retry() != Retry::Never || !error.person_can_help() {
                    return Err(format!(
                        "a permission-denied records directory answers retry {:?}/person {}",
                        error.retry(),
                        error.person_can_help()
                    ));
                }
                let words = error.to_string();
                if !words.contains("a layer of this machine refused") {
                    return Err(format!(
                        "a store fault's sentence reads `{words}`, not as a record a person repairs"
                    ));
                }
            }
            other => {
                return Err(format!(
                    "a store fault still unread after the 30-second record-read window was \
                     answered `{other:?}`, not as a record repair naming the record"
                ));
            }
        }
        let state = ready
            .laptop_managed
            .connections
            .recovery(&ready.main.fingerprint());
        match &state {
            Recovery::Waiting {
                last: Some(ConnectFailure::RecordUnreadable { detail, .. }),
                ..
            }
            | Recovery::Exhausted {
                last: Some(ConnectFailure::RecordUnreadable { detail, .. }),
                ..
            } if detail.contains("could not be read") => {}
            Recovery::Stopped { .. } => {
                return Err(format!(
                    "a deferred fault stopped the pair: it reads `{state}`"
                ));
            }
            other => {
                return Err(format!(
                    "a store fault's recovery state reads `{other}`, not a deferred store failure \
                     naming the record"
                ));
            }
        }
        // A request whose record fault is still backing off does not read the file at its own
        // deadline: the policy's next read happens when the episode says, and the request answers
        // the fault on file without moving it.
        let started = sim.clock().now();
        let mut asked = ask(&ready, id(2));
        let first_read = match ready
            .laptop_managed
            .connections
            .recovery(&ready.main.fingerprint())
        {
            Recovery::Waiting { until, .. } | Recovery::Exhausted { until, .. } => until,
            other => {
                return Err(format!(
                    "a record fault on file reads `{other}`, not a wait for its next read"
                ));
            }
        };
        let early = sim
            .clock()
            .drive(
                first_read
                    .saturating_duration_since(started)
                    .saturating_add(Duration::from_millis(500)),
                &mut asked,
            )
            .await;
        if let Some(answered) = early {
            let answered =
                answered.map_err(|error| format!("the request's task failed: {error}"))?;
            return Err(format!(
                "an action answered a deferred record fault before its 30-second record-read \
                 window: {answered:?}"
            ));
        }
        let after_read = match ready
            .laptop_managed
            .connections
            .recovery(&ready.main.fingerprint())
        {
            Recovery::Exhausted { until, .. } | Recovery::Waiting { until, .. } => until,
            other => {
                return Err(format!(
                    "the policy's next record read left the pair reading `{other}`, not a record \
                     fault"
                ));
            }
        };
        let left = (started + reserved).saturating_duration_since(sim.clock().now());
        let early = sim
            .clock()
            .drive(left.saturating_sub(Duration::from_millis(10)), &mut asked)
            .await;
        if let Some(answered) = early {
            let answered =
                answered.map_err(|error| format!("the request's task failed: {error}"))?;
            return Err(format!(
                "an action answered a deferred record fault before its 30-second record-read \
                 window: {answered:?}"
            ));
        }
        let answered = sim
            .clock()
            .drive(Duration::from_millis(20), &mut asked)
            .await
            .ok_or("an action with a record fault on file never answered its 30-second window")?
            .map_err(|error| format!("the request's task failed: {error}"))?;
        match &answered {
            Err(ActionError::Refused(Refusal::Layer { detail, .. }))
                if detail.contains("could not be read") => {}
            other => {
                return Err(format!(
                    "an action with a store fault still on file was answered `{other:?}`, not \
                     the record-repair fault naming the record"
                ));
            }
        }
        match ready
            .laptop_managed
            .connections
            .recovery(&ready.main.fingerprint())
        {
            Recovery::Exhausted { until, .. } | Recovery::Waiting { until, .. }
                if until == after_read => {}
            other => {
                return Err(format!(
                    "an action's record-read deadline moved the episode's next read: the pair \
                     reads `{other}`, not the moment {after_read:?} the policy set"
                ));
            }
        }
        // A repaired record is picked up at the policy's next read, and the ask dials.
        let now = sim.clock().now();
        let next_read = match ready
            .laptop_managed
            .connections
            .recovery(&ready.main.fingerprint())
        {
            Recovery::Exhausted { until, .. } | Recovery::Waiting { until, .. } => until,
            other => {
                return Err(format!(
                    "the record fault left the pair reading `{other}`, not a wait for its next read"
                ));
            }
        };
        sim.clock()
            .advance(
                next_read
                    .saturating_duration_since(now)
                    .saturating_sub(Duration::from_secs(1)),
            )
            .await;
        let traced = sim.link().trace().len();
        hidden.restore().map_err(io_error)?;
        let asked = ask(&ready, id(3));
        let answered = within(&sim, LONG, asked)
            .await?
            .map_err(|error| format!("the request's task did not finish: {error}"))?;
        if !sim
            .link()
            .trace()
            .iter()
            .skip(traced)
            .any(|event| event.from == ready.laptop.addr() && event.to == ready.main.addr())
        {
            return Err(
                "the ask never dialled after the record became readable: the fault cost the \
                 dial it was asked for"
                    .to_owned(),
            );
        }
        match &answered {
            Err(ActionError::Store { .. })
            | Err(ActionError::Malformed { .. })
            | Err(ActionError::Record(_))
            | Err(ActionError::Refused(Refusal::Momentary { .. }))
            | Err(ActionError::Refused(Refusal::TrustWithdrawn))
            | Err(ActionError::Refused(Refusal::NotPaired))
            | Err(ActionError::Refused(Refusal::RecordUnusable { .. }))
            | Err(ActionError::Refused(Refusal::Layer { .. })) => {
                return Err(format!(
                    "a fault that cleared while the ask waited was still reported as a record or \
                     trust failure: {answered:?}"
                ));
            }
            _ => {}
        }
        ready
            .laptop_managed
            .connections
            .disconnect(&ready.main.fingerprint());
        sim.clock().advance(Duration::from_secs(1)).await;
        sim.clock().settle().await;
        sim.link().silence(ready.main.addr());
        let asked = ask(&ready, id(4));
        let first = within(&sim, LONG, asked)
            .await?
            .map_err(|error| format!("the request's task did not finish: {error}"))?;
        if !matches!(&first, Err(ActionError::Refused(_))) {
            return Err(format!(
                "an ask that met a silent peer was answered `{first:?}`, not the failure its \
                 dial met"
            ));
        }
        let real = match ready
            .laptop_managed
            .connections
            .recovery(&ready.main.fingerprint())
        {
            Recovery::Waiting {
                last: Some(last), ..
            }
            | Recovery::Exhausted {
                last: Some(last), ..
            } if !matches!(
                last,
                ConnectFailure::Deferred { .. } | ConnectFailure::RecordUnreadable { .. }
            ) =>
            {
                last
            }
            other => {
                return Err(format!(
                    "the ask that met a silent peer left the pair reading `{other}`, not a \
                     network failure to keep"
                ));
            }
        };
        let hidden = ready
            .laptop
            .storage()
            .hide_records_dir()
            .map_err(io_error)?;
        let asked = ask(&ready, id(5));
        spend_budget(&sim, &asked).await?;
        let answered = asked
            .await
            .map_err(|error| format!("the request's task failed: {error}"))?;
        match &answered {
            Err(ActionError::Refused(Refusal::Layer { detail, .. }))
                if detail.contains("could not be read") => {}
            other => {
                return Err(format!(
                    "a store fault over a pair whose last dial met `{real}` was answered \
                     `{other:?}`, not the record-repair fault naming the record"
                ));
            }
        }
        match ready
            .laptop_managed
            .connections
            .recovery(&ready.main.fingerprint())
        {
            Recovery::Waiting {
                last: Some(ConnectFailure::RecordUnreadable { detail, .. }),
                ..
            }
            | Recovery::Exhausted {
                last: Some(ConnectFailure::RecordUnreadable { detail, .. }),
                ..
            } if detail.contains("could not be read") => {}
            other => {
                return Err(format!(
                    "the answer named the store fault while the state reads `{other}`"
                ));
            }
        }
        // A one-shot verb reads the same record: it names the same record repair, with the same
        // retry and person-can-help answer.
        match messages::send(
            &ready.laptop_messages.messages,
            &ready.main.fingerprint(),
            reference("behind a record that cannot be read"),
        ) {
            Err(error) => {
                let words = error.to_string();
                if !error.person_can_help() || error.retry() != Retry::Never {
                    return Err(format!(
                        "a one-shot verb over a hidden record store answers retry {:?}/person {}: \
                         {words}",
                        error.retry(),
                        error.person_can_help()
                    ));
                }
                if !words.contains("could not be read") || words.contains("is not a peer record") {
                    return Err(format!(
                        "a one-shot verb over a hidden record store reads `{words}`, not a record \
                         repair naming the record"
                    ));
                }
                match Refusal::from(error) {
                    refusal @ Refusal::Layer { .. }
                        if refusal.retry() == Retry::Never
                            && refusal.person_can_help()
                            && refusal.to_string().contains("could not be read") => {}
                    other => {
                        return Err(format!(
                            "a one-shot verb over a hidden record store was refused as `{other:?}`, \
                             not as a record repair naming the record"
                        ));
                    }
                }
            }
            Ok(_) => {
                return Err("a message was queued over a record the OS refused to read".to_owned());
            }
        }
        hidden.restore().map_err(io_error)?;
        Ok(())
    })
}

/// A run that spends nearly the whole execution budget completes with its result on the direct
/// route and on the beacon tunnel: a tunnel that keeps carrying traffic has no maximum lifetime.
pub(crate) fn a_run_of_nearly_the_execution_budget_completes_on_either_route() -> Result<(), String>
{
    block_on(async {
        near_budget(false).await?;
        near_budget(true).await
    })
}

async fn near_budget(tunnel: bool) -> Result<(), String> {
    let (sim, beacon) = world()?;
    let ready = if tunnel {
        ready_tunnelled(&sim, &beacon, Arc::new(NoFloor)).await?
    } else {
        ready(&sim, &beacon, Arc::new(NoFloor)).await?
    };
    let held = EXECUTION_BUDGET - Duration::from_mins(1);
    let expected = if tunnel { Route::Beacon } else { Route::Direct };
    let route = ready
        .laptop_managed
        .connections
        .route(&ready.main.fingerprint());
    if route != Some(expected) {
        return Err(format!(
            "the pair was on route {route:?}, not {expected:?}, before the long run began"
        ));
    }
    ready
        .main_messages
        .executions
        .hold(held, b"nearly the whole budget");
    ready.serve_main();
    let ran = within_by(
        &sim,
        ACTION_BUDGET + PROMPT,
        RUN_STEP,
        request(&ready, id(1), b"a long command"),
    )
    .await??;
    if !ran_with(&ran, b"nearly the whole budget") {
        return Err(format!(
            "a run of {held:?} over the {expected:?} route was answered `{ran:?}`, not its result"
        ));
    }
    if ready
        .laptop_managed
        .connections
        .route(&ready.main.fingerprint())
        != Some(expected)
    {
        return Err(format!(
            "the {expected:?} route changed while the long run was going"
        ));
    }
    Ok(())
}

async fn large_action(sim: &Sim, ready: &Ready, route: &str, slow: bool) -> Result<(), String> {
    let result = vec![b'r'; MAX_RESULT_BYTES];
    let body = vec![b'q'; MAX_ACTION_BODY_BYTES];
    ready.main_messages.executions.run(result.clone());
    ready.serve_main();
    let ran = if slow {
        // Four seconds each way keeps the first bytes inside the shared prefix budget and makes
        // the four-mebibyte exchange outlast the shared request budget.
        sim.link()
            .set_plan(FaultPlan::Latency(Duration::from_secs(4)));
        let started = sim.clock().elapsed();
        let ran = within_by(
            sim,
            Duration::from_mins(5),
            Duration::from_secs(1),
            request(ready, id(1), &body),
        )
        .await??;
        if sim.clock().elapsed().saturating_sub(started) < Duration::from_secs(11) {
            return Err(
                "the slow path crossed faster than the shared ten-second request budget: the \
                 case proves nothing about the action's own allowance"
                    .to_owned(),
            );
        }
        ran
    } else {
        within(sim, Duration::from_mins(1), request(ready, id(1), &body)).await??
    };
    if !ran_with(&ran, &result) {
        return Err(format!(
            "a large action over {route} was answered `{ran:?}`, not its result"
        ));
    }
    let handed = ready.main_messages.executions.handed();
    let Some(one) = handed.last() else {
        return Err("the receiver's code was handed no action".to_owned());
    };
    if one.body != body {
        return Err(format!(
            "the body over {route} arrived as {} bytes, not {}",
            one.body.len(),
            body.len()
        ));
    }
    Ok(())
}

/// A four-mebibyte body and result cross a slow path: the action's own read and write allowances
/// outlast the shared ten-second request budget.
pub(crate) fn a_large_action_crosses_a_slow_path() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        large_action(&sim, &ready, "a slow path", true).await
    })
}

/// A four-mebibyte body and result cross the beacon tunnel: the carried connection carries the
/// whole action frame each way.
pub(crate) fn a_large_action_crosses_the_tunnel() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready_tunnelled(&sim, &beacon, Arc::new(NoFloor)).await?;
        large_action(&sim, &ready, "the tunnel", false).await
    })
}

/// A peer without "work on me" is refused before its body is read: the answer arrives while the
/// four-mebibyte body it declared is still unsent.
pub(crate) fn an_unpermitted_peer_is_refused_before_its_body_is_read() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.serve_main();
        let pair = pair(&ready.laptop, &label("admin")?);
        ready
            .main
            .rights()?
            .withdraw(&pair, crate::rights::work(), person("egor")?)
            .str_err()?;
        let connection = wait_live(
            &sim,
            &ready.laptop_managed.connections,
            &ready.main.fingerprint(),
        )
        .await?;
        let (mut send, mut recv) = connection
            .open_bi()
            .await
            .map_err(|error| format!("the pair opened no stream: {error}"))?;
        let id_field = action_field(0x01, id(7).as_bytes());
        let body_len = id_field.len() + 5 + MAX_ACTION_BODY_BYTES;
        let mut header = ACTION_MAGIC.to_vec();
        header.push(ACTION_FORM);
        header.extend_from_slice(
            &u32::try_from(body_len)
                .expect("the declared body fits a u32")
                .to_be_bytes(),
        );
        header.extend_from_slice(&id_field);
        header.push(0x03);
        header.extend_from_slice(
            &u32::try_from(MAX_ACTION_BODY_BYTES)
                .expect("the body cap fits a u32")
                .to_be_bytes(),
        );
        header.extend_from_slice(&[b'x'; 16]);
        send.write_all(&header)
            .await
            .map_err(|error| format!("the header did not go out: {error}"))?;
        // The body is never sent: a receiver that read it before deciding would not answer.
        let bytes = within(
            &sim,
            Duration::from_secs(2),
            recv.read_to_end(actions::ANSWER_BYTES),
        )
        .await?
        .map_err(|error| format!("the refusal did not come back: {error}"))?;
        let answer = actions::decode_answer(&bytes).str_err()?;
        match answer {
            ActionAnswer::Refused {
                step: Step::Right, ..
            } => {}
            other => {
                return Err(format!(
                    "an unpermitted peer with an unsent body was answered `{other:?}`, not a \
                     refusal at the right"
                ));
            }
        }
        if ready.main_messages.executions.count() != 0 {
            return Err("an unpermitted peer's action reached the executor".to_owned());
        }
        Ok(())
    })
}

#[cfg(unix)]
fn ask(ready: &Ready, id: ActionId) -> tokio::task::JoinHandle<Result<ActionAnswer, ActionError>> {
    let actions = Arc::clone(&ready.laptop_messages.actions);
    let connections = Arc::clone(&ready.laptop_managed.connections);
    let endpoint = ready.laptop_managed.endpoint.clone();
    let peer = ready.main.fingerprint();
    tokio::spawn(async move {
        actions::request(&actions, &connections, &endpoint, &peer, id, b"a command").await
    })
}

#[cfg(unix)]
async fn spend_budget(
    sim: &Sim,
    asked: &tokio::task::JoinHandle<Result<ActionAnswer, ActionError>>,
) -> Result<Duration, String> {
    tokio::task::yield_now().await;
    let mut spent = Duration::ZERO;
    while !asked.is_finished() {
        if spent > ACTION_BUDGET + 2 * TRUST_POLL {
            return Err(format!(
                "an action was still waiting {spent:?} after a record fault it never read: the \
                 budget is not the one the record read shares"
            ));
        }
        sim.clock().advance(TRUST_POLL).await;
        tokio::task::yield_now().await;
        spent += TRUST_POLL;
    }
    Ok(spent)
}
