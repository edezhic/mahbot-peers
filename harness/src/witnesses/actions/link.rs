//! The action layer over the link: the connection it shares with messages, the format's own
//! answers on the wire, the throttle, the beacon's silence, the dial a request makes, and what
//! the keeper makes of a dial that carried an action.
//!
//! Every case runs over the simulated link and the injected clock, and every execution is read
//! from the [`Executions`](crate::actions::Executions) rig the machine's layer was built with.
//! An action travels over the pair's own direct connection, on the same stream reader a message
//! uses; nothing here opens a socket or starts a process.
//!
//! # What a case may not assume
//!
//! The layer reads no clock, so a window or a budget is measured in [`NOW`] plus the virtual
//! time the case has moved, and a case that advances the clock advances it for both machines.
//! A dial is slow only because the link is: silencing an address is what makes a request wait,
//! never a sleep.

use std::sync::Arc;
use std::time::Duration;

use mahbot_peers::internals::peer::actions;
use mahbot_peers::internals::peer::messages;
use mahbot_peers::internals::peer::{
    ACTION_BUDGET, Act, ActionAnswer, ActionError, Capability, ConnectFailure, EXECUTION_BUDGET,
    MAX_ACTION_BODY_BYTES, MAX_ACTIONS_PER_WINDOW, NoFloor, Recovery, Refusal,
};
#[cfg(unix)]
use mahbot_peers::internals::peer::{ActionId, DIAL_BUDGET, TRUST_POLL};

use crate::beacon::TestBeacon;
use crate::clock::{block_on, block_on_slow};
use crate::link::{FaultPlan, Rates};
use crate::messages::{Messaging, wait_for};
use crate::sim::{Sim, within};

use super::super::connection::Managed;
use super::super::rights::{label, person};
#[cfg(unix)]
use super::super::support::Ready;
#[cfg(unix)]
use super::super::support::carries;
use super::super::support::{
    field, io_error, keep_findable, main_binding, pair, ready_without_tunnel, single_ending,
    socket, spawn_keeper, wait_live,
};
use super::{
    ACTION_FORM, ACTION_MAGIC, LONG, NOW, id, offer_bytes, ran_with, ready, request,
    wait_for_executions,
};

/// A request frame: the magic, this build's version and the fields a case writes.
fn frame(fields: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = ACTION_MAGIC.to_vec();
    bytes.push(ACTION_FORM);
    for field in fields {
        bytes.extend_from_slice(field);
    }
    bytes
}

/// A message and an action travel the one connection the pair holds, in both directions, over
/// a link that drops and reorders: the receiver's message sink is handed the message and its
/// executor the action, and neither is taken for the other.
pub(crate) fn a_message_and_an_action_share_one_connection() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        // The laptop's claim names the main's pair; "write to me" on that side is what lets
        // the main's message reach the laptop, the same right the receiver's decision asks.
        ready
            .laptop
            .rights()?
            .grant(
                &pair(&ready.main, &label("admin")?),
                Capability::WRITE,
                person("egor")?,
                None,
            )
            .map_err(|error| error.to_string())?;
        // Losses and reordering on the one connection both layers use.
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
            b"a message",
        )
        .map_err(|error| error.to_string())?;
        messages::send(
            &ready.main_messages.messages,
            &ready.laptop.fingerprint(),
            b"a message",
        )
        .map_err(|error| error.to_string())?;
        ready.main_messages.executions.run(b"done");
        ready.laptop_messages.executions.run(b"other");
        ready
            .laptop_messages
            .serve(&ready.laptop_managed.connections, &ready.main);
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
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
        .map_err(|error| error.to_string())?;
        if !ran_with(&back, b"other") {
            return Err(format!("the action the main sent was answered `{back:?}`"));
        }
        let delivered = wait_for(&sim, &ready.main_messages.collected, 1, LONG).await?;
        if delivered[0].body != b"a message" || delivered[0].sender != ready.laptop.fingerprint() {
            return Err(format!(
                "the main's message sink was handed `{}` from {}",
                String::from_utf8_lossy(&delivered[0].body),
                delivered[0].sender
            ));
        }
        let returned = wait_for(&sim, &ready.laptop_messages.collected, 1, LONG).await?;
        if returned[0].body != b"a message" || returned[0].sender != ready.main.fingerprint() {
            return Err(format!(
                "the laptop's message sink was handed `{}` from {}",
                String::from_utf8_lossy(&returned[0].body),
                returned[0].sender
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

/// A request the receiver cannot read is answered unreadable and runs nothing: an identifier
/// that is not sixteen bytes, a frame with no kind, a frame longer than the frame cap and a body
/// over its own cap inside a frame that is short enough are each refused by name, and the
/// receiver's own code is handed nothing.
pub(crate) fn a_malformed_action_is_answered_unreadable() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.main_messages.executions.run(b"done");
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let connection = wait_live(
            &sim,
            &ready.laptop_managed.connections,
            &ready.main.fingerprint(),
        )
        .await?;
        // The identifier must be sixteen bytes, the kind is required, and the frame is read
        // whole or not at all.
        let mut oversized = ACTION_MAGIC.to_vec();
        oversized.push(ACTION_FORM);
        oversized.extend_from_slice(&vec![b'x'; MAX_ACTION_BODY_BYTES * 2]);
        let shapes = [
            frame(&[field(0x01, b"abc")]),
            frame(&[field(0x01, id(9).as_bytes()), field(0x03, b"a body")]),
            oversized,
            // A body one byte over its own cap, inside a frame the receiver can still read
            // whole: the body field refuses it, not the frame's length.
            frame(&[
                field(0x01, id(8).as_bytes()),
                field(0x02, &[1]),
                field(0x03, &vec![b'x'; MAX_ACTION_BODY_BYTES + 1]),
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
        let entries = ready
            .main
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?;
        if entries
            .iter()
            .any(|entry| matches!(entry.act, Act::ActionExecuted { .. }))
        {
            return Err("an action nobody could read was recorded as executed".to_owned());
        }
        Ok(())
    })
}

/// A flood of actions is throttled with a delay the sender is told, and the same peer's
/// messages are unaffected: the window is the action layer's own, so a throttle there is not
/// a message refused.
pub(crate) fn a_flood_of_actions_is_throttled_and_messages_are_unaffected() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.main_messages.executions.run(b"ok");
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let allowed = MAX_ACTIONS_PER_WINDOW as usize;
        for n in 1..=allowed {
            let outcome = within(&sim, LONG, request(&ready, id(n as u64), b"an action")).await??;
            if !ran_with(&outcome, b"ok") {
                return Err(format!(
                    "action {n} of the window was answered `{outcome:?}`, not a run"
                ));
            }
        }
        let throttled = within(
            &sim,
            LONG,
            request(&ready, id(allowed as u64 + 1), b"an action"),
        )
        .await??;
        let ActionAnswer::SlowDown { .. } = throttled else {
            return Err(format!(
                "the action past the window was answered `{throttled:?}`, not a slow-down"
            ));
        };
        // Only an answer that means the receiver accepted the operation is the pair's traffic.
        // The slow-down took nothing, so the take count stays at the actions that ran.
        let traffic = ready
            .laptop_managed
            .connections
            .traffic(&ready.main.fingerprint())
            .ok_or("the pair has no live connection after the flood")?;
        if traffic.taken() != allowed as u64 || traffic.rounds() != 0 {
            return Err(format!(
                "a slow-down after {allowed} accepted actions is measured as {} takes and {} rounds, not {allowed} takes and no round",
                traffic.taken(),
                traffic.rounds()
            ));
        }
        if ready.main_messages.executions.count() != allowed {
            return Err(format!(
                "the receiver's code was handed {} actions, not the {allowed} its window allows",
                ready.main_messages.executions.count()
            ));
        }
        // The message layer counts its own window, so the flood of actions leaves a message
        // beside it untouched.
        ready
            .laptop_messages
            .serve(&ready.laptop_managed.connections, &ready.main);
        messages::send(
            &ready.laptop_messages.messages,
            &ready.main.fingerprint(),
            b"a message beside the flood",
        )
        .map_err(|error| error.to_string())?;
        let delivered = wait_for(&sim, &ready.main_messages.collected, 1, LONG).await?;
        if delivered[0].body != b"a message beside the flood" {
            return Err(format!(
                "the message beside the flood arrived as `{}`",
                String::from_utf8_lossy(&delivered[0].body)
            ));
        }
        let entries = ready
            .laptop
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?;
        if entries
            .iter()
            .any(|entry| matches!(entry.act, Act::MessageRefused { .. }))
        {
            return Err("a throttle of actions was recorded as a message refusal".to_owned());
        }
        Ok(())
    })
}

/// An action a person asks for against a peer that is not there is answered with the pair's
/// own failure, and the ask costs one dial rather than a dial a second.
///
/// The pair's connection is taken away and the peer's address is silenced, so the ask's dial
/// spends the connect budget and reports that the beacon could not be reached with the address
/// named: the answer is `ActionError::Refused` naming that failure — not a bare "nothing was
/// ready" — and the pair made the one dial, which is what the layer's wait on the policy's own
/// moment is for.
///
/// The dialling machine's manager is built with no beacon of its own and no presence, so the
/// tunnel stage never runs and the direct answer stands.
pub(crate) fn an_action_to_a_peer_that_is_not_there_names_the_failure() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let ready = ready_without_tunnel(&sim, &beacon, Arc::new(NoFloor)).await?;
        // The ask is the only dialer, so the dials the pair makes are the ones it spent.
        ready.keeper.abort();
        ready
            .laptop_managed
            .connections
            .disconnect(&ready.main.fingerprint());
        sim.clock().advance(Duration::from_secs(1)).await;
        sim.clock().settle().await;
        // Nothing addressed to the peer arrives, and no registration names it either.
        sim.link().silence(ready.main.addr());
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
        // One dial, not one a second: the ask waited on the policy's own moment instead of
        // polling with a dial each time.
        match ready
            .laptop_managed
            .connections
            .recovery(&ready.main.fingerprint())
        {
            Recovery::Waiting { dial: 1, .. } => {}
            other => {
                return Err(format!(
                    "one ask left the pair reading `{other}`, not the one dial it made"
                ));
            }
        }
        let marks = ready
            .laptop_messages
            .actions
            .unknown(&ready.main.fingerprint())
            .map_err(|error| error.to_string())?;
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

/// A slow execution is unknown to its own sender and does not hold the pair: another pair's
/// action runs on the same machine while the first is still running, and the first is answered
/// unknown when its budget passes.
pub(crate) fn a_slow_execution_is_unknown_and_another_pair_is_unaffected() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        // A third machine paired with the main by records alone.
        let third = sim.machine().map_err(io_error)?;
        ready
            .main
            .records()
            .record_pairing(third.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        ready
            .main
            .records()
            .record_address(&third.fingerprint(), third.addr(), NOW)
            .map_err(|error| error.to_string())?;
        third
            .records()
            .record_pairing(ready.main.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        third
            .records()
            .record_address(&ready.main.fingerprint(), ready.main.addr(), NOW)
            .map_err(|error| error.to_string())?;
        let admin = label("admin")?;
        ready
            .main
            .rights()?
            .bind(&third.fingerprint(), main_binding(&admin)?)
            .map_err(|error| error.to_string())?;
        ready
            .main
            .rights()?
            .grant(
                &pair(&third, &admin),
                Capability::WORK,
                person("egor")?,
                None,
            )
            .map_err(|error| error.to_string())?;
        let third_managed = Managed::start(&sim, &beacon, &third, &third.records())?;
        let third_messages = Messaging::open(&sim, &third, Arc::new(NoFloor))?;
        let _third_keeper = spawn_keeper(&third_managed, &ready.main);
        wait_live(&sim, &third_managed.connections, &ready.main.fingerprint()).await?;
        wait_live(&sim, &ready.main_managed.connections, &third.fingerprint()).await?;
        // The main answers both peers, one service each.
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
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
        // The laptop's action is running when the third's arrives, and the third's is answered
        // while the laptop's is still running.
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
            .map_err(|error| error.to_string())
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
        .map_err(|error| error.to_string())?;
        if !ran_with(&fast, b"fast") {
            return Err(format!(
                "the other pair's action was answered `{fast:?}`, not the run it asked for"
            ));
        }
        // The execution outlived its bound: the receiver answers unknown, which is what the
        // sender is told.
        let slow = within(&sim, EXECUTION_BUDGET + Duration::from_secs(10), slow)
            .await?
            .map_err(|error| format!("the slow request's task did not finish: {error}"))??;
        if slow != ActionAnswer::Unknown {
            return Err(format!(
                "an execution past its budget was answered `{slow:?}`, not unknown"
            ));
        }
        // The receiver could not say whether it ran, so the sender keeps the durable mark: a
        // restart still shows it, and the crate never offers the identifier again by itself.
        let marks = ready
            .laptop_messages
            .actions
            .unknown(&ready.main.fingerprint())
            .map_err(|error| error.to_string())?;
        if !marks.iter().any(|mark| mark.id == id(1)) {
            return Err(format!(
                "a receiver-composed unknown left no durable mark: {marks:?}"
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

/// An action memory that cannot be read ends the service: a memory replaced by bytes that are
/// not one is not an empty memory, so the service stops and hands back the refusal instead of
/// running the action as if nothing had been executed here.
pub(crate) fn an_action_memory_that_cannot_be_read_ends_the_service() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.main_messages.executions.run(b"done");
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let first = within(&sim, LONG, request(&ready, id(1), b"echo")).await??;
        if !ran_with(&first, b"done") {
            return Err(format!(
                "the first action was answered `{first:?}`, not a run, so the service was \
                 already failing"
            ));
        }
        // The memory is replaced by bytes that are not one, as a damaged file or a lost restore
        // leaves it.
        let name = ready
            .main
            .root
            .action_name(&ready.laptop.fingerprint())
            .map_err(io_error)?;
        ready
            .main
            .root
            .write_action(&ready.laptop.fingerprint(), b"not an action memory")
            .map_err(io_error)?;
        // The second request is answered nothing: the receiver's service ends on the file.
        let actions = Arc::clone(&ready.laptop_messages.actions);
        let connections = Arc::clone(&ready.laptop_managed.connections);
        let endpoint = ready.laptop_managed.endpoint.clone();
        let peer = ready.main.fingerprint();
        let asked = tokio::spawn(async move {
            actions::request(&actions, &connections, &endpoint, &peer, id(2), b"echo")
                .await
                .map_err(|error| error.to_string())
        });
        let ending = single_ending(&sim, &ready.main_messages, LONG).await?;
        let Err(text) = ending else {
            return Err("a memory that cannot be read ended the service cleanly".to_owned());
        };
        if !text.contains("is not an action memory") || !text.contains(&name) {
            return Err(format!(
                "the service's ending does not name {name}: `{text}`"
            ));
        }
        if ready.main_messages.executions.count() != 1 {
            return Err(format!(
                "the receiver's own code was handed {} actions, not the one it took before the \
                 memory was replaced",
                ready.main_messages.executions.count()
            ));
        }
        asked.abort();
        Ok(())
    })
}

/// A request that never got onto the wire is `not sent`, and this layer keeps no mark for it:
/// the peer's stream credit is exhausted, so the stream cannot be opened before the budget
/// passes; once the credit is back, the same operation runs.
pub(crate) fn a_request_that_never_left_is_not_spent() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        // The receiving machine serves throughout: the claim is about the peer's stream credit,
        // not about a peer that is not listening.
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let connection = ready
            .laptop_managed
            .connections
            .traffic(&ready.main.fingerprint())
            .ok_or("the pair has no live connection")?
            .connection()
            .clone();
        // Hold every bidirectional stream the peer grants; the request's own `open_bi` then
        // waits, and the layer gives up before a byte is written. The ceiling keeps a peer that
        // never stops granting streams from turning this into an unbounded loop.
        let mut held = Vec::new();
        loop {
            match within(&sim, Duration::from_millis(100), connection.open_bi()).await {
                Ok(Ok((send, _recv))) => held.push(send),
                Ok(Err(error)) => return Err(format!("opening a stream failed: {error}")),
                Err(_) => break,
            }
            if held.len() > 1000 {
                return Err("the peer never stopped granting streams".to_owned());
            }
        }
        let refused = within(&sim, LONG, request(&ready, id(1), b"a command")).await?;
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
            .map_err(|error| error.to_string())?;
        if marks.iter().any(|mark| mark.id == id(1)) {
            return Err("a request that never left was marked unknown".to_owned());
        }
        // The receiver drains the held streams, and the same operation then runs.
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

/// One request has one total bound: a dial that spends its connect bound on a dead address
/// leaves the offer only the rest of `ACTION_BUDGET`, so the answer is unknown at the budget's
/// end rather than after another full one.
pub(crate) fn one_request_has_one_total_budget() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        // The main is registered, so the dial after the dead address can find its live one.
        let _main_presence = keep_findable(&sim, &beacon, &ready.main).await?;
        // The laptop's only remembered address for the main is dead: the dial spends its whole
        // connect bound on it before the beacon names the live one.
        ready
            .laptop
            .records()
            .record_address(&ready.main.fingerprint(), socket(9999), NOW)
            .map_err(|error| error.to_string())?;
        ready
            .laptop_managed
            .connections
            .disconnect(&ready.main.fingerprint());
        ready.keeper.abort();
        sim.clock().advance(Duration::from_secs(1)).await;
        sim.clock().settle().await;
        // The main's inbox is not served, so the answer never comes: the read gets only what the
        // one budget has left, and the request resolves at the budget's end. A per-phase budget
        // would resolve after the dial's own bound on top of it. The margin only has to absorb
        // the clock's 10 ms steps, and is far below the manager's dial bound (`connect.rs`'s
        // 10 s), which is what a per-phase budget spends before its second one.
        let margin = Duration::from_secs(1);
        match within(&sim, ACTION_BUDGET + margin, request(&ready, id(1), b"cmd")).await {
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

/// A record read the operating system refused defers an action's dial; it does not fail it.
///
/// The records directory is replaced by a regular file, so every record read under the laptop's
/// root fails the way an operating-system fault does on a unix host, and the read the ask needs
/// before anything is dialled meets it. Three outcomes are observed, in order. A fault still
/// unread when the ask's last dial-length of [`ACTION_BUDGET`] begins is answered as
/// [`ActionError::Connect`] carrying [`ConnectFailure::Deferred`] that names the record, and the
/// pair is not stopped by it. A fault that clears inside the budget is not reported to the person
/// as a trust failure: the ask waits a round, the next read finds trust, and the request goes on
/// to the dial. And over a pair whose last dial met a network failure, the same fault is answered
/// with that failure rather than the deferral, in the answer and in the state the product reads.
#[cfg(unix)]
pub(crate) fn a_transient_record_fault_defers_an_action() -> Result<(), String> {
    // The case drives a dial's whole budget and then a request's, a few milliseconds of virtual
    // time at a step, so its poll count is the walk it does rather than a spin.
    block_on_slow(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        let record = ready
            .laptop
            .storage()
            .record_name(&ready.main.fingerprint())
            .map_err(io_error)?;
        // The ask is the only dialer, so what the pair does is what the ask made it do.
        ready.keeper.abort();
        // The pair writes a word on the connection before it is closed, so its loss is a
        // connection the pair used and leaves no failure of its own in the state: what the ask is
        // answered with is the record fault, not a dial this case made.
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
        // Every record read under the laptop's root meets an operating-system fault, and it
        // stays on file for both asks below.
        let hidden = ready
            .laptop
            .storage()
            .hide_records_dir()
            .map_err(io_error)?;
        let asked = ask(&ready, id(1));
        // A fault still unread when the ask's last dial-length begins is answered as the deferral
        // it is, and the answer names the record. The clock is moved in keeper rounds rather than
        // polled, and the drive runs past the moment the read gives up.
        let spent = spend_budget(&sim, &asked).await?;
        // The read gives up one dial short of the budget, so the answer lands on that moment: a
        // reservation shorter than a dial lets the read spend the dial's time, and a longer one
        // spends the person's. `spend_budget` moves the clock in keeper rounds, so what it
        // measures is the first round at or after the read's own deadline.
        let reserved = ACTION_BUDGET - DIAL_BUDGET;
        let rounds = reserved.as_nanos().div_ceil(TRUST_POLL.as_nanos());
        let expected = TRUST_POLL * u32::try_from(rounds).expect("the reservation is a few rounds");
        if spent != expected {
            return Err(format!(
                "an ask answered a record fault after {spent:?}, not the {expected:?} its read \
                 reserves: the reservation is not one dial"
            ));
        }
        let answered = asked
            .await
            .map_err(|error| format!("the request's task failed: {error}"))?;
        match &answered {
            Err(error @ ActionError::Refused(Refusal::Momentary { detail })) => {
                if !detail.contains(&record) {
                    return Err(format!("the deferral does not name the record: {detail}"));
                }
                // The sentence a person reads names this machine's read, never a trust decision
                // and never a dial that may not have happened. `Deferred` is the outcome's name,
                // not a word its sentence uses.
                let words = error.to_string();
                if words.contains("not trusted") || words.contains("deferred") {
                    return Err(format!("a deferral's sentence reads `{words}`"));
                }
            }
            other => {
                return Err(format!(
                    "a record fault still unread when the ask's last dial-length began was \
                     answered `{other:?}`, not as a deferral naming the record"
                ));
            }
        }
        // A deferral is not a stop: the pair is not refused for a fault on this machine.
        let state = ready
            .laptop_managed
            .connections
            .recovery(&ready.main.fingerprint());
        if matches!(state, Recovery::Stopped { .. }) {
            return Err(format!(
                "a deferred fault stopped the pair: it reads `{state}`"
            ));
        }
        // The second ask, under a fresh identifier so the first one's journal entry cannot
        // interfere: two rounds pass with the fault still on file, and a deferred read is tried
        // again rather than answered, so the ask is still running.
        let mut asked = ask(&ready, id(2));
        // Driven to one keeper round short of the moment the read gives up: the ask has not
        // reached the dial the reservation holds back, so nothing may answer yet.
        let early = sim
            .clock()
            .drive(reserved.saturating_sub(TRUST_POLL), &mut asked)
            .await;
        if let Some(answered) = early {
            let answered =
                answered.map_err(|error| format!("the request's task failed: {error}"))?;
            return Err(format!(
                "an action answered a deferred record fault while the fault was still on file: {answered:?}"
            ));
        }
        // The fault clears while the ask waits: the next read finds trust, so the request goes
        // on and the person is not told the pair is refused. The link is watched from here, so
        // the dial the ask makes after the fault is seen rather than assumed.
        let traced = sim.link().trace().len();
        hidden.restore().map_err(io_error)?;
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
            Err(ActionError::Io { .. })
            | Err(ActionError::Insecure { .. })
            | Err(ActionError::Record(_))
            | Err(ActionError::Refused(Refusal::Momentary { .. }))
            | Err(ActionError::Refused(Refusal::TrustWithdrawn))
            | Err(ActionError::Refused(Refusal::NotPaired))
            | Err(ActionError::Refused(Refusal::RecordUnusable { .. })) => {
                return Err(format!(
                    "a fault that cleared while the ask waited was still reported as a record or \
                     trust failure: {answered:?}"
                ));
            }
            _ => {}
        }
        // A deferral never stands in for the reason the pair is down. The pair's next dial is a
        // real one that meets a silent peer, so the policy has a network failure to keep; then
        // the record fault returns and is still unread when a fourth ask's last dial-length
        // begins, and the answer is the reason the pair is down rather than the fault this machine
        // met.
        ready
            .laptop_managed
            .connections
            .disconnect(&ready.main.fingerprint());
        sim.clock().advance(Duration::from_secs(1)).await;
        sim.clock().settle().await;
        sim.link().silence(ready.main.addr());
        let asked = ask(&ready, id(3));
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
            } if !matches!(last, ConnectFailure::Deferred { .. }) => last,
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
        let asked = ask(&ready, id(4));
        spend_budget(&sim, &asked).await?;
        let answered = asked
            .await
            .map_err(|error| format!("the request's task failed: {error}"))?;
        match &answered {
            Err(ActionError::Refused(named))
                if *named == mahbot_peers::internals::peer::refusal::from_connect(real.clone()) => {
            }
            other => {
                return Err(format!(
                    "a record fault over a pair whose last dial met `{real}` was answered \
                     `{other:?}`: the answer is not the reason the pair is down"
                ));
            }
        }
        // One pair, one reason: the state the product reads still names it too.
        match ready
            .laptop_managed
            .connections
            .recovery(&ready.main.fingerprint())
        {
            Recovery::Waiting {
                last: Some(last), ..
            }
            | Recovery::Exhausted {
                last: Some(last), ..
            } if last == real => {}
            other => {
                return Err(format!(
                    "the answer named `{real}` while the state reads `{other}`"
                ));
            }
        }
        hidden.restore().map_err(io_error)?;
        Ok(())
    })
}

/// One ask of the laptop's action layer, spawned so the case can drive the clock while it waits.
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

/// Drive the clock in keeper rounds until `asked` finishes, and answer how much virtual time it
/// took.
///
/// One request has one budget, so an ask that outlives it by more than the rounds it waited in is
/// one the budget does not bound. The ask's first poll — where its deadline is taken — is pinned
/// to this instant before anything is measured, so what this answers is measured from the ask's
/// own start.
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
