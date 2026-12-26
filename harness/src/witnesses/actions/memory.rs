//! The action memory: one execution per identifier, the week it is kept, the journal that refuses
//! rather than forgets, and the file's own privacy and format.

use std::fs;
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use mahbot_peers::internals::peer::ActionError;
use mahbot_peers::internals::peer::actions;
use mahbot_peers::internals::peer::{
    ACTION_BUDGET, ACTION_MEMORY_RETENTION, ActionAnswer, ActionId, Capability, EXECUTION_BUDGET,
    MAX_ACTION_BODY_BYTES, MAX_RESULT_BYTES, NoFloor, Timestamp,
};
use mahbot_peers::internals::peer::{MAX_ACTIONS_BYTES, MAX_EXECUTED, MAX_UNKNOWN, Remembered};
use mahbot_peers::peer::Moment;

use crate::clock::block_on;
use crate::messages::Messaging;
use crate::sim::{within, within_by};

use super::super::rights::{label, person};
use super::super::support::{
    Captured, CapturedEvent, StrErr, field, io_error, messaging_pair, pair, single_ending, world,
};
use super::{
    LONG, NOW, PROMPT, RUN_STEP, Ready, id, ran_with, ready, request, wait_for_executions,
};

const MAGIC: &[u8] = b"mahbot-peer-actions";

const VERSION: u8 = 1;

const GENERATION_BYTES: usize = 8;

/// One executed or unknown record: its field header and the identifier and moment fields.
const ENTRY_BYTES: usize = 3 + (3 + 16) + (3 + 8);

/// One cut record: its field header and the moment it drops before.
const CUT_BYTES: usize = 3 + 8;

/// A recognisable marker placed in an action's body or result; no event may carry it.
const MARKER: &str = "ACTION-CONTENT-NEVER-CARRIED";

/// The library's events carry no action body or result: the recognisable marker placed in both
/// appears in none of them, and the capture itself saw the run's event.
fn no_event_carries_content(events: &[CapturedEvent]) -> Result<(), String> {
    if !events.iter().any(|event| event.name == "action_executed") {
        return Err("the run emitted no action_executed event to inspect".to_owned());
    }
    if let Some(event) = events.iter().find(|event| event.fields.contains(MARKER)) {
        return Err(format!(
            "the {} event carried an action's body or result: {}",
            event.name, event.fields
        ));
    }
    Ok(())
}

fn entry(id: ActionId, at: Timestamp, extra: &[u8]) -> Vec<u8> {
    let mut body = field(0x01, id.as_bytes());
    body.extend_from_slice(&field(0x02, &at.unix_seconds().to_be_bytes()));
    body.extend_from_slice(extra);
    body
}

fn memory_with_generation(
    generation: u64,
    executed: &[Vec<u8>],
    unknown: &[Vec<u8>],
    extra: &[Vec<u8>],
) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    bytes.push(VERSION);
    bytes.extend_from_slice(&generation.to_be_bytes());
    for body in executed {
        bytes.extend_from_slice(&field(0x01, body));
    }
    for body in unknown {
        bytes.extend_from_slice(&field(0x02, body));
    }
    for each in extra {
        bytes.extend_from_slice(each);
    }
    bytes
}

fn memory(executed: &[Vec<u8>], unknown: &[Vec<u8>], extra: &[Vec<u8>]) -> Vec<u8> {
    memory_with_generation(1, executed, unknown, extra)
}

fn journal(at: Timestamp, count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|n| entry(id(1000 + n as u64), at, &[]))
        .collect()
}

fn has_cut(bytes: &[u8], at: Timestamp) -> bool {
    let Some(rest) = bytes.strip_prefix(MAGIC) else {
        return false;
    };
    let Some(mut rest) = rest.get(1 + GENERATION_BYTES..) else {
        return false;
    };
    while rest.len() >= 3 {
        let tag = rest[0];
        let len = usize::from(u16::from_be_bytes([rest[1], rest[2]]));
        let Some((body, after)) = rest[3..].split_at_checked(len) else {
            break;
        };
        if tag == 0x04 && body == at.unix_seconds().to_be_bytes().as_slice() {
            return true;
        }
        rest = after;
    }
    false
}

pub(crate) fn an_action_runs_once_when_the_operation_is_offered_three_times() -> Result<(), String>
{
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.main_messages.executions.run(b"done");
        ready.serve_main();
        let first = request(&ready, id(1), b"echo").await?;
        if !ran_with(&first, b"done") {
            return Err(format!(
                "the first offer was answered `{first:?}`, not a run"
            ));
        }
        let second = request(&ready, id(1), b"echo").await?;
        if second != ActionAnswer::AlreadyExecuted {
            return Err(format!(
                "the second offer of one identifier was answered `{second:?}`, not already \
                 executed"
            ));
        }
        let third = request(&ready, id(1), b"echo").await?;
        if third != ActionAnswer::AlreadyExecuted {
            return Err(format!(
                "the third offer of one identifier was answered `{third:?}`, not already executed"
            ));
        }
        let ran = ready.main_messages.executions.count();
        if ran != 1 {
            return Err(format!(
                "one operation offered three times was run {ran} times, not once"
            ));
        }
        let again = request(&ready, id(2), b"echo").await?;
        if !ran_with(&again, b"done") {
            return Err(format!(
                "a new identifier was answered `{again:?}`, not a run"
            ));
        }
        let ran = ready.main_messages.executions.count();
        if ran != 2 {
            return Err(format!(
                "two operations were run {ran} times between them, not twice"
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_reused_identifier_is_a_repeat_whatever_the_body() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.main_messages.executions.run(b"done");
        ready.serve_main();
        let first = request(&ready, id(1), b"echo one").await?;
        if !ran_with(&first, b"done") {
            return Err(format!(
                "the first operation was answered `{first:?}`, not a run"
            ));
        }
        let second = request(&ready, id(1), b"echo two").await?;
        if second != ActionAnswer::AlreadyExecuted {
            return Err(format!(
                "one identifier used for a second operation was answered `{second:?}`, not \
                 already executed"
            ));
        }
        let handed = ready.main_messages.executions.handed();
        let bodies: Vec<_> = handed
            .iter()
            .map(|one| String::from_utf8_lossy(&one.body).into_owned())
            .collect();
        if handed.len() != 1 || handed[0].body.as_slice() != b"echo one" {
            return Err(format!(
                "the second body reached the machine's code: executions {bodies:?}"
            ));
        }
        Ok(())
    })
}

pub(crate) fn an_action_remembers_across_the_receivers_restart() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.main_messages.executions.run(b"done");
        ready.serve_main();
        let first = request(&ready, id(1), b"echo").await?;
        if !ran_with(&first, b"done") {
            return Err(format!(
                "the first offer was answered `{first:?}`, not a run"
            ));
        }
        let ran = ready.main_messages.executions.count();
        if ran != 1 {
            return Err(format!("the first offer was run {ran} times, not once"));
        }
        let Ready {
            main,
            laptop,
            main_managed,
            laptop_managed,
            main_messages,
            laptop_messages,
            keeper,
        } = ready;
        drop(main_messages);
        let restarted = Messaging::open(&sim, &main, Arc::new(NoFloor))?;
        restarted.serve(&main_managed.connections, &laptop);
        let ready = Ready {
            main,
            laptop,
            main_managed,
            laptop_managed,
            main_messages: restarted,
            laptop_messages,
            keeper,
        };
        let again = within(&sim, PROMPT, request(&ready, id(1), b"echo")).await??;
        if again != ActionAnswer::AlreadyExecuted {
            return Err(format!(
                "a repeat after the receiver's restart was answered `{again:?}`, not already \
                 executed"
            ));
        }
        let ran = ready.main_messages.executions.count();
        if ran != 0 {
            return Err(format!(
                "the restarted machine's code was handed {ran} actions, not none"
            ));
        }
        let peer = ready.laptop.fingerprint();
        let journal = mahbot_peers::peer::paths::action_memory(ready.main.root.path(), &peer);
        let lock = mahbot_peers::peer::paths::action_lock(ready.main.root.path(), &peer);
        fs::remove_file(&journal).map_err(io_error)?;
        let open_refusal = match Messaging::open(&sim, &ready.main, Arc::new(NoFloor)) {
            Err(error) => error,
            Ok(_) => {
                return Err(
                    "a missing action journal beside its lock opened as an empty memory".to_owned(),
                );
            }
        };
        let journal_name = journal.display().to_string();
        let lock_name = lock.display().to_string();
        if !open_refusal.contains(&journal_name)
            || !open_refusal.contains(&lock_name)
            || !open_refusal.contains("delete")
            || !open_refusal.contains("second time")
        {
            return Err(format!(
                "the open refusal for a missing action journal does not name the store, the repair \
                 and its cost: `{open_refusal}`"
            ));
        }
        let actions = Arc::clone(&ready.laptop_messages.actions);
        let connections = Arc::clone(&ready.laptop_managed.connections);
        let endpoint = ready.laptop_managed.endpoint.clone();
        let target = ready.main.fingerprint();
        let asked = tokio::spawn(async move {
            actions::request(&actions, &connections, &endpoint, &target, id(2), b"echo")
                .await
                .str_err()
        });
        let ending = single_ending(&sim, &ready.main_messages, LONG).await?;
        let Err(text) = ending else {
            return Err("a missing action journal did not end the service".to_owned());
        };
        if !text.contains(&journal_name)
            || !text.contains(&lock_name)
            || !text.contains("delete")
            || !text.contains("second time")
        {
            return Err(format!(
                "the service ending for a missing action journal does not name the store and the \
                 repair: `{text}`"
            ));
        }
        if ready.main_messages.executions.count() != 0 {
            return Err(
                "an action whose journal was missing was handed to the executor".to_owned(),
            );
        }
        asked.abort();
        fs::remove_file(&lock).map_err(io_error)?;
        Messaging::open(&sim, &ready.main, Arc::new(NoFloor))?;
        Ok(())
    })
}

/// A week of the layer's own time, after which a repeat runs again.
pub(crate) fn a_repeat_after_the_week_runs_again() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.main_messages.executions.run(b"done");
        ready.serve_main();
        let first = request(&ready, id(1), b"echo").await?;
        if !ran_with(&first, b"done") {
            return Err(format!(
                "the first offer was answered `{first:?}`, not a run"
            ));
        }
        ready
            .main_messages
            .moment
            .shift(ACTION_MEMORY_RETENTION + Duration::from_secs(1));
        let again = request(&ready, id(1), b"echo").await?;
        if !ran_with(&again, b"done") {
            return Err(format!(
                "a repeat after the week was answered `{again:?}`, not a run"
            ));
        }
        let ran = ready.main_messages.executions.count();
        if ran != 2 {
            return Err(format!(
                "a repeat after the week ran {ran} times between the two offers, not twice"
            ));
        }
        Ok(())
    })
}

pub(crate) fn an_unanswered_action_is_unknown_and_never_offered_again() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready
            .main_messages
            .executions
            .hold(Duration::from_secs(1), b"done");
        ready.serve_main();
        let actions = Arc::clone(&ready.laptop_messages.actions);
        let connections = Arc::clone(&ready.laptop_managed.connections);
        let endpoint = ready.laptop_managed.endpoint.clone();
        let peer = ready.main.fingerprint();
        let asked = tokio::spawn(async move {
            actions::request(&actions, &connections, &endpoint, &peer, id(1), b"echo")
                .await
                .str_err()
        });
        wait_for_executions(&sim, &ready.main_messages.executions, 1, LONG).await?;
        sim.link().silence(ready.laptop.addr());
        let outcome = within(&sim, LONG, asked).await?.str_err()??;
        if outcome != ActionAnswer::Unknown {
            return Err(format!(
                "an action whose answer was dropped was answered `{outcome:?}`, not unknown"
            ));
        }
        sim.link().resume(ready.laptop.addr());
        let marks = ready
            .laptop_messages
            .actions
            .unknown(&ready.main.fingerprint())
            .str_err()?;
        if !marks.iter().any(|mark| mark.id == id(1)) {
            return Err(format!(
                "the unanswered action left {} marks, none of them its identifier",
                marks.len()
            ));
        }
        let Ready {
            main,
            laptop,
            main_managed,
            laptop_managed,
            main_messages,
            laptop_messages,
            keeper,
        } = ready;
        drop(laptop_messages);
        let restarted = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let ready = Ready {
            main,
            laptop,
            main_managed,
            laptop_managed,
            main_messages,
            laptop_messages: restarted,
            keeper,
        };
        let marks = ready
            .laptop_messages
            .actions
            .unknown(&ready.main.fingerprint())
            .str_err()?;
        if !marks.iter().any(|mark| mark.id == id(1)) {
            return Err(format!(
                "the mark was lost with the sender's restart: {} marks survive it",
                marks.len()
            ));
        }
        let again = request(&ready, id(1), b"echo").await?;
        if again != ActionAnswer::Unknown {
            return Err(format!(
                "an identifier already marked unknown was answered `{again:?}`, not unknown"
            ));
        }
        let ran = ready.main_messages.executions.count();
        if ran != 1 {
            return Err(format!(
                "the receiver's code was handed {ran} actions, not the one it took"
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_repeat_while_the_first_runs_is_already_executed() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.main_messages.executions.hold(PROMPT * 2, b"late");
        ready.serve_main();
        let actions = Arc::clone(&ready.laptop_messages.actions);
        let connections = Arc::clone(&ready.laptop_managed.connections);
        let endpoint = ready.laptop_managed.endpoint.clone();
        let peer = ready.main.fingerprint();
        let first = tokio::spawn(async move {
            actions::request(&actions, &connections, &endpoint, &peer, id(1), b"echo")
                .await
                .str_err()
        });
        // The identifier is remembered before the run it describes, so the repeat is answered while
        // the first execution is still holding.
        wait_for_executions(&sim, &ready.main_messages.executions, 1, LONG).await?;
        let repeat = within(&sim, PROMPT, request(&ready, id(1), b"echo")).await??;
        if repeat != ActionAnswer::AlreadyExecuted {
            return Err(format!(
                "a repeat during the first execution was answered `{repeat:?}`, not already \
                 executed"
            ));
        }
        let traffic = ready
            .laptop_managed
            .connections
            .traffic(&ready.main.fingerprint())
            .ok_or("the pair lost its connection while the first action ran")?;
        if traffic.taken() != 1 {
            return Err(format!(
                "a repeat answered as already executed is measured as {} takes, not one",
                traffic.taken()
            ));
        }
        let first = within(&sim, LONG, first).await?.str_err()??;
        if !ran_with(&first, b"late") {
            return Err(format!(
                "the first execution was answered `{first:?}`, not its own result"
            ));
        }
        let traffic = ready
            .laptop_managed
            .connections
            .traffic(&ready.main.fingerprint())
            .ok_or("the pair lost its connection after the answer")?;
        if traffic.taken() != 2 {
            return Err(format!(
                "the run and its repeat are measured as {} takes, not two",
                traffic.taken()
            ));
        }
        let ran = ready.main_messages.executions.count();
        if ran != 1 {
            return Err(format!(
                "one operation and its repeat were run {ran} times, not once"
            ));
        }
        Ok(())
    })
}

/// Expired entries are cleared before the journal is called full.
pub(crate) fn a_full_memory_refuses_rather_than_forgetting() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.main_messages.executions.run(b"done");
        ready.serve_main();
        let full = memory(&journal(NOW, MAX_EXECUTED), &[], &[]);
        ready
            .main
            .root
            .write_action(&ready.laptop.fingerprint(), &full)
            .map_err(io_error)?;
        let refused = request(&ready, id(1), b"echo").await?;
        if refused != ActionAnswer::MemoryFull {
            return Err(format!(
                "an action against a full memory was answered `{refused:?}`, not a full memory"
            ));
        }
        let ran = ready.main_messages.executions.count();
        if ran != 0 {
            return Err(format!(
                "a full memory ran the action anyway: the receiver's code was handed {ran} \
                 actions"
            ));
        }
        let spent = request(&ready, id(1000), b"echo").await?;
        if spent != ActionAnswer::AlreadyExecuted {
            return Err(format!(
                "an identifier in a full memory was answered `{spent:?}`, not already executed"
            ));
        }
        let expired = NOW.unix_seconds() - ACTION_MEMORY_RETENTION.as_secs() - 1;
        let stale = memory_with_generation(
            2,
            &journal(Timestamp::from_unix_seconds(expired), MAX_EXECUTED),
            &[],
            &[],
        );
        ready
            .main
            .root
            .write_action(&ready.laptop.fingerprint(), &stale)
            .map_err(io_error)?;
        let ran = request(&ready, id(2), b"echo").await?;
        if !ran_with(&ran, b"done") {
            return Err(format!(
                "an action against a memory whose entries all expired was answered `{ran:?}`, \
                 not a run"
            ));
        }
        let handed = ready.main_messages.executions.count();
        if handed != 1 {
            return Err(format!(
                "the receiver's code was handed {handed} actions, not the one that ran"
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_result_too_large_to_carry_is_answered_and_remembered() -> Result<(), String> {
    let captured = Captured::default();
    let _guard = tracing::subscriber::set_default(captured.clone());
    let result = block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready
            .main_messages
            .executions
            .run(vec![b'x'; MAX_RESULT_BYTES + 1]);
        ready.serve_main();
        let ran = request(&ready, id(1), b"echo").await?;
        if ran != ActionAnswer::RanNotCarried {
            return Err(format!(
                "a result one byte over the cap was answered `{ran:?}`, not a run that was not \
                 carried"
            ));
        }
        let traffic = ready
            .laptop_managed
            .connections
            .traffic(&ready.main.fingerprint())
            .ok_or("the pair lost its connection after the answer")?;
        if traffic.taken() != 1 {
            return Err(format!(
                "a run whose result was not carried is measured as {} takes, not one",
                traffic.taken()
            ));
        }
        let repeat = request(&ready, id(1), b"echo").await?;
        if repeat != ActionAnswer::AlreadyExecuted {
            return Err(format!(
                "a repeat of an action whose result was not carried was answered `{repeat:?}`, \
                 not already executed"
            ));
        }
        let traffic = ready
            .laptop_managed
            .connections
            .traffic(&ready.main.fingerprint())
            .ok_or("the pair lost its connection after the repeat")?;
        if traffic.taken() != 2 {
            return Err(format!(
                "the run and its repeat are measured as {} takes, not two",
                traffic.taken()
            ));
        }
        let handed = ready.main_messages.executions.count();
        if handed != 1 {
            return Err(format!(
                "the receiver's code was handed {handed} actions, not the one it ran"
            ));
        }
        let mut at_cap_expected = vec![b'y'; MAX_RESULT_BYTES];
        at_cap_expected[..MARKER.len()].copy_from_slice(MARKER.as_bytes());
        ready.main_messages.executions.run(at_cap_expected.clone());
        let at_cap = request(&ready, id(2), b"echo").await?;
        if !ran_with(&at_cap, &at_cap_expected) {
            return Err(format!(
                "a result of exactly the cap was answered `{at_cap:?}`, not the {} bytes the \
                 receiver returned",
                MAX_RESULT_BYTES
            ));
        }
        Ok(())
    });
    result?;
    no_event_carries_content(&captured.events())
}

pub(crate) fn a_body_is_handed_over_as_written() -> Result<(), String> {
    let captured = Captured::default();
    let _guard = tracing::subscriber::set_default(captured.clone());
    let result = block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        let body = "line\ncaf\u{e9}\tand a tab\n".as_bytes();
        ready.main_messages.executions.run(b"ok");
        ready.serve_main();
        let ran = request(&ready, id(1), body).await?;
        if !ran_with(&ran, b"ok") {
            return Err(format!("the action was answered `{ran:?}`, not a run"));
        }
        let handed = ready.main_messages.executions.handed();
        let [one] = &handed[..] else {
            return Err(format!(
                "the receiver's code was handed {} actions, not one",
                handed.len()
            ));
        };
        if one.body != body {
            return Err(format!(
                "the body was handed over as {} bytes, not the {} the caller wrote",
                one.body.len(),
                body.len()
            ));
        }
        if one.peer != ready.laptop.fingerprint() {
            return Err(format!(
                "the action is attributed to {} instead of the transport's peer",
                one.peer
            ));
        }
        let known = pair(&ready.laptop, &label("admin")?);
        if one.pair != known {
            return Err(format!(
                "the action ran under {:?}, not the pair the laptop holds",
                one.pair
            ));
        }
        let mut exact = vec![b'y'; MAX_ACTION_BODY_BYTES];
        exact[..MARKER.len()].copy_from_slice(MARKER.as_bytes());
        let ran = request(&ready, id(3), &exact).await?;
        if !ran_with(&ran, b"ok") {
            return Err(format!(
                "a body at the cap was answered `{ran:?}`, not a run"
            ));
        }
        let handed = ready.main_messages.executions.handed();
        let Some(last) = handed.last() else {
            return Err("the receiver's code was handed no action".to_owned());
        };
        if last.body != exact {
            return Err(format!(
                "the body at the cap was handed over as {} bytes, not the {} the caller wrote",
                last.body.len(),
                exact.len()
            ));
        }
        if last.id != id(3) {
            return Err("the body at the cap was handed over under another identifier".to_owned());
        }
        let too_long = vec![b'x'; MAX_ACTION_BODY_BYTES + 1];
        match request(&ready, id(2), &too_long).await {
            Err(error) if error.contains("more than") => {}
            other => {
                return Err(format!(
                    "a body over the cap was answered `{other:?}`, not refused as too long"
                ));
            }
        }
        Ok(())
    });
    result?;
    no_event_carries_content(&captured.events())
}

pub(crate) fn a_withdrawn_trust_clears_the_action_memory() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.main_messages.executions.run(b"done");
        ready.serve_main();
        let ran = request(&ready, id(1), b"echo").await?;
        if !ran_with(&ran, b"done") {
            return Err(format!(
                "the first action was answered `{ran:?}`, not a run"
            ));
        }
        ready.main_messages.stop();
        // The withdrawal is one second after the first run, so the record's moment — not the
        // sweep's period — is what forgets the identifier.
        sim.clock().advance(Duration::from_secs(1)).await;
        let egor = person("egor")?;
        ready
            .main
            .rights()?
            .withdraw_trust(&ready.laptop.fingerprint(), egor.clone())
            .str_err()?;
        let pair = pair(&ready.laptop, &label("admin")?);
        ready
            .main
            .rights()?
            .restore_trust(&pair, egor.clone())
            .str_err()?;
        ready
            .main
            .rights()?
            .grant(&pair, Capability::WORK, egor, None)
            .str_err()?;
        // A read trims the view without writing; the sweep still records the cut on disk.
        let before = ready
            .main
            .root
            .read_action(&ready.laptop.fingerprint())
            .map_err(io_error)?;
        ready
            .main_messages
            .actions
            .unknown(&ready.laptop.fingerprint())
            .str_err()?;
        ready
            .main_messages
            .actions
            .sweep(&ready.laptop.fingerprint())
            .str_err()?;
        let after = ready
            .main
            .root
            .read_action(&ready.laptop.fingerprint())
            .map_err(io_error)?;
        let since = Timestamp::from_unix_seconds(NOW.unix_seconds() + 1);
        if after.len() != before.len() + CUT_BYTES || !has_cut(&after, since) {
            return Err(format!(
                "a sweep after a read left {} bytes, not the cut of the withdrawal at {}",
                after.len(),
                since.unix_seconds()
            ));
        }
        ready.serve_main();
        let again = request(&ready, id(1), b"echo").await?;
        if !ran_with(&again, b"done") {
            return Err(format!(
                "the same identifier after a return from withdrawal was answered `{again:?}`, not a run"
            ));
        }
        let repeat = request(&ready, id(1), b"echo").await?;
        if repeat != ActionAnswer::AlreadyExecuted {
            return Err(format!(
                "the identifier after its second run was answered `{repeat:?}`, not already executed"
            ));
        }
        Ok(())
    })
}

#[cfg(unix)]
pub(crate) fn an_untraceable_unknown_names_both_outcomes() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.serve_main();
        ready.main_messages.executions.hold_for(
            &ready.laptop.fingerprint(),
            EXECUTION_BUDGET * 2,
            b"slow",
        );
        ready
            .laptop
            .root
            .set_action_dir_mode(0o500)
            .map_err(io_error)?;
        let asked = within_by(
            &sim,
            ACTION_BUDGET + PROMPT,
            RUN_STEP,
            request(&ready, id(1), b"echo"),
        )
        .await?;
        let Err(error) = asked else {
            return Err(format!(
                "an unknown outcome whose trace cannot be kept was answered `{asked:?}`, not a \
                 fault"
            ));
        };
        if !error.contains("may have run") || !error.contains("could not keep the trace") {
            return Err(format!(
                "the fault does not name both the outcome and the trace: `{error}`"
            ));
        }
        ready
            .laptop
            .root
            .set_action_dir_mode(0o700)
            .map_err(io_error)?;
        let repeat = within(&sim, LONG, request(&ready, id(1), b"echo")).await??;
        if repeat != ActionAnswer::AlreadyExecuted {
            return Err(format!(
                "the repeat of an untraceable unknown was answered `{repeat:?}`, not already \
                 executed"
            ));
        }
        let ran = ready.main_messages.executions.count();
        if ran != 1 {
            return Err(format!(
                "the receiver's code was handed {ran} actions, not one"
            ));
        }
        Ok(())
    })
}

#[cfg(unix)]
pub(crate) fn an_action_file_is_private_to_the_account() -> Result<(), String> {
    block_on(async {
        let (sim, main, laptop, opened) = messaging_pair()?;
        let mode = laptop.root.action_dir_mode().map_err(io_error)?;
        if mode != 0o700 {
            return Err(format!(
                "the actions directory the layer creates is {mode:o}, not 0700"
            ));
        }
        let written = memory(&[entry(id(1), NOW, &[])], &[entry(id(2), NOW, &[])], &[]);
        laptop
            .root
            .write_action(&main.fingerprint(), &written)
            .map_err(io_error)?;
        drop(opened);
        laptop.root.set_action_dir_mode(0o777).map_err(io_error)?;
        match Messaging::open(&sim, &laptop, Arc::new(NoFloor)) {
            Err(error) if error.contains("not private") => {}
            Err(error) => {
                return Err(format!(
                    "an actions directory another account can write reads `{error}`"
                ));
            }
            Ok(_) => {
                return Err(
                    "an actions directory another account can write was accepted".to_owned(),
                );
            }
        }
        laptop.root.set_action_dir_mode(0o700).map_err(io_error)?;
        let reopened = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        laptop
            .root
            .set_action_file_mode(&main.fingerprint(), 0o644)
            .map_err(io_error)?;
        match reopened.actions.unknown(&main.fingerprint()) {
            Err(ActionError::Insecure { .. }) => {}
            Err(error) => {
                return Err(format!("an insecure memory reads `{error}`"));
            }
            Ok(marks) => {
                return Err(format!(
                    "a memory another account can read was read as {} marks",
                    marks.len()
                ));
            }
        }
        laptop
            .root
            .set_action_file_mode(&main.fingerprint(), 0o600)
            .map_err(io_error)?;
        let marks = reopened.actions.unknown(&main.fingerprint()).str_err()?;
        let [mark] = &marks[..] else {
            return Err(format!(
                "the repaired memory holds {} marks, not one",
                marks.len()
            ));
        };
        if mark.id != id(2) {
            return Err(format!(
                "the repaired memory holds the mark {}, not the one it was written with",
                mark.id
            ));
        }
        laptop
            .root
            .replace_action_dir_with_a_link()
            .map_err(io_error)?;
        match Messaging::open(&sim, &laptop, Arc::new(NoFloor)) {
            Err(error) if error.contains("not private") => Ok(()),
            Err(error) => Err(format!("a linked actions directory reads `{error}`")),
            Ok(_) => Err("a linked actions directory was accepted".to_owned()),
        }
    })
}

/// The file writes placeholder one, another placeholder byte is read, and no action runs over a
/// memory this build cannot read; the file is never rewritten.
pub(crate) fn an_action_file_writes_version_one_and_damage_is_refused() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.main_messages.executions.run(b"done");
        ready.serve_main();
        let peer = ready.laptop.fingerprint();
        let path = mahbot_peers::peer::paths::action_memory(ready.main.root.path(), &peer);
        actions::remember(&ready.main_messages.actions, &peer, id(700), NOW, None).str_err()?;
        let written = ready.main.root.read_action(&peer).map_err(io_error)?;
        if written.get(MAGIC.len()) != Some(&1) {
            return Err(format!(
                "the action memory wrote placeholder {:?}, not 1",
                written.get(MAGIC.len())
            ));
        }
        let mut other_placeholder = memory(&[], &[], &[]);
        other_placeholder[MAGIC.len()] = 3;
        ready
            .main
            .root
            .write_action(&peer, &other_placeholder)
            .map_err(io_error)?;
        match ready.main_messages.actions.unknown(&peer) {
            Ok(marks) if marks.is_empty() => {}
            Ok(marks) => {
                return Err(format!(
                    "a memory with placeholder 3 was read as {} marks",
                    marks.len()
                ));
            }
            Err(error) => {
                return Err(format!(
                    "a memory with placeholder 3 was refused as `{error}`"
                ));
            }
        }
        let too_many = format!(
            "it holds {} executed identifiers, more than {MAX_EXECUTED}",
            MAX_EXECUTED + 1
        );
        let top = field(0x7f, b"unknown-field");
        let inner = field(0x7e, b"nested-in-an-executed-identifier");
        for (what, planted, named) in [
            (
                "a memory carrying more executed identifiers than one peer's memory holds",
                memory(&journal(NOW, MAX_EXECUTED + 1), &[], &[]),
                too_many.as_str(),
            ),
            (
                "a memory carrying a field this build does not write",
                memory(&[], &[], std::slice::from_ref(&top)),
                "its field 0x7f is not a field this build reads",
            ),
            (
                "a memory carrying a field nested inside an executed identifier",
                memory(&[entry(id(900), NOW, &inner)], &[], &[]),
                "its field 0x7e is not a field this build reads",
            ),
            (
                "a memory whose executed identifier carries its moment field twice",
                memory(
                    &[entry(
                        id(901),
                        NOW,
                        &field(0x02, &NOW.unix_seconds().to_be_bytes()),
                    )],
                    &[],
                    &[],
                ),
                "its field 0x02 appears twice",
            ),
            (
                "a memory whose released identifier is not sixteen bytes",
                memory(&[], &[], &[field(0x03, b"short")]),
                "its field 0x03 is not 16 bytes",
            ),
            (
                "a memory whose cut is not eight bytes",
                memory(&[], &[], &[field(0x04, b"short")]),
                "its field 0x04 is not eight bytes",
            ),
        ] {
            ready
                .main
                .root
                .write_action(&peer, &planted)
                .map_err(io_error)?;
            let ran = request(&ready, id(1), b"echo").await?;
            if !matches!(ran, ActionAnswer::Unknown) {
                return Err(format!(
                    "an action over {what} was answered `{ran:?}`, not `Unknown`"
                ));
            }
            match ready.main_messages.actions.unknown(&peer) {
                Err(error) => {
                    let said = error.to_string();
                    if !said.contains(&path.display().to_string()) {
                        return Err(format!(
                            "{what} was refused without naming the file: {said}"
                        ));
                    }
                    if !said.contains(named) {
                        return Err(format!("{what} was refused as `{said}`, not `{named}`"));
                    }
                    // The refusal carries what the repair costs: deleting the whole store forgets
                    // the identifiers it remembers.
                    if !said.contains("deleting the whole store")
                        || !said.contains("forgets the operation identifiers")
                    {
                        return Err(format!(
                            "{what} was refused without saying what deleting it costs: {said}"
                        ));
                    }
                    if !error.person_can_help() {
                        return Err(format!("{what} is not a person's to clear or repair"));
                    }
                }
                Ok(marks) => {
                    return Err(format!("{what} was read as {} marks", marks.len()));
                }
            }
            if ready.main.root.read_action(&peer).map_err(io_error)? != planted {
                return Err(format!("the refusal of {what} rewrote the file"));
            }
        }
        ready
            .main
            .root
            .write_action(&peer, b"not an action memory")
            .map_err(io_error)?;
        match ready.main_messages.actions.unknown(&peer) {
            Err(error) if error.to_string().contains("is not an action memory") => {}
            Err(error) => {
                return Err(format!(
                    "bytes that are not a memory were refused as `{error}`"
                ));
            }
            Ok(marks) => {
                return Err(format!(
                    "bytes that are not a memory were read as {} marks",
                    marks.len()
                ));
            }
        }
        let mut short_header = MAGIC.to_vec();
        short_header.push(0);
        ready
            .main
            .root
            .write_action(&peer, &short_header)
            .map_err(io_error)?;
        match ready.main_messages.actions.unknown(&peer) {
            Err(error) if error.to_string().contains("is not an action memory") => {}
            Err(error) => {
                return Err(format!(
                    "a memory with no generation was refused as `{error}`"
                ));
            }
            Ok(marks) => {
                return Err(format!(
                    "a memory with no generation was read as {} marks",
                    marks.len()
                ));
            }
        }
        let over = usize::try_from(MAX_ACTIONS_BYTES).expect("the memory's cap is a length") + 1;
        let oversized = vec![0u8; over];
        ready
            .main
            .root
            .write_action(&ready.laptop.fingerprint(), &oversized)
            .map_err(io_error)?;
        match ready
            .main_messages
            .actions
            .unknown(&ready.laptop.fingerprint())
        {
            Err(error) => {
                let said = error.to_string();
                if !said.contains("is not an action memory")
                    || !said.contains(&format!(
                        "the file is {over} bytes, more than {MAX_ACTIONS_BYTES}"
                    ))
                    || !said.contains("deleting the whole store")
                    || !said.contains("forgets the operation identifiers")
                    || !error.person_can_help()
                {
                    return Err(format!(
                        "a memory over the cap was refused as `{said}`, not as a malformed memory naming its repair"
                    ));
                }
                Ok(())
            }
            Ok(marks) => Err(format!(
                "a memory over the cap was read as {} marks",
                marks.len()
            )),
        }
    })
}

/// A week of an active agent's calls fits, and unknown marks are capped and trimmed on touch.
pub(crate) fn a_week_of_active_agents_calls_fits_and_unknown_marks_are_capped() -> Result<(), String>
{
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.main_messages.executions.run(b"done");
        ready.serve_main();
        let peer = ready.laptop.fingerprint();
        let actions = &ready.main_messages.actions;
        const DAY: u64 = 24 * 60 * 60;
        let last = Timestamp::from_unix_seconds(NOW.unix_seconds() + 6 * DAY);
        // The journal a week of a thousand calls a day leaves behind: seven thousand executed
        // identifiers, each dated on its day.
        let week: Vec<Vec<u8>> = (0..7000u64)
            .map(|n| {
                let at = Timestamp::from_unix_seconds(NOW.unix_seconds() + (n / 1000) * DAY);
                entry(id(10_000 + n), at, &[])
            })
            .collect();
        ready
            .main
            .root
            .write_action(&peer, &memory_with_generation(1, &week, &[], &[]))
            .map_err(io_error)?;
        let mut next = 10_000 + 7000;
        let repeat = actions::remember(actions, &peer, id(10_000), last, None).str_err()?;
        if repeat != Remembered::Already {
            return Err(format!(
                "a repeat of a remembered identifier was `{repeat:?}`, not already executed"
            ));
        }
        // The memory still admits a new identifier, and appends one record rather than rewriting.
        ready
            .main_messages
            .moment
            .shift(Duration::from_secs(6 * DAY));
        let before = ready.main.root.read_action(&peer).map_err(io_error)?;
        let appended = actions::remember(actions, &peer, id(next), last, None).str_err()?;
        if appended != Remembered::Inserted {
            return Err(format!(
                "the identifier after a week was `{appended:?}`, not remembered"
            ));
        }
        let after = ready.main.root.read_action(&peer).map_err(io_error)?;
        if after.len() != before.len() + ENTRY_BYTES || !after.starts_with(&before) {
            return Err(format!(
                "remembering one identifier rewrote the {} bytes into {}, not appended one record",
                before.len(),
                after.len()
            ));
        }
        next += 1;
        let ran = request(&ready, id(next), b"echo").await?;
        if !ran_with(&ran, b"done") {
            return Err(format!(
                "an action over a week of remembered identifiers was answered `{ran:?}`, not a run"
            ));
        }
        // Unknown marks are raised alongside; the oldest is dropped at the cap.
        let marks = journal(last, MAX_UNKNOWN);
        let capped = memory_with_generation(2, &[], &marks, &[]);
        ready
            .main
            .root
            .write_action(&peer, &capped)
            .map_err(io_error)?;
        let now = ready.main_messages.moment.now();
        let newest = id(900_000);
        actions::mark_unknown(actions, &peer, newest, now, None).str_err()?;
        let kept = actions.unknown(&peer).str_err()?;
        if kept.len() != MAX_UNKNOWN {
            return Err(format!(
                "the capped memory holds {} unknown marks, not {MAX_UNKNOWN}",
                kept.len()
            ));
        }
        if kept.iter().any(|mark| mark.id == id(1000)) {
            return Err("the oldest unknown mark survived the cap".to_owned());
        }
        if !kept.iter().any(|mark| mark.id == newest) {
            return Err("the newest unknown mark was dropped by the cap".to_owned());
        }
        // Stale marks are trimmed when the memory is touched, not only when an unknown is marked.
        let expired = now.unix_seconds() - ACTION_MEMORY_RETENTION.as_secs() - 1;
        let stale = memory_with_generation(
            3,
            &[],
            &journal(Timestamp::from_unix_seconds(expired), 8),
            &[],
        );
        ready
            .main
            .root
            .write_action(&peer, &stale)
            .map_err(io_error)?;
        let touched = actions::remember(actions, &peer, id(900_001), now, None).str_err()?;
        if touched != Remembered::Inserted {
            return Err(format!(
                "a touch over stale unknown marks was `{touched:?}`, not a remembered action"
            ));
        }
        let kept = actions.unknown(&peer).str_err()?;
        if !kept.is_empty() {
            return Err(format!(
                "{} stale unknown marks survived a touch",
                kept.len()
            ));
        }
        let cutoff = Timestamp::from_unix_seconds(
            now.unix_seconds() - ACTION_MEMORY_RETENTION.as_secs() + 1,
        );
        let raw = ready.main.root.read_action(&peer).map_err(io_error)?;
        if !has_cut(&raw, cutoff) {
            return Err(
                "the touch over stale unknown marks wrote no cut of their moment".to_owned(),
            );
        }
        Ok(())
    })
}

/// An identifier's one spelling is the lowercase hex it displays as.
pub(crate) fn an_identifier_round_trips_through_its_hex() -> Result<(), String> {
    let id = id(0xab);
    let text = id.to_string();
    if ActionId::from_hex(&text) != Some(id) {
        return Err(format!(
            "the identifier `{text}` did not read back as itself"
        ));
    }
    if ActionId::from_hex(&text.to_uppercase()).is_some() {
        return Err("an uppercase identifier was accepted".to_owned());
    }
    if ActionId::from_hex(&text[..text.len() - 1]).is_some() {
        return Err("an identifier of the wrong length was accepted".to_owned());
    }
    if ActionId::from_hex("not hex at all").is_some() {
        return Err("a non-hex identifier was accepted".to_owned());
    }
    Ok(())
}

/// The journal ignores a torn trailing append, cuts it on the next write, and rewrites itself
/// under the next generation when an append would cross its byte ceiling.
pub(crate) fn the_action_journal_cuts_a_torn_tail_and_rewrites_at_its_ceiling() -> Result<(), String>
{
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        let peer = ready.laptop.fingerprint();
        let actions = &ready.main_messages.actions;
        let now = ready.main_messages.moment.now();
        let header = MAGIC.len() + 1 + GENERATION_BYTES;

        // A same-generation replacement is not mistaken for a continuation: the boundary before
        // the cached offset differs, so the journal is read whole again.
        let first = memory_with_generation(1, &[entry(id(1), now, &[])], &[], &[]);
        ready
            .main
            .root
            .write_action(&peer, &first)
            .map_err(io_error)?;
        let seen = actions::remember(actions, &peer, id(1), now, None).str_err()?;
        if seen != Remembered::Already {
            return Err(format!(
                "the planted record was `{seen:?}`, not already remembered"
            ));
        }
        let later = Timestamp::from_unix_seconds(now.unix_seconds() + 1);
        let replaced = memory_with_generation(1, &[entry(id(2), later, &[])], &[], &[]);
        ready
            .main
            .root
            .write_action(&peer, &replaced)
            .map_err(io_error)?;
        let seen = actions::remember(actions, &peer, id(2), now, None).str_err()?;
        if seen != Remembered::Already {
            return Err(format!(
                "a same-generation replacement was read as a continuation: `{seen:?}`"
            ));
        }

        // A valid record followed by a torn append: the read sees the record and the next write
        // cuts the incomplete tail before appending.
        let mut torn = memory_with_generation(1, &[entry(id(1), now, &[])], &[], &[]);
        let valid = torn.len();
        torn.extend_from_slice(&[0x01, 0x00, 0x20, 0xde, 0xad]);
        ready
            .main
            .root
            .write_action(&peer, &torn)
            .map_err(io_error)?;
        let repeat = actions::remember(actions, &peer, id(1), now, None).str_err()?;
        if repeat != Remembered::Already {
            return Err(format!(
                "a record before a torn append was `{repeat:?}`, not already remembered"
            ));
        }
        let appended = actions::remember(actions, &peer, id(2), now, None).str_err()?;
        if appended != Remembered::Inserted {
            return Err(format!(
                "remembering past a torn append was `{appended:?}`, not inserted"
            ));
        }
        let cut = ready.main.root.read_action(&peer).map_err(io_error)?;
        if cut.len() != valid + ENTRY_BYTES || !cut.starts_with(&torn[..valid]) {
            return Err(format!(
                "an append over a torn tail left {} bytes instead of cutting the tail and appending \
                 one record",
                cut.len()
            ));
        }

        // A journal at the byte ceiling with tens of thousands of live entries: the next append
        // rewrites the live memory under the next generation instead of growing past the cap.
        let record = field(0x01, &entry(id(1), now, &[]));
        let room = usize::try_from(MAX_ACTIONS_BYTES).expect("the memory's cap is a length");
        let capacity = (room - header) / record.len();
        let executed_live = MAX_EXECUTED - 1;
        let live = executed_live + MAX_UNKNOWN;
        let duplicates = capacity - live;
        let mut full = Vec::with_capacity(header + capacity * record.len());
        full.extend_from_slice(MAGIC);
        full.push(VERSION);
        full.extend_from_slice(&2u64.to_be_bytes());
        for n in 0..executed_live {
            full.extend_from_slice(&field(0x01, &entry(id(1 + n as u64), now, &[])));
        }
        for n in 0..MAX_UNKNOWN {
            full.extend_from_slice(&field(0x02, &entry(id(1_000_000 + n as u64), now, &[])));
        }
        for _ in 0..duplicates {
            full.extend_from_slice(&record);
        }
        ready
            .main
            .root
            .write_action(&peer, &full)
            .map_err(io_error)?;
        let fresh = id(2_000_000);
        let rewritten = actions::remember(actions, &peer, fresh, now, None).str_err()?;
        if rewritten != Remembered::Inserted {
            return Err(format!(
                "remembering at the byte ceiling was `{rewritten:?}`, not inserted"
            ));
        }
        let after = ready.main.root.read_action(&peer).map_err(io_error)?;
        let generation = after
            .get(MAGIC.len() + 1..MAGIC.len() + 1 + GENERATION_BYTES)
            .and_then(|bytes| <[u8; GENERATION_BYTES]>::try_from(bytes).ok())
            .map(u64::from_be_bytes);
        if generation != Some(3) {
            return Err(format!(
                "rewriting at the ceiling left generation {generation:?}, not the next one"
            ));
        }
        let live_entries = MAX_EXECUTED + MAX_UNKNOWN;
        if after.len() != header + live_entries * ENTRY_BYTES {
            return Err(format!(
                "rewriting at the ceiling left {} bytes, not the {live_entries} live entries",
                after.len()
            ));
        }
        // A fresh reader sees the rewritten snapshot: the live identifiers and marks are all there.
        let reopened = Messaging::open(&sim, &ready.main, Arc::new(NoFloor))?;
        for remembered in [id(1), fresh] {
            let seen =
                actions::remember(&reopened.actions, &peer, remembered, now, None).str_err()?;
            if seen != Remembered::Already {
                return Err(format!(
                    "the rewritten snapshot forgot {remembered}: `{seen:?}`"
                ));
            }
        }
        let marks = reopened.actions.unknown(&peer).str_err()?;
        if marks.len() != MAX_UNKNOWN {
            return Err(format!(
                "the rewritten snapshot holds {} unknown marks, not {MAX_UNKNOWN}",
                marks.len()
            ));
        }
        Ok(())
    })
}
