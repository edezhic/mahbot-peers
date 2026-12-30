//! The action memory: one execution per identifier, the week it is kept, the bucket records that
//! refuse rather than forget, and the records' own privacy and format.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::internals::peer::actions;
use mahbot_peers::internals::peer::codec;
use mahbot_peers::internals::peer::keys;
use mahbot_peers::internals::peer::{
    ACTION_BUDGET, ACTION_MEMORY_RETENTION, ActionAnswer, ActionError, ActionId, EXECUTION_BUDGET,
    MAX_ACTION_BODY_BYTES, MAX_RECORD_VALUE_BYTES, MAX_RESULT_BYTES, NoFloor, Retry, Timestamp,
};
use mahbot_peers::internals::peer::{MAX_EXECUTED, MAX_UNKNOWN, Remembered};
use mahbot_peers::peer::Moment;

use crate::clock::block_on;
use crate::messages::Messaging;
use crate::root::Root;
use crate::sim::{within, within_by};

use super::super::rights::{label, person};
use super::super::support::{
    Captured, CapturedEvent, StrErr, io_error, messaging_pair, pair, world,
};
use super::{
    LONG, NOW, PROMPT, RUN_STEP, Ready, id, ran_with, ready, request, wait_for_executions,
};

const EXECUTED_MAGIC: &[u8] = b"mahbot-peer-executed";

const UNKNOWN_MAGIC: &[u8] = b"mahbot-peer-unknown";

/// Version one: the placeholder byte each bucket header carries, written and never read.
const VERSION: u8 = 1;

/// One identifier and its moment inside a bucket record.
const ENTRY_BYTES: usize = 16 + 8;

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

/// One deterministic identifier in bucket `n % keys::BUCKETS`, distinct from `id(n)`.
fn spread_id(n: u64) -> ActionId {
    let mut bytes = [0u8; 16];
    bytes[0] = u8::try_from(n % u64::from(keys::BUCKETS)).expect("a bucket fits a byte");
    bytes[8..].copy_from_slice(&n.to_be_bytes());
    ActionId::from_bytes(bytes)
}

fn raw_bucket(magic: &[u8], version: u8, count: u32, body: &[u8]) -> Vec<u8> {
    let mut bytes = magic.to_vec();
    bytes.push(version);
    bytes.extend_from_slice(&count.to_be_bytes());
    bytes.extend_from_slice(body);
    bytes
}

fn raw_entry(id: ActionId, at: u64) -> Vec<u8> {
    let mut bytes = id.as_bytes().to_vec();
    bytes.extend_from_slice(&at.to_be_bytes());
    bytes
}

fn bucket_records(
    peer: &Fingerprint,
    unknown: bool,
    entries: &[(ActionId, u64)],
) -> Vec<(String, Vec<u8>)> {
    let mut buckets: BTreeMap<u8, Vec<([u8; 16], u64)>> = BTreeMap::new();
    for &(id, at) in entries {
        buckets
            .entry(keys::bucket(id.as_bytes()))
            .or_default()
            .push((*id.as_bytes(), at));
    }
    buckets
        .into_iter()
        .map(|(bucket, entries)| {
            let key = if unknown {
                keys::action_unknown(peer, bucket)
            } else {
                keys::action_executed(peer, bucket)
            };
            (key, codec::action_bucket(unknown, &entries))
        })
        .collect()
}

fn clear_peer(root: &Root, peer: &Fingerprint) -> Result<(), String> {
    for prefix in [
        keys::action_executed_prefix(peer),
        keys::action_unknown_prefix(peer),
    ] {
        for key in root.list_keys(&prefix).map_err(io_error)? {
            root.delete_key(&key).map_err(io_error)?;
        }
    }
    Ok(())
}

fn plant(
    root: &Root,
    peer: &Fingerprint,
    executed: &[(ActionId, u64)],
    unknown: &[(ActionId, u64)],
) -> Result<(), String> {
    clear_peer(root, peer)?;
    for (key, bytes) in bucket_records(peer, false, executed)
        .into_iter()
        .chain(bucket_records(peer, true, unknown))
    {
        root.write_key(&key, &bytes).map_err(io_error)?;
    }
    Ok(())
}

fn snapshot_peer(root: &Root, peer: &Fingerprint) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut keys_for_peer: Vec<String> = root
        .list_keys(&keys::action_executed_prefix(peer))
        .map_err(io_error)?
        .into_iter()
        .chain(
            root.list_keys(&keys::action_unknown_prefix(peer))
                .map_err(io_error)?,
        )
        .collect();
    keys_for_peer.sort();
    let mut records = BTreeMap::new();
    for key in keys_for_peer {
        if let Some(bytes) = root.read_key(&key).map_err(io_error)? {
            records.insert(key, bytes);
        }
    }
    Ok(records)
}

fn changed_keys(
    before: &BTreeMap<String, Vec<u8>>,
    after: &BTreeMap<String, Vec<u8>>,
) -> Vec<String> {
    let mut changed = Vec::new();
    for (key, bytes) in before {
        if after.get(key) != Some(bytes) {
            changed.push(key.clone());
        }
    }
    for key in after.keys() {
        if !before.contains_key(key) {
            changed.push(key.clone());
        }
    }
    changed.sort();
    changed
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
        let key = keys::action_executed(&peer, keys::bucket(id(1).as_bytes()));
        let stored = ready
            .main
            .root
            .read_key(&key)
            .map_err(io_error)?
            .ok_or_else(|| format!("the remembered identifier left no record under {key}"))?;
        if !stored.starts_with(EXECUTED_MAGIC) {
            return Err(format!(
                "the executed bucket `{key}` does not begin with the executed magic"
            ));
        }
        ready.main.root.delete_key(&key).map_err(io_error)?;
        let reopened = Messaging::open(&sim, &ready.main, Arc::new(NoFloor))?;
        let now = reopened.moment.now();
        let seen = actions::remember(&reopened.actions, &peer, id(1), now, None).str_err()?;
        if seen != Remembered::Inserted {
            return Err(format!(
                "a missing bucket record was not an empty memory: `{seen:?}`"
            ));
        }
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

/// Expired entries are cleared before the memory is called full.
pub(crate) fn a_full_memory_refuses_rather_than_forgetting() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.main_messages.executions.run(b"done");
        ready.serve_main();
        let peer = ready.laptop.fingerprint();
        let cap = u64::try_from(MAX_EXECUTED).expect("the cap is a length");
        let base = NOW.unix_seconds() - 70_000;
        let mut full: Vec<(ActionId, u64)> = (0..cap).map(|n| (spread_id(n), base + n)).collect();
        full[0] = (id(1000), base);
        plant(&ready.main.root, &peer, &full, &[])?;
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
        let stale_start = expired - (cap - 1);
        let stale: Vec<(ActionId, u64)> =
            (0..cap).map(|n| (spread_id(n), stale_start + n)).collect();
        plant(&ready.main.root, &peer, &stale, &[])?;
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
            .grant(&pair, crate::rights::work(), egor, None)
            .str_err()?;
        // A read trims the view without writing; the sweep persists the trim on disk.
        let peer = ready.laptop.fingerprint();
        let key = keys::action_executed(&peer, keys::bucket(id(1).as_bytes()));
        let before = ready
            .main
            .root
            .read_key(&key)
            .map_err(io_error)?
            .ok_or_else(|| format!("the first run left no record under {key}"))?;
        ready.main_messages.actions.unknown(&peer).str_err()?;
        if ready.main.root.read_key(&key).map_err(io_error)?.as_deref() != Some(before.as_slice()) {
            return Err("a read rewrote the action memory".to_owned());
        }
        ready.main_messages.actions.sweep(&peer).str_err()?;
        if ready.main.root.read_key(&key).map_err(io_error)?.is_some() {
            return Err(format!(
                "a sweep left the bucket `{key}` of an identifier from before the withdrawal"
            ));
        }
        if !ready
            .main
            .root
            .list_keys(&keys::action_executed_prefix(&peer))
            .map_err(io_error)?
            .is_empty()
        {
            return Err("a sweep left an executed bucket from before the withdrawal".to_owned());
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
        // A damaged executed record still lets a sweep trim the unknown memory.
        let now = ready.main_messages.moment.now();
        let damaged_key = keys::action_executed(&peer, 63);
        let damaged_id = spread_id(63);
        let mut torn = codec::action_bucket(false, &[(*damaged_id.as_bytes(), now.unix_seconds())]);
        torn.extend_from_slice(&[0x01]);
        ready
            .main
            .root
            .write_key(&damaged_key, &torn)
            .map_err(io_error)?;
        let stale_id = spread_id(7);
        let stale_key = keys::action_unknown(&peer, keys::bucket(stale_id.as_bytes()));
        let stale_at = now.unix_seconds() - ACTION_MEMORY_RETENTION.as_secs() - 1;
        ready
            .main
            .root
            .write_key(
                &stale_key,
                &codec::action_bucket(true, &[(*stale_id.as_bytes(), stale_at)]),
            )
            .map_err(io_error)?;
        match ready.main_messages.actions.sweep(&peer) {
            Err(error @ ActionError::Malformed { .. }) => {
                let said = error.to_string();
                if !said.contains(&damaged_key) {
                    return Err(format!(
                        "a sweep over a damaged executed record answered `{said}`, not naming \
                         `{damaged_key}`"
                    ));
                }
            }
            other => {
                return Err(format!(
                    "a sweep over a damaged executed record answered `{other:?}`"
                ));
            }
        }
        if ready
            .main
            .root
            .read_key(&stale_key)
            .map_err(io_error)?
            .is_some()
        {
            return Err(
                "a damaged executed record stopped the sweep from trimming the unknown memory"
                    .to_owned(),
            );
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
            .set_records_dir_mode(0o500)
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
            .set_records_dir_mode(0o700)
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
        let mode = laptop.root.records_dir_mode().map_err(io_error)?;
        if mode != 0o700 {
            return Err(format!(
                "the records directory the storage creates is {mode:o}, not 0700"
            ));
        }
        plant(
            &laptop.root,
            &main.fingerprint(),
            &[(id(1), NOW.unix_seconds())],
            &[(id(2), NOW.unix_seconds())],
        )?;
        drop(opened);
        laptop.root.set_records_dir_mode(0o777).map_err(io_error)?;
        match mahbot_peers::peer::FileStorage::open(laptop.root.path()) {
            Err(error) if error.to_string().contains("not private") => {}
            Err(error) => {
                return Err(format!(
                    "a records directory another account can write reads `{error}`"
                ));
            }
            Ok(_) => {
                return Err("a records directory another account can write was accepted".to_owned());
            }
        }
        laptop.root.set_records_dir_mode(0o700).map_err(io_error)?;
        let reopened = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let key = keys::action_unknown(&main.fingerprint(), keys::bucket(id(2).as_bytes()));
        laptop.root.set_key_mode(&key, 0o644).map_err(io_error)?;
        match reopened.actions.unknown(&main.fingerprint()) {
            Err(error) if matches!(error, ActionError::Store { .. }) => {
                let said = error.to_string();
                if !said.contains(&key) || !said.contains("permission bits are set") {
                    return Err(format!(
                        "an insecure action record was refused as `{said}`, not naming its key and \
                         mode"
                    ));
                }
                if !matches!(error.retry(), Retry::Never) || !error.person_can_help() {
                    return Err(format!(
                        "an insecure action record's store fault reads `{said}` with the wrong \
                         retry or person answer"
                    ));
                }
            }
            Err(error) => {
                return Err(format!("an insecure action record reads `{error}`"));
            }
            Ok(marks) => {
                return Err(format!(
                    "an action record another account can read was read as {} marks",
                    marks.len()
                ));
            }
        }
        laptop.root.set_key_mode(&key, 0o600).map_err(io_error)?;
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
            .replace_records_dir_with_a_link()
            .map_err(io_error)?;
        match mahbot_peers::peer::FileStorage::open(laptop.root.path()) {
            Err(error) if error.to_string().contains("not private") => Ok(()),
            Err(error) => Err(format!("a linked records directory reads `{error}`")),
            Ok(_) => Err("a linked records directory was accepted".to_owned()),
        }
    })
}

/// Each bucket record writes placeholder one, another placeholder byte is read, and no action
/// runs over a memory this build cannot read; the record is never rewritten.
pub(crate) fn an_action_file_writes_version_one_and_damage_is_refused() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.main_messages.executions.run(b"done");
        ready.serve_main();
        let peer = ready.laptop.fingerprint();
        let actions = &ready.main_messages.actions;
        let root = &ready.main.root;
        let now = ready.main_messages.moment.now();
        let key = keys::action_executed(&peer, keys::bucket(id(700).as_bytes()));
        actions::remember(actions, &peer, id(700), now, None).str_err()?;
        let written = root
            .read_key(&key)
            .map_err(io_error)?
            .ok_or_else(|| format!("remembering id(700) left no record under {key}"))?;
        if !written.starts_with(EXECUTED_MAGIC) {
            return Err(format!(
                "the executed bucket `{key}` does not begin with its magic"
            ));
        }
        if written.get(EXECUTED_MAGIC.len()) != Some(&VERSION) {
            return Err(format!(
                "the action memory wrote placeholder {:?}, not {VERSION}",
                written.get(EXECUTED_MAGIC.len())
            ));
        }
        // The placeholder byte is never read: another value is still accepted.
        let mut other_placeholder = written.clone();
        other_placeholder[EXECUTED_MAGIC.len()] = 3;
        root.write_key(&key, &other_placeholder).map_err(io_error)?;
        match actions::remember(actions, &peer, id(700), now, None) {
            Ok(Remembered::Already) => {}
            Ok(other) => {
                return Err(format!(
                    "a bucket with placeholder 3 was read as `{other:?}`, not already remembered"
                ));
            }
            Err(error) => {
                return Err(format!(
                    "a bucket with placeholder 3 was refused as `{error}`"
                ));
            }
        }

        let too_many = format!(
            "it holds {} identifiers, more than {MAX_EXECUTED}",
            MAX_EXECUTED + 1
        );
        let cases: Vec<(&str, Vec<u8>, String)> = vec![
            (
                "a bucket holding more identifiers than its family allows",
                raw_bucket(
                    EXECUTED_MAGIC,
                    VERSION,
                    u32::try_from(MAX_EXECUTED + 1).expect("the cap is a count"),
                    &[],
                ),
                too_many,
            ),
            (
                "a bucket whose body does not match its count",
                raw_bucket(EXECUTED_MAGIC, VERSION, 1, &[]),
                format!("its body is 0 bytes where its count names {ENTRY_BYTES}"),
            ),
            (
                "a bucket that repeats an identifier",
                raw_bucket(
                    EXECUTED_MAGIC,
                    VERSION,
                    2,
                    &[
                        raw_entry(id(901), now.unix_seconds()),
                        raw_entry(id(901), now.unix_seconds()),
                    ]
                    .concat(),
                ),
                "it repeats an identifier".to_owned(),
            ),
            (
                "a bucket holding an identifier that belongs to another bucket",
                raw_bucket(
                    EXECUTED_MAGIC,
                    VERSION,
                    1,
                    &raw_entry(spread_id(1), now.unix_seconds()),
                ),
                "it holds an identifier that belongs to another bucket".to_owned(),
            ),
            (
                "a bucket whose header stops before its count",
                {
                    let mut short = EXECUTED_MAGIC.to_vec();
                    short.push(VERSION);
                    short
                },
                "it stops before the byte that follows the magic".to_owned(),
            ),
            (
                "a bucket carrying the other family's magic",
                raw_bucket(UNKNOWN_MAGIC, VERSION, 0, &[]),
                "it does not begin with the magic and form this build writes".to_owned(),
            ),
            (
                "an empty bucket record",
                Vec::new(),
                "it is empty".to_owned(),
            ),
            (
                "a record that is not an action memory at all",
                b"not an action memory".to_vec(),
                "it does not begin with the magic and form this build writes".to_owned(),
            ),
        ];
        for (what, planted, named) in cases {
            clear_peer(root, &peer)?;
            root.write_key(&key, &planted).map_err(io_error)?;
            let before = snapshot_peer(root, &peer)?;
            {
                let refused = actions::remember(actions, &peer, id(1), now, None).map(|_| ());
                match refused {
                    Err(error @ ActionError::Malformed { .. }) => {
                        let said = error.to_string();
                        if !said.contains(&key) {
                            return Err(format!(
                                "{what} was refused without naming `{key}`: {said}"
                            ));
                        }
                        if !said.contains(&named) {
                            return Err(format!("{what} was refused as `{said}`, not `{named}`"));
                        }
                        if !said.contains("is not an action memory")
                            || !said.contains("deleting it clears the damage")
                            || !said.contains("forgets the operation identifiers")
                            || !said.contains("second time")
                        {
                            return Err(format!(
                                "{what} was refused without saying who repairs it and what \
                                 deleting it costs: {said}"
                            ));
                        }
                        if !error.person_can_help() || error.retry().possible() {
                            return Err(format!(
                                "{what} is not a person's to clear or repair, or reads as retryable"
                            ));
                        }
                    }
                    Err(error) => {
                        return Err(format!(
                            "{what} was refused as `{error}`, not as a malformed memory"
                        ));
                    }
                    Ok(()) => {
                        return Err(format!("{what} was read by `remember`"));
                    }
                }
            }
            if snapshot_peer(root, &peer)? != before {
                return Err(format!("the refusal of {what} rewrote the record"));
            }
        }

        // A damaged unknown bucket blocks the unknown family alone; the healthy executed
        // bucket keeps running actions.
        clear_peer(root, &peer)?;
        let healthy = codec::action_bucket(false, &[(*id(100).as_bytes(), now.unix_seconds())]);
        let healthy_key = keys::action_executed(&peer, keys::bucket(id(100).as_bytes()));
        let damaged_unknown = keys::action_unknown(&peer, 7);
        let damaged = raw_bucket(
            UNKNOWN_MAGIC,
            VERSION,
            1,
            &raw_entry(id(1), now.unix_seconds()),
        );
        root.write_key(&healthy_key, &healthy).map_err(io_error)?;
        root.write_key(&damaged_unknown, &damaged)
            .map_err(io_error)?;
        let before = snapshot_peer(root, &peer)?;
        match actions.unknown(&peer) {
            Err(error @ ActionError::Malformed { .. }) => {
                let said = error.to_string();
                if !said.contains(&damaged_unknown) || said.contains(&healthy_key) {
                    return Err(format!(
                        "the damaged unknown bucket beside a healthy executed one was reported as \
                         `{said}`"
                    ));
                }
            }
            Err(error) => {
                return Err(format!("a damaged unknown bucket was refused as `{error}`"));
            }
            Ok(marks) => {
                return Err(format!(
                    "a damaged unknown bucket was read as {} marks",
                    marks.len()
                ));
            }
        }
        if snapshot_peer(root, &peer)? != before {
            return Err("a refusal over a damaged unknown bucket rewrote the memory".to_owned());
        }
        let seen = actions::remember(actions, &peer, id(2), now, None).str_err()?;
        if seen != Remembered::Inserted {
            return Err(format!(
                "a damaged unknown bucket blocked executed memory: `{seen:?}`"
            ));
        }
        // A damaged unknown bucket elsewhere blocks the sender's unknown check for every
        // identifier before anything is sent.
        let blocked = within(
            &sim,
            PROMPT,
            actions::request(
                actions,
                &ready.main_managed.connections,
                &ready.main_managed.endpoint,
                &peer,
                id(2),
                b"echo",
            ),
        )
        .await?;
        match blocked {
            Err(error @ ActionError::Malformed { .. }) => {
                let said = error.to_string();
                if !said.contains(&damaged_unknown) {
                    return Err(format!(
                        "a damaged unknown bucket elsewhere was refused as `{said}`, not naming \
                         `{damaged_unknown}`"
                    ));
                }
            }
            other => {
                return Err(format!(
                    "a damaged unknown bucket elsewhere did not block the unknown check: `{other:?}`"
                ));
            }
        }
        // Another peer's memory is untouched by this peer's damage.
        let other = sim.machine().map_err(io_error)?;
        let other_seen =
            actions::remember(actions, &other.fingerprint(), id(3), now, None).str_err()?;
        if other_seen != Remembered::Inserted {
            return Err(format!("another peer was refused as `{other_seen:?}`"));
        }
        // Deleting the damaged record repairs the unknown memory and leaves the healthy bucket
        // alone.
        root.delete_key(&damaged_unknown).map_err(io_error)?;
        let kept = actions::remember(actions, &peer, id(100), now, None).str_err()?;
        if kept != Remembered::Already {
            return Err(format!(
                "repairing the peer lost the healthy identifier: `{kept:?}`"
            ));
        }
        if root.read_key(&healthy_key).map_err(io_error)?.is_none() {
            return Err("repairing the peer lost the healthy executed bucket".to_owned());
        }
        if !actions.unknown(&peer).str_err()?.is_empty() {
            return Err("a cleaned unknown memory still held marks".to_owned());
        }

        // A bucket key with uppercase or signed hex is not a key this build recognises.
        let canonical = keys::action_executed(&peer, 10);
        let upper = format!("{}A", &canonical[..canonical.len() - 1]);
        let signed = canonical.replace("/0a", "/+0");
        for bad in [upper, signed] {
            if keys::recognised(&bad) || keys::parse_action_executed(&bad).is_some() {
                return Err(format!("the non-canonical bucket key `{bad}` was accepted"));
            }
        }

        // A record over the storage's value bound is a store failure, not a malformed memory.
        clear_peer(root, &peer)?;
        let over = MAX_RECORD_VALUE_BYTES + 1;
        let oversized = vec![0u8; over];
        let oversized_key = keys::action_unknown(&peer, 0);
        root.write_key(&oversized_key, &oversized)
            .map_err(io_error)?;
        match actions.unknown(&peer) {
            Err(error) if matches!(error, ActionError::Store { .. }) => {
                let said = error.to_string();
                if !said.contains(&oversized_key)
                    || !said.contains("exceeds")
                    || !said.contains(&MAX_RECORD_VALUE_BYTES.to_string())
                    || error.person_can_help()
                    || !matches!(error.retry(), Retry::Now)
                {
                    return Err(format!(
                        "a record over the value bound was refused as `{said}`, not as a store fault \
                         naming its key and bound"
                    ));
                }
                root.delete_key(&oversized_key).map_err(io_error)?;
                if !actions.unknown(&peer).str_err()?.is_empty() {
                    return Err("deleting the oversized record left marks behind".to_owned());
                }
                Ok(())
            }
            Err(error) => Err(format!(
                "a record over the value bound was refused as `{error}`, not as a store fault"
            )),
            Ok(marks) => Err(format!(
                "a record over the value bound was read as {} marks",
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
        let root = &ready.main.root;
        const DAY: u64 = 24 * 60 * 60;
        let last = Timestamp::from_unix_seconds(NOW.unix_seconds() + 6 * DAY);
        // The memory a week of a thousand calls a day leaves behind: seven thousand executed
        // identifiers spread over the buckets, each dated on its day.
        let week: Vec<(ActionId, u64)> = (0..7000u64)
            .map(|n| {
                let at = NOW.unix_seconds() + (n / 1000) * DAY;
                let id = if n == 0 { id(10_000) } else { spread_id(n) };
                (id, at)
            })
            .collect();
        plant(root, &peer, &week, &[])?;
        let mut next = 10_000 + 7000;
        let repeat = actions::remember(actions, &peer, id(10_000), last, None).str_err()?;
        if repeat != Remembered::Already {
            return Err(format!(
                "a repeat of a remembered identifier was `{repeat:?}`, not already executed"
            ));
        }
        // The memory still admits a new identifier, and rewrites only its own bucket.
        ready
            .main_messages
            .moment
            .shift(Duration::from_secs(6 * DAY));
        let before = snapshot_peer(root, &peer)?;
        let inserted = actions::remember(actions, &peer, id(next), last, None).str_err()?;
        if inserted != Remembered::Inserted {
            return Err(format!(
                "the identifier after a week was `{inserted:?}`, not remembered"
            ));
        }
        let after = snapshot_peer(root, &peer)?;
        let target = keys::action_executed(&peer, keys::bucket(id(next).as_bytes()));
        let changed = changed_keys(&before, &after);
        if changed != vec![target.clone()] {
            return Err(format!(
                "remembering one identifier changed {changed:?}, not only the bucket `{target}`"
            ));
        }
        let before_bucket = before
            .get(&target)
            .ok_or_else(|| format!("the bucket `{target}` had no record before the insert"))?;
        let after_bucket = after
            .get(&target)
            .ok_or_else(|| format!("the bucket `{target}` had no record after the insert"))?;
        if after_bucket.len() != before_bucket.len() + ENTRY_BYTES {
            return Err(format!(
                "remembering one identifier rewrote the {} byte bucket into {}, not one more entry",
                before_bucket.len(),
                after_bucket.len()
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
        let cap_unknown = u64::try_from(MAX_UNKNOWN).expect("the cap is a length");
        let oldest = last.unix_seconds() - (cap_unknown - 1);
        let marks: Vec<(ActionId, u64)> = (0..cap_unknown)
            .map(|n| {
                let id = if n == 0 { id(1000) } else { spread_id(n) };
                (id, oldest + n)
            })
            .collect();
        plant(root, &peer, &[], &marks)?;
        let marks_before = snapshot_peer(root, &peer)?;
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
        let marks_after = snapshot_peer(root, &peer)?;
        let mut capped = vec![
            keys::action_unknown(&peer, keys::bucket(id(1000).as_bytes())),
            keys::action_unknown(&peer, keys::bucket(newest.as_bytes())),
        ];
        capped.sort();
        capped.dedup();
        let changed = changed_keys(&marks_before, &marks_after);
        if changed != capped {
            return Err(format!(
                "the cap changed {changed:?}, not only the oldest and newest buckets {capped:?}"
            ));
        }
        // A new mark under a backwards-moving clock is kept: the insertion evicts the next oldest
        // mark, not itself, while staying inside the retention window.
        let backwards_at = Timestamp::from_unix_seconds(oldest - 1);
        let backwards_mark = id(900_002);
        actions::mark_unknown(actions, &peer, backwards_mark, backwards_at, None).str_err()?;
        let kept = actions.unknown(&peer).str_err()?;
        if kept.len() != MAX_UNKNOWN {
            return Err(format!(
                "a backwards-clock mark left {} unknown marks, not {MAX_UNKNOWN}",
                kept.len()
            ));
        }
        if !kept.iter().any(|mark| mark.id == backwards_mark) {
            return Err("the backwards-clock mark evicted itself at the cap".to_owned());
        }
        // Stale marks are trimmed when the unknown memory is touched by a new mark.
        let expired = now.unix_seconds() - ACTION_MEMORY_RETENTION.as_secs() - 1;
        let stale: Vec<(ActionId, u64)> = (1..=8u64).map(|n| (spread_id(n), expired)).collect();
        plant(root, &peer, &[], &stale)?;
        let newest_mark = id(900_001);
        actions::mark_unknown(actions, &peer, newest_mark, now, None).str_err()?;
        let kept = actions.unknown(&peer).str_err()?;
        if kept.len() != 1 || kept[0].id != newest_mark {
            return Err(format!(
                "{} marks survived a touch over stale unknown marks, not the one new mark",
                kept.len()
            ));
        }
        if root
            .list_keys(&keys::action_unknown_prefix(&peer))
            .map_err(io_error)?
            .is_empty()
        {
            return Err("the touch over stale unknown marks left no record on disk".to_owned());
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

/// A bucket record is read whole again when replaced; a torn one is refused and never rewritten;
/// only changed buckets are written, empty buckets are deleted, and a memory near its cap persists
/// its next insertion.
pub(crate) fn an_action_bucket_rewrites_changed_records_and_a_torn_bucket_is_refused()
-> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.serve_main();
        ready.main_messages.executions.decline();
        let peer = ready.laptop.fingerprint();
        let actions = &ready.main_messages.actions;
        let root = &ready.main.root;
        let now = ready.main_messages.moment.now();
        let bucket_zero = keys::action_executed(&peer, 0);

        // A same-key replacement is read whole again rather than mistaken for a continuation.
        clear_peer(root, &peer)?;
        root.write_key(
            &bucket_zero,
            &codec::action_bucket(false, &[(*id(1).as_bytes(), now.unix_seconds())]),
        )
        .map_err(io_error)?;
        let seen = actions::remember(actions, &peer, id(1), now, None).str_err()?;
        if seen != Remembered::Already {
            return Err(format!(
                "the planted record was `{seen:?}`, not already remembered"
            ));
        }
        root.write_key(
            &bucket_zero,
            &codec::action_bucket(false, &[(*id(2).as_bytes(), now.unix_seconds() + 1)]),
        )
        .map_err(io_error)?;
        let seen = actions::remember(actions, &peer, id(2), now, None).str_err()?;
        if seen != Remembered::Already {
            return Err(format!(
                "a replaced record was read as a continuation: `{seen:?}`"
            ));
        }
        let seen = actions::remember(actions, &peer, id(1), now, None).str_err()?;
        if seen != Remembered::Inserted {
            return Err(format!(
                "a replaced record did not forget the identifier it no longer holds: `{seen:?}`"
            ));
        }

        // A torn trailing byte makes the bucket refuse its family's operations before anything
        // changes; the damaged record is left byte-identical while the other family still reads.
        clear_peer(root, &peer)?;
        let healthy_key = keys::action_executed(&peer, 0);
        let healthy = codec::action_bucket(false, &[(*id(100).as_bytes(), now.unix_seconds())]);
        let damaged_key = keys::action_executed(&peer, 63);
        let damaged_id = spread_id(63);
        let mut torn = codec::action_bucket(false, &[(*damaged_id.as_bytes(), now.unix_seconds())]);
        torn.extend_from_slice(&[0x01, 0x00, 0x20, 0xde, 0xad]);
        root.write_key(&healthy_key, &healthy).map_err(io_error)?;
        root.write_key(&damaged_key, &torn).map_err(io_error)?;
        let before = snapshot_peer(root, &peer)?;
        match actions.unknown(&peer) {
            Ok(marks) if marks.is_empty() => {}
            Ok(marks) => {
                return Err(format!(
                    "a torn executed bucket was read by unknown as {} marks",
                    marks.len()
                ));
            }
            Err(error) => {
                return Err(format!(
                    "a torn executed bucket blocked the unknown memory: `{error}`"
                ));
            }
        }
        {
            let refused = actions::remember(actions, &peer, id(2), now, None).map(|_| ());
            match refused {
                Err(error @ ActionError::Malformed { .. }) => {
                    let said = error.to_string();
                    if !said.contains(&damaged_key) || !said.contains("its body is") {
                        return Err(format!(
                            "a torn bucket was refused as `{said}`, not naming `{damaged_key}` and \
                             its body"
                        ));
                    }
                }
                Err(error) => {
                    return Err(format!("a torn bucket was refused as `{error}`"));
                }
                Ok(()) => return Err("a torn bucket was read".to_owned()),
            }
        }
        if snapshot_peer(root, &peer)? != before {
            return Err("a refusal over a torn bucket rewrote the memory".to_owned());
        }
        // Another peer's memory keeps working beside the damage.
        let other = sim.machine().map_err(io_error)?;
        let other_seen =
            actions::remember(actions, &other.fingerprint(), id(3), now, None).str_err()?;
        if other_seen != Remembered::Inserted {
            return Err(format!("another peer was refused as `{other_seen:?}`"));
        }
        // Deleting the damaged record repairs the peer; the healthy bucket survives intact.
        root.delete_key(&damaged_key).map_err(io_error)?;
        let kept = actions::remember(actions, &peer, id(100), now, None).str_err()?;
        if kept != Remembered::Already {
            return Err(format!(
                "repairing the peer lost the healthy identifier: `{kept:?}`"
            ));
        }
        if root.read_key(&healthy_key).map_err(io_error)?.as_deref() != Some(healthy.as_slice()) {
            return Err("repairing the peer rewrote the healthy bucket".to_owned());
        }

        // A declined action forgets its identifier and deletes the bucket that becomes empty.
        clear_peer(root, &peer)?;
        let declined = request(&ready, id(55), b"echo").await?;
        if declined != ActionAnswer::NotRun {
            return Err(format!(
                "a declined action was answered `{declined:?}`, not not-run"
            ));
        }
        if !root
            .list_keys(&keys::action_executed_prefix(&peer))
            .map_err(io_error)?
            .is_empty()
        {
            return Err("an empty executed bucket survived the declined action".to_owned());
        }

        // A memory one identifier short of the cap inserts the next one by rewriting only its
        // own bucket; a fresh reader sees every live entry and a repeat at the cap is refused.
        let base = now.unix_seconds() - 70_000;
        let executed_count = u64::try_from(MAX_EXECUTED - 1).expect("the cap is a length");
        let mut executed: Vec<(ActionId, u64)> = (0..executed_count)
            .map(|n| (spread_id(n), base + n))
            .collect();
        executed[0] = (id(1), base);
        let unknown_count = u64::try_from(MAX_UNKNOWN).expect("the cap is a length");
        let unknown: Vec<(ActionId, u64)> = (0..unknown_count)
            .map(|n| (spread_id(n), base + n))
            .collect();
        plant(root, &peer, &executed, &unknown)?;
        let before = snapshot_peer(root, &peer)?;
        let fresh = id(2_000_000);
        let inserted = actions::remember(actions, &peer, fresh, now, None).str_err()?;
        if inserted != Remembered::Inserted {
            return Err(format!(
                "remembering at the cap was `{inserted:?}`, not inserted"
            ));
        }
        let after = snapshot_peer(root, &peer)?;
        let target = keys::action_executed(&peer, keys::bucket(fresh.as_bytes()));
        let changed = changed_keys(&before, &after);
        if changed != vec![target.clone()] {
            return Err(format!(
                "remembering at the cap changed {changed:?}, not only the bucket `{target}`"
            ));
        }
        let before_bucket = before
            .get(&target)
            .ok_or_else(|| format!("the bucket `{target}` had no record before the insert"))?;
        let after_bucket = after
            .get(&target)
            .ok_or_else(|| format!("the bucket `{target}` had no record after the insert"))?;
        if after_bucket.len() != before_bucket.len() + ENTRY_BYTES {
            return Err(format!(
                "remembering at the cap rewrote the {} byte bucket into {}, not one more entry",
                before_bucket.len(),
                after_bucket.len()
            ));
        }
        // A fresh reader sees the snapshot: the live identifiers and marks are all there.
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
        let full = actions::remember(&reopened.actions, &peer, id(3), now, None).str_err()?;
        if full != Remembered::Full {
            return Err(format!("a memory at its cap answered `{full:?}`, not full"));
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
