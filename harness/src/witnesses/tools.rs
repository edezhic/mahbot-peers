//! Tool-layer cases: the catalogue a machine declares, the listing a peer asks for, and the
//! named call that runs as an action.
//!
//! Every case runs over the simulated link and the injected clock. The catalogue lives in memory
//! and is served by the machine's tools layer; a listing is a read that dials when the pair is
//! down, and a tool call is an action, so it is remembered, throttled and recorded exactly as a
//! command is.
//!
//! # The fixtures
//!
//! [`ready_with_catalogue`] binds the main to the laptop and hands the main's tools layer the
//! catalogue a case declares; the laptop serves nothing. The laptop asks, because it dials. The
//! main's own code is [`Executions`](crate::actions::Executions), so a case asserts on what the
//! executor was handed; the catalogue is granted "work on me" by [`grant_work`], the one right
//! that covers both listing and invoking.
//!
//! # What has no case here
//!
//! The catalogue's own validation is [`super::seam`]'s: a product's bad catalogue fails the start
//! and leaves nothing, and case [`a_catalogue_at_the_bound_is_returned_whole`] pins the bound the
//! validation measures.
//!
//! Nothing here proves a listing never reaches the beacon: the listing shares the pair's direct
//! connection, which `the_beacon_never_carries_an_action` proves for the action layer, and the
//! beacon is not on the path in any of these cases.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahbot_peers::internals::peer::tools::ANSWER_BYTES;
use mahbot_peers::internals::peer::{
    Act, ActionAnswer, ActionError, ActionId, ActionKind, Authority, Capability, Catalogue,
    EXECUTION_BUDGET, Floor, InboxError, LISTING_BUDGET, LISTING_WINDOW, Label, Limits, Listing,
    MAX_ACTION_BODY_BYTES, MAX_ACTIONS_PER_WINDOW, MAX_CATALOGUE_BYTES, MAX_LISTINGS_PER_WINDOW,
    MAX_TOOL_NAME_BYTES, MIN_THROTTLE_WAIT, NoFloor, Pair, Recovery, Refusal, RightsError, Step,
    Tool, ToolNameError,
};
use mahbot_peers::internals::peer::{actions, messages};

use crate::beacon::TestBeacon;
use crate::clock::block_on;
use crate::machine::Machine;
use crate::messages::{NOW, wait_for};
use crate::sim::{Sim, within};

use super::actions::{ACTION_MAGIC, ACTION_VERSION, LONG, id, offer_bytes, ran_with};
use super::rights::{label, person};
use super::support::{
    Ready, connected, field, holds_bytes, io_error, offer_frame, pair, ready_with_catalogue,
    ready_with_catalogue_without_tunnel, wait_live,
};

/// Grant "work on me" on `machine` for `peer`'s pair, as a person does, and answer the pair.
fn grant_work(machine: &Machine, peer: &Machine, assistant: &Label) -> Result<Pair, String> {
    let pair = pair(peer, assistant);
    machine
        .rights()?
        .grant(
            &pair,
            Capability::WORK,
            Authority::Person(person("egor")?),
            None,
            NOW,
        )
        .map_err(|error| error.to_string())?;
    Ok(pair)
}

/// Withdraw "work on me" on `machine` for `pair`, as a person does.
fn withdraw_work(machine: &Machine, pair: &Pair) -> Result<(), String> {
    machine
        .rights()?
        .withdraw(pair, Capability::WORK, person("egor")?, NOW)
        .map(drop)
        .map_err(|error| error.to_string())
}

/// Ask the main for its catalogue over the laptop's live connection.
async fn ask(ready: &Ready) -> Result<Listing, Refusal> {
    ready
        .laptop_messages
        .tools
        .list(
            &ready.laptop_managed.connections,
            &ready.laptop_managed.endpoint,
            &ready.main.fingerprint(),
        )
        .await
}

/// The same, with the refusal as text.
async fn list(ready: &Ready) -> Result<Listing, String> {
    ask(ready).await.map_err(|error| error.to_string())
}

/// The same, keeping the record's refusal rather than its text.
async fn list_refusal(sim: &Sim, ready: &Ready) -> Result<Refusal, String> {
    match within(sim, LONG, ask(ready)).await? {
        Err(refusal) => Ok(refusal),
        Ok(listing) => Err(format!(
            "the listing answered `{listing:?}` where the record should have refused it"
        )),
    }
}

/// Ask the main to run the tool `name` over the laptop's live connection.
async fn invoke(
    ready: &Ready,
    id: ActionId,
    name: &str,
    body: &[u8],
) -> Result<ActionAnswer, String> {
    actions::invoke(
        &ready.laptop_messages.actions,
        &ready.laptop_managed.connections,
        &ready.laptop_managed.endpoint,
        &ready.main.fingerprint(),
        id,
        name,
        body,
    )
    .await
    .map_err(|error| error.to_string())
}

/// The names and descriptions a catalogue carries, in declaration order.
fn entries(catalogue: &Catalogue) -> Vec<(&str, &str)> {
    catalogue
        .iter()
        .map(|tool| (tool.name(), tool.description()))
        .collect()
}

/// How many entries the machine's log holds.
fn recorded(machine: &Machine) -> Result<usize, String> {
    Ok(machine
        .audit()?
        .entries()
        .map_err(|error| error.to_string())?
        .len())
}

/// A peer holding the right that covers acting lists the main's catalogue by name and
/// description in declaration order — including a name at the cap, an empty description and a
/// description declared with spaces around it — and the listing spends nothing: no execution, no
/// audit row and no action memory for the asking pair.
pub(crate) fn a_peer_lists_the_catalogue_in_declaration_order() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let catalogue = Catalogue::new(vec![
            Tool::new("read-file", "read a file the person names"),
            Tool::new("list-dir", "list the entries of one directory"),
            Tool::new("stat-file", "describe one file without reading it"),
            // The declaration's legal edges: a name exactly at the cap, and no description.
            Tool::new("a".repeat(MAX_TOOL_NAME_BYTES), ""),
            // Spaces around a description carry no meaning, so the listing carries the text alone.
            Tool::new("padded", "  a description with spaces around it  "),
        ]);
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), catalogue.clone()).await?;
        grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let before = ready
            .main
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?
            .len();
        // The journal is per peer and exists only once something is remembered: a listing must
        // leave it absent, so no identifier is spent by asking what the machine offers.
        let memory = mahbot_peers::peer::paths::action_memory(
            ready.main.root.path(),
            &ready.laptop.fingerprint(),
        );
        if memory.exists() {
            return Err(format!(
                "the main already holds an action memory at {}, before the listing",
                memory.display()
            ));
        }
        let listing = within(&sim, LONG, list(&ready)).await??;
        let Listing::Catalogue(returned) = listing else {
            return Err(format!(
                "the listing was answered `{listing:?}`, not a catalogue"
            ));
        };
        if entries(&returned) != entries(&catalogue) {
            return Err(format!(
                "the listing carried {:?}, not the declared {:?}",
                entries(&returned),
                entries(&catalogue)
            ));
        }
        // The spaces are removed where the tool is declared, so the text the catalogue holds —
        // and therefore the text that crossed — carries none.
        if !entries(&catalogue).iter().any(|(name, description)| {
            *name == "padded" && *description == "a description with spaces around it"
        }) {
            return Err("the declared description kept its spaces".to_owned());
        }
        if returned.encoded_len() != catalogue.encoded_len() {
            return Err(format!(
                "the listing is {} bytes, not the declared {}",
                returned.encoded_len(),
                catalogue.encoded_len()
            ));
        }
        if ready.main_messages.executions.count() != 0 {
            return Err(format!(
                "a listing was handed to the machine's own code {} times, not none",
                ready.main_messages.executions.count()
            ));
        }
        let after = ready
            .main
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?
            .len();
        if after != before {
            return Err(format!(
                "a listing wrote {} audit rows, not none",
                after - before
            ));
        }
        let memory = mahbot_peers::peer::paths::action_memory(
            ready.main.root.path(),
            &ready.laptop.fingerprint(),
        );
        if memory.exists() {
            return Err(format!(
                "a listing wrote an action memory at {}, not none",
                memory.display()
            ));
        }
        Ok(())
    })
}

/// A machine that declares nothing answers an empty catalogue rather than an error.
pub(crate) fn an_empty_catalogue_is_listed_empty() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), Catalogue::new(Vec::new()))
                .await?;
        grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let listing = within(&sim, LONG, list(&ready)).await??;
        let Listing::Catalogue(returned) = listing else {
            return Err(format!(
                "an empty catalogue was answered `{listing:?}`, not a catalogue"
            ));
        };
        if returned.iter().next().is_some() {
            return Err(format!(
                "an empty catalogue was listed with {} tools",
                returned.iter().count()
            ));
        }
        Ok(())
    })
}

/// A catalogue exactly at its bound is returned whole: every name and description, with the
/// fields that carry them, fits the one field the listing returns, and nothing is truncated.
pub(crate) fn a_catalogue_at_the_bound_is_returned_whole() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        // The bound counts each tool's name field and description field: a tag, a two-byte length
        // and the text. Six bytes of field framing leave the rest to the description.
        let name = "long";
        let description = "a".repeat(MAX_CATALOGUE_BYTES - 6 - name.len());
        let catalogue = Catalogue::new(vec![Tool::new(name, description)]);
        if catalogue.encoded_len() != MAX_CATALOGUE_BYTES {
            return Err(format!(
                "the case's catalogue is {} bytes, not the {MAX_CATALOGUE_BYTES} it means to be",
                catalogue.encoded_len()
            ));
        }
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), catalogue.clone()).await?;
        grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let listing = within(&sim, LONG, list(&ready)).await??;
        let Listing::Catalogue(returned) = listing else {
            return Err(format!(
                "a catalogue at the bound was answered `{listing:?}`, not a catalogue"
            ));
        };
        if returned != catalogue {
            return Err(format!(
                "a catalogue at the bound came back {} bytes, not the declared {}",
                returned.encoded_len(),
                catalogue.encoded_len()
            ));
        }
        if returned.encoded_len() != MAX_CATALOGUE_BYTES {
            return Err(format!(
                "the returned catalogue is {} bytes, not the bound",
                returned.encoded_len()
            ));
        }
        Ok(())
    })
}

/// A pair the receiving machine has not bound is not ready, and the same listing answers the
/// catalogue once a person binds it and grants the right.
pub(crate) fn a_listing_of_an_unbound_pair_is_not_ready() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let ready = connected(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        ready
            .laptop_messages
            .serve(&ready.laptop_managed.connections, &ready.main);
        let unbound = within(&sim, LONG, list(&ready)).await??;
        if unbound != Listing::NotReady {
            return Err(format!(
                "a listing of an unbound pair was answered `{unbound:?}`, not not-ready"
            ));
        }
        super::actions::bind_and_grant(&ready)?;
        let again = within(&sim, LONG, list(&ready)).await??;
        if again.catalogue().is_none() {
            return Err(format!(
                "the same listing once bound was answered `{again:?}`, not a catalogue"
            ));
        }
        Ok(())
    })
}

/// A listing asked while the pair is away waits for the dial: the request is in flight, nothing
/// is answered yet, and the catalogue arrives once the path is back.
pub(crate) fn a_listing_dials_a_pair_that_is_not_connected() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let catalogue = Catalogue::new(vec![Tool::new("read-file", "read one file")]);
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), catalogue.clone()).await?;
        grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        // The listing is the only dialer, so the case sees its dial and not the keeper's.
        ready.keeper.abort();
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        ready
            .laptop_managed
            .connections
            .disconnect(&ready.main.fingerprint());
        sim.clock().advance(Duration::from_secs(1)).await;
        sim.clock().settle().await;
        // The peer's address answers nothing, so the handshake is still pending when the case
        // looks: the listing waits for the dial rather than being answered from nowhere. The
        // address is reachable again below, so the dial then completes.
        sim.link().silence(ready.main.addr());
        let tools = ready.laptop_messages.tools.clone();
        let connections = Arc::clone(&ready.laptop_managed.connections);
        let endpoint = ready.laptop_managed.endpoint.clone();
        let peer = ready.main.fingerprint();
        let asked = tokio::spawn(async move {
            tools
                .list(&connections, &endpoint, &peer)
                .await
                .map_err(|error| error.to_string())
        });
        sim.clock().advance(Duration::from_secs(2)).await;
        if asked.is_finished() {
            return Err("the listing finished while the dial could not reach the peer".to_owned());
        }
        sim.link().resume(ready.main.addr());
        let answer = within(&sim, LONG, asked)
            .await?
            .map_err(|error| format!("the listing's task did not finish: {error}"))??;
        if answer.catalogue().is_none() {
            return Err(format!(
                "a listing that dialled was answered `{answer:?}`, not a catalogue"
            ));
        }
        Ok(())
    })
}

/// A listing a person asks for against a peer that is not there is answered with the pair's own
/// failure, in the one vocabulary an action's request uses, and the ask costs one dial rather
/// than a dial a second.
///
/// The pair's connection is taken away and the peer's address is silenced, so the ask's dial
/// spends the connect budget and reports that the beacon could not be reached with the address
/// named: the answer is [`Refusal::BeaconUnreachable`] — not a bare "not reached" — and the pair
/// made the one dial.
///
/// The dialling machine's manager is built with no beacon of its own and no presence, so the
/// tunnel stage never runs and the direct answer stands. A configured beacon would add the
/// tunnel's refusal to that answer.
pub(crate) fn a_listing_to_a_peer_that_is_not_there_names_the_failure() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let ready = ready_with_catalogue_without_tunnel(
            &sim,
            &beacon,
            Arc::new(NoFloor),
            Catalogue::new(Vec::new()),
        )
        .await?;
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
        let answered = within(&sim, LONG, ask(&ready)).await?;
        match &answered {
            Err(Refusal::BeaconUnreachable { cause }) => {
                if cause.is_empty() {
                    return Err("the failure names no cause for the dial".to_owned());
                }
            }
            other => {
                return Err(format!(
                    "a listing to a peer that is not there was answered `{other:?}`, not the \
                     pair's own failure"
                ));
            }
        }
        // One dial, not one a second: the ask waited on the policy's own moment.
        match ready
            .laptop_managed
            .connections
            .recovery(&ready.main.fingerprint())
        {
            Recovery::Waiting { dial: 1, .. } => {}
            other => {
                return Err(format!(
                    "one listing ask left the pair reading `{other}`, not the one dial it made"
                ));
            }
        }
        if ready.main_messages.executions.count() != 0 {
            return Err("a listing nothing carried still ran on the receiver".to_owned());
        }
        sim.link().resume(ready.main.addr());
        Ok(())
    })
}

/// A listing the far side never answers — the pair is connected, but nothing on the far machine
/// serves its requests — answers not reached within the listing's own budget, and the catalogue
/// comes back once the service runs: it was the missing answer, not a refusal.
pub(crate) fn a_listing_whose_answer_never_comes_answers_not_reached() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let catalogue = Catalogue::new(vec![Tool::new("read-file", "read one file")]);
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), catalogue.clone()).await?;
        grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        // The main's service is not running: the connection is up and the request goes out, but
        // no answer comes, so the read spends its whole budget rather than being held.
        let started = sim.clock().elapsed();
        let asked = within(&sim, LISTING_BUDGET + Duration::from_secs(10), list(&ready)).await?;
        let spent = sim.clock().elapsed() - started;
        let answer = asked?;
        if answer != Listing::NotReached {
            return Err(format!(
                "a listing nothing answered was answered `{answer:?}`, not not-reached"
            ));
        }
        if spent > LISTING_BUDGET {
            return Err(format!(
                "a listing nothing answered answered after {spent:?}, past {LISTING_BUDGET:?}"
            ));
        }
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let again = within(&sim, LONG, list(&ready)).await??;
        if again.catalogue() != Some(&catalogue) {
            return Err(format!(
                "a listing answered once the service ran was `{again:?}`, not the catalogue"
            ));
        }
        Ok(())
    })
}

/// A listing whose answer arrives and is not a frame this build reads answers not reached: the far
/// side spoke, nothing it said is an answer this build can use, and nothing is held — so the
/// catalogue comes back once the machine's own service answers instead.
pub(crate) fn a_listing_whose_answer_is_not_one_this_build_reads_answers_not_reached()
-> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let catalogue = Catalogue::new(vec![Tool::new("read-file", "read one file")]);
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), catalogue.clone()).await?;
        grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        // The main's own service is not running, so the rig answers the streams it opens: the
        // bytes that come back are ones this build would never write.
        let connection = ready
            .main_managed
            .connections
            .traffic(&ready.laptop.fingerprint())
            .ok_or("the pair lost its connection")?
            .connection()
            .clone();
        let answerer = tokio::spawn(async move {
            while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                let mut request = [0u8; 64];
                let _ = recv.read(&mut request).await;
                let _ = send
                    .write_all(b"not a listing answer this build reads")
                    .await;
                let _ = send.finish();
            }
        });
        let answer = within(&sim, LISTING_BUDGET + Duration::from_secs(10), list(&ready)).await??;
        answerer.abort();
        if answer != Listing::NotReached {
            return Err(format!(
                "a listing answered with bytes this build cannot read was answered `{answer:?}`"
            ));
        }
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let again = within(&sim, LONG, list(&ready)).await??;
        if again.catalogue() != Some(&catalogue) {
            return Err(format!(
                "a listing answered once the service ran was `{again:?}`, not the catalogue"
            ));
        }
        Ok(())
    })
}

/// A listing whose receiver cannot read its own record answers not reached rather than a refusal: a
/// fault that may pass leaves the receiver retrying while the caller's budget runs out and its
/// service keeps serving, and a record whose bytes are not one this build reads ends that service —
/// either way without an answer.
pub(crate) fn a_listing_the_receiver_cannot_read_its_record_answers_not_reached()
-> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let catalogue = Catalogue::new(vec![Tool::new("read-file", "read one file")]);
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), catalogue.clone()).await?;
        grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        // A fault that may pass: the receiver's records directory is not there, so its read is
        // deferred and its service retries. The caller's own budget is what ends the wait. The
        // guard puts the records back however this case ends.
        let hidden = ready
            .main
            .storage()
            .remove_records_dir()
            .map_err(io_error)?;
        let answer = within(&sim, LISTING_BUDGET + Duration::from_secs(10), list(&ready)).await??;
        if answer != Listing::NotReached {
            return Err(format!(
                "a listing whose receiver could not read its record was answered `{answer:?}`"
            ));
        }
        if !ready.main_messages.running() {
            return Err("a deferred record fault ended the receiver's service".to_owned());
        }
        // The service was retrying, not gone: with the record back, the catalogue answers.
        hidden.restore().map_err(io_error)?;
        let again = within(&sim, LONG, list(&ready)).await??;
        if again.catalogue() != Some(&catalogue) {
            return Err(format!(
                "a listing answered once the record was back was `{again:?}`, not the catalogue"
            ));
        }
        // A fault that may not pass: bytes that are not a record end the receiver's service, and
        // the caller sees the same not-reached rather than a refusal it could word.
        ready
            .main
            .storage()
            .write_record(
                &ready.laptop.fingerprint(),
                b"not a record this build reads",
            )
            .map_err(io_error)?;
        let answer = within(&sim, LISTING_BUDGET + Duration::from_secs(10), list(&ready)).await??;
        if answer != Listing::NotReached {
            return Err(format!(
                "a listing whose receiver record is not one it reads was answered `{answer:?}`"
            ));
        }
        let ended = within(&sim, LONG, ready.main_messages.refusal()).await??;
        match ended {
            InboxError::Rights(error) if matches!(&*error, RightsError::Record(_)) => Ok(()),
            other => Err(format!(
                "the receiver's service ended with `{other}`, not the record's own refusal"
            )),
        }
    })
}

/// A listing for a pair whose record went away under the live connection is refused at the
/// authenticate step, and no row is written: there is no pair to record against. The record back
/// answers the catalogue again.
pub(crate) fn a_listing_for_a_pair_whose_record_is_gone_is_refused_without_a_row()
-> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let catalogue = Catalogue::new(vec![Tool::new("read-file", "read one file")]);
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), catalogue.clone()).await?;
        grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let peer = ready.laptop.fingerprint();
        let saved = ready.main.storage().read_record(&peer).map_err(io_error)?;
        let before = recorded(&ready.main)?;
        // The record goes away under the live connection: the request still arrives, but there is
        // no pair to decide for and no pair to record against.
        ready
            .main
            .storage()
            .remove_record(&peer)
            .map_err(io_error)?;
        let answer = within(&sim, LISTING_BUDGET + Duration::from_secs(10), list(&ready)).await??;
        match answer {
            Listing::Refused {
                step: Step::Authenticate,
            } => {}
            other => {
                return Err(format!(
                    "a listing with no record was answered `{other:?}`, not a refusal at the \
                     authenticate step"
                ));
            }
        }
        if recorded(&ready.main)? != before {
            return Err("a listing with no record wrote an audit row".to_owned());
        }
        // The record back is the pair again: the same listing answers the catalogue.
        ready
            .main
            .storage()
            .write_record(&peer, &saved)
            .map_err(io_error)?;
        let again = within(&sim, LONG, list(&ready)).await??;
        if again.catalogue() != Some(&catalogue) {
            return Err(format!(
                "a listing answered once the record was back was `{again:?}`, not the catalogue"
            ));
        }
        Ok(())
    })
}

/// A listing for a pair this machine's record refuses fails locally, before any request leaves,
/// with the record's own refusal: a withdrawal, a closed pair and a record it cannot read each
/// answer themselves, and the catalogue comes back once the record does.
pub(crate) fn a_listing_the_record_refuses_fails_locally() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let catalogue = Catalogue::new(vec![Tool::new("read-file", "read one file")]);
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), catalogue.clone()).await?;
        grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let pair = pair(&ready.main, &label("admin")?);
        let egor = person("egor")?;
        // A person withdraws this machine's trust: the listing is refused at once.
        ready
            .laptop
            .rights()?
            .withdraw_trust(&ready.main.fingerprint(), egor.clone(), NOW)
            .map_err(|error| error.to_string())?;
        let refused = list_refusal(&sim, &ready).await?;
        if refused != Refusal::TrustWithdrawn {
            return Err(format!(
                "a listing under a withdrawn trust answered `{refused:?}`, not the withdrawal"
            ));
        }
        // A person restores it: the same call answers the catalogue, so the withdrawal was the
        // cause and not a broken pair.
        ready
            .laptop
            .rights()?
            .restore_trust(&pair, egor.clone(), NOW)
            .map_err(|error| error.to_string())?;
        let listed = within(&sim, LONG, list(&ready)).await??;
        if listed.catalogue() != Some(&catalogue) {
            return Err(format!(
                "a listing after trust was restored was `{listed:?}`, not the catalogue"
            ));
        }
        // Three failed comparisons close the pair on this machine.
        let store = ready.laptop.records();
        for _ in 0..Limits::default().max_failures {
            store
                .record_failure(&ready.main.fingerprint())
                .map_err(|error| error.to_string())?;
        }
        let refused = list_refusal(&sim, &ready).await?;
        if refused != Refusal::Closed {
            return Err(format!(
                "a listing for a closed pair answered `{refused:?}`, not the closure"
            ));
        }
        // A person clears the lock, and the record is then unreadable.
        ready
            .laptop
            .rights()?
            .clear_attempt_lock(&ready.main.fingerprint(), egor, NOW)
            .map_err(|error| error.to_string())?;
        ready
            .laptop
            .storage()
            .write_record(&ready.main.fingerprint(), b"not a record")
            .map_err(io_error)?;
        let refused = list_refusal(&sim, &ready).await?;
        if !matches!(refused, Refusal::Unreadable { .. }) {
            return Err(format!(
                "a listing for a record that cannot be read answered `{refused:?}`, not the \
                 unreadable record"
            ));
        }
        Ok(())
    })
}

/// A peer without "work on me" is refused a listing at the right step, and the same listing
/// answers the catalogue once a person grants it.
pub(crate) fn a_peer_without_the_right_is_refused_a_listing() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let catalogue = Catalogue::new(vec![Tool::new("read-file", "read one file")]);
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), catalogue.clone()).await?;
        let pair = grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        withdraw_work(&ready.main, &pair)?;
        let refused = within(&sim, LONG, list(&ready)).await??;
        let Listing::Refused { step } = refused else {
            return Err(format!(
                "a listing under a withdrawn right was answered `{refused:?}`, not a refusal"
            ));
        };
        if step != Step::Right {
            return Err(format!(
                "the refusal came from `{step}`, not from the right"
            ));
        }
        ready
            .main
            .rights()?
            .grant(
                &pair,
                Capability::WORK,
                Authority::Person(person("egor")?),
                None,
                NOW,
            )
            .map_err(|error| error.to_string())?;
        let again = within(&sim, LONG, list(&ready)).await??;
        if again.catalogue() != Some(&catalogue) {
            return Err(format!(
                "the same listing after the grant was answered `{again:?}`, not the catalogue"
            ));
        }
        Ok(())
    })
}

/// The host's floor refuses a listing at the floor step, and it is asked with the pair and the
/// one capability that covers listing and acting, nothing else.
pub(crate) fn the_hosts_floor_refuses_a_listing() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let catalogue = Catalogue::new(vec![Tool::new("read-file", "read one file")]);
        let asked: Arc<Mutex<Vec<(Pair, Capability)>>> = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&asked);
        let floor = move |pair: &Pair, capability: Capability| -> Option<String> {
            recorder
                .lock()
                .expect("the floor's record is not poisoned")
                .push((pair.clone(), capability));
            (capability == Capability::WORK).then(|| "not on this host".to_owned())
        };
        let floor: Arc<dyn Floor + Send + Sync> = Arc::new(floor);
        let ready = ready_with_catalogue(&sim, &beacon, floor, catalogue).await?;
        grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let refused = within(&sim, LONG, list(&ready)).await??;
        let Listing::Refused { step } = refused else {
            return Err(format!(
                "a listing the floor refused was answered `{refused:?}`, not a refusal"
            ));
        };
        if step != Step::Floor {
            return Err(format!(
                "the refusal came from `{step}`, not from the floor"
            ));
        }
        let pair = pair(&ready.laptop, &label("admin")?);
        let asked = asked.lock().expect("the floor's record is not poisoned");
        if asked.is_empty() {
            return Err("the host's floor was never asked".to_owned());
        }
        if let Some((named, capability)) = asked
            .iter()
            .find(|(named, capability)| *named != pair || *capability != Capability::WORK)
        {
            return Err(format!(
                "the floor was asked about `{capability}` for {named:?}, not work on me for the \
                 asking pair"
            ));
        }
        Ok(())
    })
}

/// A flood of listings is slowed with a delay the sender is told, and the same peer's messages
/// and actions are unaffected: the listing window is the tools layer's own, and a flood of
/// listings leaves every token of the action window to the actions.
pub(crate) fn a_flood_of_listings_is_slowed_and_messages_and_actions_are_unaffected()
-> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), Catalogue::new(Vec::new()))
                .await?;
        grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        for n in 1..=MAX_LISTINGS_PER_WINDOW {
            let answer = within(&sim, LONG, list(&ready)).await??;
            if answer.catalogue().is_none() {
                return Err(format!(
                    "listing {n} of the window was answered `{answer:?}`, not a catalogue"
                ));
            }
        }
        let throttled = within(&sim, LONG, list(&ready)).await??;
        let Listing::SlowDown { .. } = throttled else {
            return Err(format!(
                "the listing past the window was answered `{throttled:?}`, not a slow-down"
            ));
        };
        // The message layer counts its own window, so the flood of listings leaves a message
        // beside it untouched.
        ready
            .laptop_messages
            .serve(&ready.laptop_managed.connections, &ready.main);
        messages::send(
            &ready.laptop_messages.messages,
            &ready.main.fingerprint(),
            NOW,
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
        // The action layer counts its own window too: the flood spent none of its tokens, so
        // every action the window allows still runs beside it.
        ready.main_messages.executions.run(b"ran beside the flood");
        for n in 1..=MAX_ACTIONS_PER_WINDOW {
            let ran = within(
                &sim,
                LONG,
                actions::request(
                    &ready.laptop_messages.actions,
                    &ready.laptop_managed.connections,
                    &ready.laptop_managed.endpoint,
                    &ready.main.fingerprint(),
                    id(u64::from(n)),
                    ActionKind::COMMAND,
                    b"a command beside the flood",
                ),
            )
            .await?
            .map_err(|error| error.to_string())?;
            if !ran_with(&ran, b"ran beside the flood") {
                return Err(format!(
                    "action {n} of the window beside the flood was answered `{ran:?}`, not a run"
                ));
            }
        }
        Ok(())
    })
}

/// A peer's slow-down delay is read as between [`MIN_THROTTLE_WAIT`] and one [`LISTING_WINDOW`].
pub(crate) fn a_listing_delay_from_the_wire_is_bounded() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), Catalogue::new(Vec::new()))
                .await?;
        grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        // The main's own service is not running, so the rig answers its streams: status 3 is a
        // slow-down, and 0x03 is the wait it names, in whole seconds.
        let answers: Vec<Vec<u8>> = [0u32, u32::MAX]
            .into_iter()
            .map(|delay| {
                let mut answer = b"mahbot-peer-tools-answer".to_vec();
                answer.push(1);
                answer.extend_from_slice(&field(0x01, &[3]));
                answer.extend_from_slice(&field(0x03, &delay.to_be_bytes()));
                answer
            })
            .collect();
        let connection = ready
            .main_managed
            .connections
            .traffic(&ready.laptop.fingerprint())
            .ok_or("the pair lost its connection")?
            .connection()
            .clone();
        let answerer = tokio::spawn(async move {
            for answer in answers {
                let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                    return;
                };
                let mut request = [0u8; 64];
                let _ = recv.read(&mut request).await;
                let _ = send.write_all(&answer).await;
                let _ = send.finish();
            }
        });
        for (named, want) in [(0, MIN_THROTTLE_WAIT), (u32::MAX, LISTING_WINDOW)] {
            let answer = within(&sim, LONG, list(&ready)).await??;
            let Listing::SlowDown { retry_after } = answer else {
                return Err(format!(
                    "a peer that named {named} seconds of wait was answered `{answer:?}`, not a \
                     slow-down"
                ));
            };
            if retry_after != want {
                return Err(format!(
                    "a peer that named {named} seconds of wait was read as {retry_after:?}, not \
                     {want:?}"
                ));
            }
        }
        answerer.abort();
        Ok(())
    })
}

/// A catalogue answer is the pair's traffic: the connection that carried it is a used
/// connection, not a dial that carried nothing. A refusal takes nothing, so it does not count.
pub(crate) fn a_catalogue_answer_is_the_pairs_traffic() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), Catalogue::new(Vec::new()))
                .await?;
        let pair = grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let before = ready
            .laptop_managed
            .connections
            .traffic(&ready.main.fingerprint())
            .ok_or("the pair has no live connection before the listing")?
            .taken();
        let answer = within(&sim, LONG, list(&ready)).await??;
        if answer.catalogue().is_none() {
            return Err(format!(
                "the listing was answered `{answer:?}`, not a catalogue"
            ));
        }
        let traffic = ready
            .laptop_managed
            .connections
            .traffic(&ready.main.fingerprint())
            .ok_or("the pair lost its connection after the listing")?;
        if traffic.taken() != before + 1 {
            return Err(format!(
                "a catalogue answer is measured as {} takes, not {}",
                traffic.taken(),
                before + 1
            ));
        }
        // The same connection, one refused listing later, stands where the catalogue left it.
        let served = traffic.taken();
        withdraw_work(&ready.main, &pair)?;
        let refused = within(&sim, LONG, list(&ready)).await??;
        if !matches!(refused, Listing::Refused { .. }) {
            return Err(format!(
                "the listing without the right was answered `{refused:?}`, not a refusal"
            ));
        }
        let traffic = ready
            .laptop_managed
            .connections
            .traffic(&ready.main.fingerprint())
            .ok_or("the pair lost its connection after the refusal")?;
        if traffic.taken() != served {
            return Err(format!(
                "a refused listing is measured as {} takes, not the {served} it was",
                traffic.taken()
            ));
        }
        Ok(())
    })
}

/// A request the receiver cannot read is answered nothing: a frame whose version byte is not a
/// version this build writes ends the stream with no answer, so nothing runs and nothing is
/// recorded. What the caller's own read makes of an answer that never came is
/// [`a_listing_whose_answer_never_comes_answers_not_reached`]'s.
pub(crate) fn a_malformed_listing_request_is_answered_nothing() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), Catalogue::new(Vec::new()))
                .await?;
        grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let before = recorded(&ready.main)?;
        let connection = wait_live(
            &sim,
            &ready.laptop_managed.connections,
            &ready.main.fingerprint(),
        )
        .await?;
        // The request magic with a version byte of zero, which is not a frame this build reads.
        let mut request = b"mahbot-peer-tools".to_vec();
        request.push(0);
        let answer = within(&sim, LONG, offer_frame(&connection, &request, ANSWER_BYTES)).await??;
        if !answer.is_empty() {
            return Err(format!(
                "a request this build cannot read was answered `{}`, not silence",
                String::from_utf8_lossy(&answer)
            ));
        }
        if ready.main_messages.executions.count() != 0 {
            return Err(
                "a request this build cannot read was handed to the machine's own code".to_owned(),
            );
        }
        if recorded(&ready.main)? != before {
            return Err("a request this build cannot read wrote an audit row".to_owned());
        }
        Ok(())
    })
}

/// A named tool call runs as an action, and the executor is handed the tool's name beside the
/// body, under the pair the call ran for; a body exactly at the action layer's cap arrives whole.
pub(crate) fn a_named_tool_runs_and_the_executor_is_handed_its_name() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let catalogue = Catalogue::new(vec![Tool::new("read-file", "read one file")]);
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), catalogue.clone()).await?;
        let pair = grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        ready.main_messages.executions.run(b"the file's text");
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let answer = within(&sim, LONG, invoke(&ready, id(1), "read-file", b"body")).await??;
        if !ran_with(&answer, b"the file's text") {
            return Err(format!(
                "the tool call was answered `{answer:?}`, not a run"
            ));
        }
        let handed = ready.main_messages.executions.handed();
        let [execution] = &handed[..] else {
            return Err(format!(
                "the receiver's own code was handed {} actions, not one",
                handed.len()
            ));
        };
        if execution.tool != Some("read-file".to_owned()) {
            return Err(format!(
                "the executor was handed the tool {:?}, not `read-file`",
                execution.tool
            ));
        }
        if execution.kind != ActionKind::TOOL {
            return Err(format!(
                "the execution's kind is `{}`, not a tool call",
                execution.kind
            ));
        }
        if execution.body != b"body" {
            return Err(format!(
                "the execution's body is `{}`, not the one composed",
                String::from_utf8_lossy(&execution.body)
            ));
        }
        if execution.id != id(1) {
            return Err(format!(
                "the execution's identifier is {}, not the one composed",
                execution.id
            ));
        }
        if execution.peer != ready.laptop.fingerprint() {
            return Err("the execution names another author".to_owned());
        }
        if execution.pair != pair {
            return Err(format!(
                "the execution names the pair {:?}, not the main's",
                execution.pair
            ));
        }
        // The body cap is the action layer's, and a tool body exactly at it is carried whole.
        let full = vec![b'x'; MAX_ACTION_BODY_BYTES];
        let answer = within(&sim, LONG, invoke(&ready, id(2), "read-file", &full)).await??;
        if !ran_with(&answer, b"the file's text") {
            return Err(format!(
                "the tool call at the body cap was answered `{answer:?}`, not a run"
            ));
        }
        let handed = ready.main_messages.executions.handed();
        let last = handed
            .last()
            .ok_or("the receiver's own code was handed nothing")?;
        if last.body != full {
            return Err(format!(
                "the executor was handed {} bytes of the body, not the {} composed",
                last.body.len(),
                full.len()
            ));
        }
        Ok(())
    })
}

/// A tool call the receiver cannot say it finished — its own code outlives the execution budget —
/// is answered unknown and marked unknown on the caller's machine, and the crate never offers the
/// identifier again: a repeat is answered unknown without reaching the executor.
pub(crate) fn a_tool_call_the_receiver_could_not_finish_is_marked_unknown_and_not_retried()
-> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let catalogue = Catalogue::new(vec![Tool::new("read-file", "read one file")]);
        let ready = ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), catalogue).await?;
        grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        // The receiver's own code outlives the execution budget, so its answer is unknown.
        ready.main_messages.executions.hold_for(
            &ready.laptop.fingerprint(),
            EXECUTION_BUDGET * 2,
            b"slow",
        );
        let answer = within(
            &sim,
            EXECUTION_BUDGET + Duration::from_secs(10),
            invoke(&ready, id(1), "read-file", b"body"),
        )
        .await??;
        if answer != ActionAnswer::Unknown {
            return Err(format!(
                "a tool call past the execution budget was answered `{answer:?}`, not unknown"
            ));
        }
        // The receiver could not say whether it ran, so the sender keeps the durable mark.
        let marks = ready
            .laptop_messages
            .actions
            .unknown(&ready.main.fingerprint())
            .map_err(|error| error.to_string())?;
        if !marks.iter().any(|mark| mark.id == id(1)) {
            return Err(format!(
                "a tool call the receiver could not finish left no durable mark: {marks:?}"
            ));
        }
        let repeat = within(&sim, LONG, invoke(&ready, id(1), "read-file", b"body")).await??;
        if repeat != ActionAnswer::Unknown {
            return Err(format!(
                "a repeat of an unknown tool call was answered `{repeat:?}`, not unknown"
            ));
        }
        if ready.main_messages.executions.count() != 1 {
            return Err(format!(
                "a repeat of an unknown tool call was handed to the receiver's own code ({} \
                 executions)",
                ready.main_messages.executions.count()
            ));
        }
        Ok(())
    })
}

/// A repeated tool call is answered already executed, and the executor runs once.
pub(crate) fn a_repeated_tool_call_is_already_executed() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let catalogue = Catalogue::new(vec![Tool::new("read-file", "read one file")]);
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), catalogue.clone()).await?;
        grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        ready.main_messages.executions.run(b"done");
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let first = within(&sim, LONG, invoke(&ready, id(1), "read-file", b"body")).await??;
        if !ran_with(&first, b"done") {
            return Err(format!(
                "the first call was answered `{first:?}`, not a run"
            ));
        }
        let second = within(&sim, LONG, invoke(&ready, id(1), "read-file", b"body")).await??;
        if second != ActionAnswer::AlreadyExecuted {
            return Err(format!(
                "the repeat was answered `{second:?}`, not already executed"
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

/// An undeclared tool is answered before anything runs and is not remembered: the same
/// identifier runs the declared tool afterwards.
pub(crate) fn an_undeclared_tool_is_answered_no_such_tool_and_is_not_remembered()
-> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let catalogue = Catalogue::new(vec![Tool::new("read-file", "read one file")]);
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), catalogue.clone()).await?;
        grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        ready.main_messages.executions.run(b"done");
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let unknown = within(&sim, LONG, invoke(&ready, id(1), "nope", b"body")).await??;
        if unknown != ActionAnswer::NoSuchTool {
            return Err(format!(
                "an undeclared tool was answered `{unknown:?}`, not no such tool"
            ));
        }
        if ready.main_messages.executions.count() != 0 {
            return Err("an undeclared tool was handed to the machine's own code".to_owned());
        }
        let again = within(&sim, LONG, invoke(&ready, id(1), "nope", b"body")).await??;
        if again != ActionAnswer::NoSuchTool {
            return Err(format!(
                "a repeat of an undeclared tool was answered `{again:?}`, not no such tool"
            ));
        }
        // Nothing was authorised, so nothing was recorded: the two answers above leave the log
        // as the run below will find it.
        if ready
            .main
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?
            .iter()
            .any(|entry| matches!(entry.act, Act::ToolExecuted { .. }))
        {
            return Err("an undeclared tool wrote an authorisation row".to_owned());
        }
        // The identifier was never spent, so the declared tool runs under it.
        let ran = within(&sim, LONG, invoke(&ready, id(1), "read-file", b"body")).await??;
        if !ran_with(&ran, b"done") {
            return Err(format!(
                "the declared tool under the same identifier was answered `{ran:?}`, not a run"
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

/// A declined tool call is answered not run and is not remembered: the same identifier is
/// offered again and runs once the executor takes it.
pub(crate) fn a_declined_tool_is_not_run_and_is_not_remembered() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let catalogue = Catalogue::new(vec![Tool::new("read-file", "read one file")]);
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), catalogue.clone()).await?;
        grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let declined = within(&sim, LONG, invoke(&ready, id(1), "read-file", b"body")).await??;
        if declined != ActionAnswer::NotRun {
            return Err(format!(
                "a declined tool call was answered `{declined:?}`, not not-run"
            ));
        }
        ready.main_messages.executions.run(b"done");
        let again = within(&sim, LONG, invoke(&ready, id(1), "read-file", b"body")).await??;
        if !ran_with(&again, b"done") {
            return Err(format!(
                "the same call once the executor took it was answered `{again:?}`, not a run"
            ));
        }
        Ok(())
    })
}

/// A tool's name is matched exactly: the same letters in another case name no tool.
pub(crate) fn a_tool_name_is_matched_exactly() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let catalogue = Catalogue::new(vec![Tool::new("read-file", "read one file")]);
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), catalogue.clone()).await?;
        grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        ready.main_messages.executions.run(b"done");
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let other_case = within(&sim, LONG, invoke(&ready, id(1), "Read-File", b"body")).await??;
        if other_case != ActionAnswer::NoSuchTool {
            return Err(format!(
                "`Read-File` was answered `{other_case:?}`, not no such tool"
            ));
        }
        let declared = within(&sim, LONG, invoke(&ready, id(2), "read-file", b"body")).await??;
        if !ran_with(&declared, b"done") {
            return Err(format!(
                "the declared name was answered `{declared:?}`, not a run"
            ));
        }
        Ok(())
    })
}

/// A tool call with no name is a frame this build cannot read: the name travels beside the body,
/// and a call of the tool kind without one is answered unreadable.
pub(crate) fn a_tool_call_without_a_name_is_unreadable() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let catalogue = Catalogue::new(vec![Tool::new("read-file", "read one file")]);
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), catalogue.clone()).await?;
        grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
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
        // The identifier, the tool kind and a body, and no `0x04` field naming the tool.
        let mut frame = ACTION_MAGIC.to_vec();
        frame.push(ACTION_VERSION);
        frame.extend_from_slice(&field(0x01, id(1).as_bytes()));
        frame.extend_from_slice(&field(0x02, &[2]));
        frame.extend_from_slice(&field(0x03, b"body"));
        let answer = within(&sim, LONG, offer_bytes(&connection, &frame)).await??;
        if answer != ActionAnswer::Unreadable {
            return Err(format!(
                "a tool call with no name was answered `{answer:?}`, not unreadable"
            ));
        }
        if ready.main_messages.executions.count() != 0 {
            return Err("a tool call with no name was handed to the machine's own code".to_owned());
        }
        Ok(())
    })
}

/// The typed refusal `name` gets on this machine, or the reason it was not refused locally.
async fn refuse_name(ready: &Ready, name: &str) -> Result<ToolNameError, String> {
    match actions::invoke(
        &ready.laptop_messages.actions,
        &ready.laptop_managed.connections,
        &ready.laptop_managed.endpoint,
        &ready.main.fingerprint(),
        id(1),
        name,
        b"",
    )
    .await
    {
        Err(ActionError::ToolName(reason)) => Ok(reason),
        other => Err(format!(
            "the name `{name}` was not refused locally: {other:?}"
        )),
    }
}

/// A name that cannot name a tool is refused on this machine before anything is sent: empty,
/// past the name's cap, or holding a character a name may not. A tool call asked for through the
/// command verb is refused with its own reason rather than a name's.
pub(crate) fn a_name_that_cannot_name_a_tool_is_refused_locally() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let catalogue = Catalogue::new(vec![Tool::new("read-file", "read one file")]);
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), catalogue.clone()).await?;
        grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        ready.main_messages.executions.run(b"done");
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let long = "a".repeat(MAX_TOOL_NAME_BYTES + 1);
        if refuse_name(&ready, "").await? != ToolNameError::Empty {
            return Err("an empty name was refused for another reason".to_owned());
        }
        match refuse_name(&ready, &long).await? {
            ToolNameError::TooLong { bytes } if bytes == long.len() => {}
            other => {
                return Err(format!(
                    "a name of {} bytes was refused as `{other}`",
                    long.len()
                ));
            }
        }
        match refuse_name(&ready, "read file").await? {
            ToolNameError::Character { character: ' ' } => {}
            other => {
                return Err(format!(
                    "a name with a space was refused as `{other}`, not for its character"
                ));
            }
        }
        // A tool call asked for through the command verb is refused with its own reason, not as
        // a name that is empty.
        let misuse = actions::request(
            &ready.laptop_messages.actions,
            &ready.laptop_managed.connections,
            &ready.laptop_managed.endpoint,
            &ready.main.fingerprint(),
            id(9),
            ActionKind::TOOL,
            b"body",
        )
        .await;
        match misuse {
            Err(ActionError::UseInvoke) => {}
            other => {
                return Err(format!(
                    "a tool call asked for through the command verb was answered `{other:?}`, \
                     not use-invoke"
                ));
            }
        }
        if ready.main_messages.executions.count() != 0 {
            return Err(format!(
                "a name that cannot name a tool was handed to the machine's own code {} times",
                ready.main_messages.executions.count()
            ));
        }
        Ok(())
    })
}

/// The audit names the tool a call ran and never carries its body: the row says which tool was
/// authorised, and the body stays on the wire and in the executor's hands.
pub(crate) fn the_audit_names_the_tool_and_carries_no_body() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let catalogue = Catalogue::new(vec![Tool::new("read-file", "read one file")]);
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), catalogue.clone()).await?;
        let pair = grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        ready.main_messages.executions.run(b"done");
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let body = b"secret-body";
        let answer = within(&sim, LONG, invoke(&ready, id(1), "read-file", body)).await??;
        if !ran_with(&answer, b"done") {
            return Err(format!(
                "the tool call was answered `{answer:?}`, not a run"
            ));
        }
        let recorded = ready
            .main
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?;
        let Some(entry) = recorded
            .iter()
            .find(|entry| matches!(entry.act, Act::ToolExecuted { .. }))
        else {
            return Err("the tool call is not in the main's log".to_owned());
        };
        let Act::ToolExecuted {
            pair: named,
            capability,
            name,
            id: named_id,
            ..
        } = &entry.act
        else {
            return Err("the entry is not a tool execution".to_owned());
        };
        if *named != pair {
            return Err(format!(
                "the execution names the pair {named:?}, not the main's"
            ));
        }
        if *capability != Capability::WORK {
            return Err(format!(
                "the execution was recorded under `{capability}`, not work on me"
            ));
        }
        if name != b"read-file" {
            return Err(format!(
                "the execution names the tool `{}`, not `read-file`",
                String::from_utf8_lossy(name)
            ));
        }
        if *named_id != *id(1).as_bytes() {
            return Err("the execution was recorded under another identifier".to_owned());
        }
        let raw = ready.main.storage().read_audit().map_err(io_error)?;
        if holds_bytes(&raw, body) {
            return Err("the log carries the tool call's body".to_owned());
        }
        Ok(())
    })
}

/// A refused listing is recorded as a listing, not as a refused action: a person reading the log
/// can tell a peer that tried to enumerate this machine's tools from one that tried to run
/// something.
///
/// The main's pair holds only the default write right, so the listing is refused because it
/// holds no work-on-me right at all — the `NoRight` row, which is what a listing without the
/// right leaves behind.
pub(crate) fn a_refused_listing_is_recorded_as_a_listing() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let catalogue = Catalogue::new(vec![Tool::new("read-file", "read one file")]);
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), catalogue.clone()).await?;
        let pair = pair(&ready.laptop, &label("admin")?);
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let before = ready
            .main
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?
            .len();
        let refused = within(&sim, LONG, list(&ready)).await??;
        if refused != (Listing::Refused { step: Step::Right }) {
            return Err(format!(
                "a listing without work on me was answered `{refused:?}`, not a refusal at the \
                 right"
            ));
        }
        let recorded = ready
            .main
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?;
        let added = &recorded[before..];
        let listing = added
            .iter()
            .find(|entry| matches!(entry.act, Act::ListingRefused { .. }))
            .ok_or("the refused listing is not in the main's log")?;
        let Act::ListingRefused {
            pair: named,
            capability,
            refusal,
        } = &listing.act
        else {
            return Err("the entry is not a refused listing".to_owned());
        };
        if *named != pair {
            return Err(format!(
                "the refusal names the pair {named:?}, not the main's"
            ));
        }
        if *capability != Capability::WORK {
            return Err(format!(
                "the refusal was recorded under `{capability}`, not work on me"
            ));
        }
        if *refusal
            != (Refusal::NoRight {
                capability: Capability::WORK,
            })
        {
            return Err(format!("the refusal is recorded as `{refusal}`"));
        }
        if added.iter().any(|entry| {
            matches!(&entry.act, Act::Refused { capability, .. }
                if *capability == Capability::WORK)
        }) {
            return Err("the refused listing was recorded as a refused action".to_owned());
        }
        Ok(())
    })
}

/// A tool call without "work on me" is refused at the right step and does not run, and the same
/// identifier runs once a person grants the right.
pub(crate) fn a_tool_call_without_the_right_is_refused_and_does_not_run() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let catalogue = Catalogue::new(vec![Tool::new("read-file", "read one file")]);
        let ready =
            ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), catalogue.clone()).await?;
        let pair = grant_work(&ready.main, &ready.laptop, &label("admin")?)?;
        ready.main_messages.executions.run(b"done");
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        withdraw_work(&ready.main, &pair)?;
        let refused = within(&sim, LONG, invoke(&ready, id(1), "read-file", b"body")).await??;
        let ActionAnswer::Refused { step } = refused else {
            return Err(format!(
                "a tool call under a withdrawn right was answered `{refused:?}`, not a refusal"
            ));
        };
        if step != Step::Right {
            return Err(format!(
                "the refusal came from `{step}`, not from the right"
            ));
        }
        if ready.main_messages.executions.count() != 0 {
            return Err("a refused tool call was handed to the machine's own code".to_owned());
        }
        ready
            .main
            .rights()?
            .grant(
                &pair,
                Capability::WORK,
                Authority::Person(person("egor")?),
                None,
                NOW,
            )
            .map_err(|error| error.to_string())?;
        let ran = within(&sim, LONG, invoke(&ready, id(1), "read-file", b"body")).await??;
        if !ran_with(&ran, b"done") {
            return Err(format!(
                "the same tool call after the grant was answered `{ran:?}`, not a run"
            ));
        }
        Ok(())
    })
}

/// A tool's rows are its own: the execution and the refused listing are each recorded.
///
/// An authorised tool call is recorded as a `tool executed` row and runs, a person's withdrawal
/// lands beside it, and a listing the record refuses is recorded as a listing refusal rather than
/// answered and forgotten.
pub(crate) fn a_tool_row_and_a_refused_listing_are_each_recorded() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let catalogue = Catalogue::new(vec![Tool::new("read-file", "read one file")]);
        let ready = ready_with_catalogue(&sim, &beacon, Arc::new(NoFloor), catalogue).await?;
        let admin = label("admin")?;
        let pair = grant_work(&ready.main, &ready.laptop, &admin)?;
        ready.main_messages.executions.run(b"done");
        ready
            .main_messages
            .serve(&ready.main_managed.connections, &ready.laptop);
        let ran = within(&sim, LONG, invoke(&ready, id(1), "read-file", b"body")).await??;
        if !ran_with(&ran, b"done") {
            return Err(format!(
                "an authorised tool call was answered `{ran:?}`, not a run"
            ));
        }
        if ready.main_messages.executions.count() != 1 {
            return Err("the tool call was not handed to the machine's own code".to_owned());
        }
        let entries = ready
            .main
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?;
        if !entries.iter().any(|entry| {
            matches!(
                &entry.act,
                Act::ToolExecuted { capability, .. } if *capability == Capability::WORK
            )
        }) {
            return Err("the tool call wrote no `tool executed` row of its own".to_owned());
        }
        // A person's withdrawal lands beside it, and the refused listing is a row too.
        withdraw_work(&ready.main, &pair)?;
        let refused = within(&sim, LONG, list(&ready)).await??;
        if refused != (Listing::Refused { step: Step::Right }) {
            return Err(format!(
                "a refused listing was answered `{refused:?}`, not a refusal at the right"
            ));
        }
        let entries = ready
            .main
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?;
        if !entries.iter().any(|entry| {
            matches!(
                &entry.act,
                Act::ListingRefused { capability, .. } if *capability == Capability::WORK
            )
        }) {
            return Err("the refused listing was answered and left no row".to_owned());
        }
        if !entries
            .iter()
            .any(|entry| matches!(&entry.act, Act::Withdrawn { .. }))
        {
            return Err("the person's withdrawal left no row".to_owned());
        }
        Ok(())
    })
}
