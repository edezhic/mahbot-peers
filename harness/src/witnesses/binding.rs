//! The binding as a wire fact and the manager's handling of it.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use mahbot_peers::identity::PeerId;
use mahbot_peers::internals::peer::{
    Account, Act, Binding, Capability, ConnectFailure, Connections, Entry, Fact, FactError,
    Instance, Label, MAX_EXCHANGE_BYTES, NoFloor, NotTrustedCause, Pair, Question, RECOVERY_DIALS,
    RecordError, Recovery, Refusal, Speaker, StopCause, Timestamp, fact_decided_at,
};
use mahbot_peers::internals::tls::PeerPolicy;

use crate::beacon::TestBeacon;
use crate::clock::block_on;
use crate::machine::Machine;
use crate::sim::{Sim, within};

use super::connection::Managed;
use super::messages::raw_peer;
use super::peer::NOW;
use super::rights::{label, paired_machines, person, refused, wait_claim};
use super::support::{answer_exchange, answer_version, io_error, spawn_keeper};
use super::transfers::raw_side;

const FACT_MAGIC: &[u8] = b"mahbot-peer-binding";

/// The exchange measures its own frames before it keeps the claim, so waiting for the claim is
/// waiting for the measurement.
const EXCHANGE_TURNS: usize = 32;

fn binding_at(assistant: &Label) -> Result<Binding, String> {
    Ok(Binding::new(
        Account::new("main-account").map_err(|error| error.to_string())?,
        Instance::new("main-instance").map_err(|error| error.to_string())?,
        assistant.clone(),
    ))
}

fn fact_at(assistant: &Label) -> Result<Vec<u8>, String> {
    binding_at(assistant)?
        .fact()
        .encode()
        .map_err(|error| error.to_string())
}

async fn wait_no_live(sim: &Sim, connections: &Connections, peer: &PeerId) -> Result<(), String> {
    within(sim, Duration::from_secs(60), async {
        loop {
            if connections.live(peer).is_none() {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
}

fn without_field(bytes: &[u8], drop_tag: u8) -> Result<Vec<u8>, String> {
    let mut out = bytes
        .get(..=FACT_MAGIC.len())
        .ok_or("the fact is shorter than its magic and version")?
        .to_vec();
    let mut rest = &bytes[FACT_MAGIC.len() + 1..];
    while !rest.is_empty() {
        let (&tag, after_tag) = rest.split_first().ok_or("a fact field has no tag")?;
        let (length, after_length) = after_tag
            .split_first_chunk::<2>()
            .ok_or("a fact field has no length")?;
        let length = usize::from(u16::from_be_bytes(*length));
        let (body, after_body) = after_length
            .split_at_checked(length)
            .ok_or("a fact field runs past the end")?;
        if tag != drop_tag {
            out.push(tag);
            let length = u16::try_from(body.len()).map_err(|error| error.to_string())?;
            out.extend_from_slice(&length.to_be_bytes());
            out.extend_from_slice(body);
        }
        rest = after_body;
    }
    Ok(out)
}

fn same_fields(found: &Fact, expected: &Fact) -> Result<(), String> {
    if found == expected {
        return Ok(());
    }
    Err(format!(
        "the fact decoded as `{}`/`{}`/`{}` at {}, not the one that was encoded",
        found.account().label(),
        found.instance().label(),
        found.assistant(),
        fact_decided_at(found)
    ))
}

/// A claim is the other machine's latest decision, filed only on a record this machine already
/// holds.
pub(crate) fn a_claim_keeps_the_newer_decision() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let store = laptop.records();
        let peer = main.fingerprint();
        let first = label("first")?;
        let second = label("second")?;
        let older = Timestamp::from_unix_seconds(NOW.unix_seconds() - 1);
        let newer = NOW.plus(Duration::from_secs(1));

        let moment = Arc::new(crate::messages::SimMoment::new(main.clock.clone(), older));
        let rights = mahbot_peers::internals::peer::rights::new(
            main.records(),
            main.audit()?,
            Arc::clone(&moment) as Arc<dyn mahbot_peers::peer::Moment>,
        );
        let decided = |assistant: &Label| -> Result<Vec<u8>, String> {
            rights
                .bind(&laptop.fingerprint(), binding_at(assistant)?)
                .map_err(|error| error.to_string())?;
            let binding = main
                .records()
                .get(&laptop.fingerprint())
                .and_then(|record| record.binding().cloned())
                .ok_or("the main's record holds no binding")?;
            binding.fact().encode().map_err(|error| error.to_string())
        };
        let second_at_older = decided(&second)?;
        moment.shift(Duration::from_secs(1));
        let first_at_now = decided(&first)?;
        moment.shift(Duration::from_secs(1));
        let second_at_newer = decided(&second)?;

        store
            .record_claim(&peer, &first_at_now)
            .map_err(|error| error.to_string())?;
        let record = store.get(&peer).ok_or("the first fact left no record")?;
        let claim = record.claim().ok_or("the first fact left no claim")?;
        if claim.fact().assistant() != &first || claim.decided_at() != NOW {
            return Err(format!(
                "the first fact left `{}` at {}, not `{}` at {NOW}",
                claim.fact().assistant(),
                claim.decided_at(),
                first
            ));
        }

        store
            .record_claim(&peer, &second_at_older)
            .map_err(|error| error.to_string())?;
        let record = store
            .get(&peer)
            .ok_or("the stale fact removed the record")?;
        let claim = record.claim().ok_or("the stale fact removed the claim")?;
        if claim.fact().assistant() != &first || claim.decided_at() != NOW {
            return Err(format!(
                "an older fact decided at {older} replaced the claim with `{}` at {}",
                claim.fact().assistant(),
                claim.decided_at()
            ));
        }

        store
            .record_claim(&peer, &second_at_newer)
            .map_err(|error| error.to_string())?;
        let record = store.get(&peer).ok_or("the claim's record vanished")?;
        let claim = record.claim().ok_or("the newer fact left no claim")?;
        if claim.fact().assistant() != &second || claim.decided_at() != newer {
            return Err(format!(
                "the newer fact left `{}` at {}, not `{}` at {newer}",
                claim.fact().assistant(),
                claim.decided_at(),
                second
            ));
        }
        let stranger = sim.machine().map_err(io_error)?.fingerprint();
        store
            .record_claim(&stranger, &first_at_now)
            .map_err(|error| error.to_string())?;
        if laptop.reopen_records()?.get(&stranger).is_some() {
            return Err("a claim for a peer with no record created one".to_owned());
        }
        store
            .record_failure(&stranger)
            .map_err(|error| error.to_string())?;
        store
            .record_claim(&stranger, &first_at_now)
            .map_err(|error| error.to_string())?;
        let record = laptop
            .reopen_records()?
            .get(&stranger)
            .ok_or("the failure count left no record")?;
        if record.claim().is_some() {
            return Err("a claim was filed on a record with no pairing moment".to_owned());
        }
        Ok(())
    })
}

/// A version of zero, bytes that are not a fact and a fact naming no assistant each keep their
/// own error.
pub(crate) fn a_fact_of_another_version_is_refused() -> Result<(), String> {
    block_on(async {
        let admin = label("admin")?;
        let fact = binding_at(&admin)?.fact().clone();
        let bytes = fact.encode().map_err(|error| error.to_string())?;

        let decoded = Fact::decode(&bytes).map_err(|error| error.to_string())?;
        same_fields(&decoded, &fact)?;

        let mut newer = bytes.clone();
        newer[FACT_MAGIC.len()] = 2;
        let refused = Fact::decode(&newer)
            .err()
            .ok_or("a fact of another version was read as this build's")?;
        if !matches!(refused, FactError::Version { found: 2 }) {
            return Err(format!(
                "a fact of another version read as {refused:?}, not a refusal of version 2"
            ));
        }
        if !refused.person_can_help() {
            return Err("a fact of another version is not a person's to mend".to_owned());
        }

        // A field this build does not write, under this build's version.
        let mut stranger = bytes.clone();
        stranger.extend_from_slice(&[0x7f, 0x00, 0x00]);
        let refused = Fact::decode(&stranger)
            .err()
            .ok_or("a fact carrying a field this build does not write was read")?;
        if !matches!(refused, FactError::Field { tag: 0x7f, .. }) {
            return Err(format!(
                "a fact carrying a field this build does not write read as {refused:?}, not a \
                 field refusal"
            ));
        }
        if refused.person_can_help() {
            return Err(
                "a fact carrying a field this build does not write answered as a person's to mend"
                    .to_owned(),
            );
        }

        let mut zero = bytes.clone();
        zero[FACT_MAGIC.len()] = 0;
        match Fact::decode(&zero) {
            Err(FactError::Version { found: 0 }) => {}
            other => {
                return Err(format!(
                    "a fact of version zero read as {other:?}, not a refusal of version zero"
                ));
            }
        }

        match Fact::decode(b"not a fact") {
            Err(FactError::Magic) => {}
            other => {
                return Err(format!(
                    "bytes that are not a fact read as {other:?}, not a magic refusal"
                ));
            }
        }

        let missing = without_field(&bytes, 0x03)?;
        match Fact::decode(&missing) {
            Err(FactError::Missing { field: "assistant" }) => {}
            other => {
                return Err(format!(
                    "a fact with no assistant field read as {other:?}, not a missing assistant"
                ));
            }
        }
        Ok(())
    })
}

pub(crate) fn a_malformed_fact_changes_nothing() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let store = laptop.records();
        let peer = main.fingerprint();
        let admin = label("admin")?;
        store
            .record_claim(&peer, &fact_at(&admin)?)
            .map_err(|error| error.to_string())?;
        let before = store
            .get(&peer)
            .and_then(|record| record.claim())
            .ok_or("the good fact left no claim")?;

        match store.record_claim(&peer, b"not a fact") {
            Err(RecordError::Claim { peer: named, .. }) => {
                if named != peer {
                    return Err(format!(
                        "the refusal names {named:?}, not the machine that sent the bytes"
                    ));
                }
            }
            Err(other) => {
                return Err(format!(
                    "bytes that are not a fact were refused as `{other}`, not as the peer's"
                ));
            }
            Ok(_) => {
                return Err("bytes that are not a fact were kept as a claim".to_owned());
            }
        }

        let after = store
            .get(&peer)
            .and_then(|record| record.claim())
            .ok_or("the refused fact removed the claim on file")?;
        if after != before {
            return Err(format!(
                "the refused fact changed the claim from `{}` at {} to `{}` at {}",
                before.fact().assistant(),
                before.decided_at(),
                after.fact().assistant(),
                after.decided_at()
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_binding_only_connection_carried_nothing() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let admin = label("admin")?;
        main.rights()?
            .bind(&laptop.fingerprint(), binding_at(&admin)?)
            .map_err(|error| error.to_string())?;
        let _managed_main = Managed::start(&sim, &beacon, &main, &main.records())?;
        let managed_laptop = Managed::start(&sim, &beacon, &laptop, &laptop.records())?;
        let claims = laptop.reopen_records()?;
        let keeper = spawn_keeper(&managed_laptop, &main);
        let mut measured = false;
        within(&sim, Duration::from_secs(600), async {
            loop {
                if keeper.is_finished()
                    || matches!(
                        managed_laptop.connections.recovery(&main.fingerprint()),
                        Recovery::Exhausted { .. }
                    )
                {
                    return Ok::<(), String>(());
                }
                if let Some(live) = managed_laptop.connections.live(&main.fingerprint()) {
                    for _ in 0..EXCHANGE_TURNS {
                        tokio::task::yield_now().await;
                    }
                    within(&sim, Duration::from_secs(10), async {
                        loop {
                            let frames =
                                live.stats().frame_tx.stream + live.stats().frame_rx.stream;
                            if frames > 0 {
                                return;
                            }
                            tokio::task::yield_now().await;
                        }
                    })
                    .await?;
                    if !measured {
                        wait_claim(&sim, &claims, &main.fingerprint(), None).await?;
                        measured = true;
                    }
                    managed_laptop.connections.disconnect(&main.fingerprint());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        if keeper.is_finished() {
            return Err("the keeper stopped after connections that carried nothing".to_owned());
        }
        let state = managed_laptop.connections.recovery(&main.fingerprint());
        let Recovery::Exhausted { dials, last, .. } = &state else {
            return Err(format!(
                "the pair reads `{state}`, not an episode used up after connections that carried \
                 nothing"
            ));
        };
        if *dials != RECOVERY_DIALS {
            return Err(format!(
                "the episode was used up after {dials} dials, not {RECOVERY_DIALS}"
            ));
        }
        if !matches!(last, Some(ConnectFailure::Ended { .. })) {
            return Err(format!(
                "the used-up episode names `{last:?}`, not the connection that carried nothing"
            ));
        }
        keeper.abort();
        let claim = wait_claim(&sim, &claims, &main.fingerprint(), None).await?;
        if claim.fact().assistant() != &admin {
            return Err(format!(
                "the laptop's claim names `{}`, not `{}`",
                claim.fact().assistant(),
                admin
            ));
        }
        Ok(())
    })
}

/// The version is settled once per connection by the binding exchange, before the connection is
/// adopted.
pub(crate) fn a_peer_of_another_version_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let spoken = mahbot_peers::internals::peer::PROTOCOL_VERSION;
        let theirs = spoken + 1;
        let (main, laptop) = paired_machines(&sim)?;
        let peer = laptop.fingerprint();
        let raw = raw_side(&laptop, move |connection| async move {
            answer_version(&connection, theirs).await;
            let _ = connection.closed().await;
        })?;
        let managed = Managed::start(&sim, &beacon, &main, &main.records())?;
        let (state, failure) = within(
            &sim,
            Duration::from_secs(120),
            managed.connections.ensure(&managed.endpoint, &peer),
        )
        .await?;
        let Some(failure) = failure else {
            return Err("a peer of another version answered a connection".to_owned());
        };
        match &failure {
            ConnectFailure::Version {
                spoken: ours,
                theirs: answered,
                ..
            } if *ours == spoken && *answered == theirs => {}
            other => {
                return Err(format!(
                    "a peer of another version was answered `{other}`, not as its version"
                ));
            }
        }
        if managed.connections.live(&peer).is_some() {
            return Err("a connection to a peer of another version was adopted".to_owned());
        }
        if !matches!(
            mahbot_peers::internals::peer::last_failure(&managed.connections, &peer),
            Some(ConnectFailure::Version { .. })
        ) {
            return Err("the manager's last failure does not name the version".to_owned());
        }
        match state {
            Recovery::Exhausted {
                last:
                    Some(ConnectFailure::Version {
                        spoken: ours,
                        theirs: answered,
                        ..
                    }),
                dials,
                ..
            } if ours == spoken && answered == theirs && dials == RECOVERY_DIALS => {}
            other => {
                return Err(format!(
                    "a peer of another version left the pair reading `{other}`, not an episode \
                     spent naming the two versions"
                ));
            }
        }
        let refusal = mahbot_peers::internals::peer::refusal::from_connect(failure.clone());
        match &refusal {
            Refusal::Version {
                spoken: ours,
                theirs: answered,
            } if *ours == spoken && *answered == theirs => {}
            other => {
                return Err(format!(
                    "the version disagreement reads as `{other}`, not as `Refusal::Version`"
                ));
            }
        }
        if !refusal.person_can_help() {
            return Err("a version disagreement is not a person's to fix".to_owned());
        }
        let before = refused_versions(&main)?;
        if before.len() != 1 {
            return Err(format!(
                "the dial left {} version refusals in the log, not one",
                before.len()
            ));
        }
        match &before[0].act {
            Act::VersionRefused {
                peer: named,
                spoken: ours,
                theirs: answered,
            } if *named == peer && *ours == spoken && *answered == theirs => {}
            other => {
                return Err(format!(
                    "the dial's audit entry is `{other:?}`, not the version it refused"
                ));
            }
        }
        raw.abort();
        let (_endpoint, connection) = raw_peer(
            &sim,
            &laptop,
            main.fingerprint(),
            main.addr(),
            None,
            Some(theirs),
        )
        .await?;
        within(&sim, Duration::from_secs(60), connection.closed()).await?;
        if managed.connections.live(&peer).is_some() {
            return Err("an accepted connection of another version was adopted".to_owned());
        }
        if !matches!(
            mahbot_peers::internals::peer::last_failure(&managed.connections, &peer),
            Some(ConnectFailure::Version { .. })
        ) {
            return Err("the manager's last failure does not name the accepted version".to_owned());
        }
        let after = refused_versions(&main)?;
        if after.len() != before.len() + 1 {
            return Err(format!(
                "the accept left {} version refusals in the log, not one more than the dial's {}",
                after.len(),
                before.len()
            ));
        }
        match &after[after.len() - 1].act {
            Act::VersionRefused {
                peer: named,
                spoken: ours,
                theirs: answered,
            } if *named == peer && *ours == spoken && *answered == theirs => Ok(()),
            other => Err(format!(
                "the accept's audit entry is `{other:?}`, not the version it refused"
            )),
        }
    })
}

pub(crate) fn a_peer_that_answers_no_version_is_not_adopted() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let peer = laptop.fingerprint();
        let raw = raw_side(&laptop, |connection| async move {
            if let Ok((_, mut recv)) = connection.accept_bi().await {
                let _ = recv.read_to_end(MAX_EXCHANGE_BYTES).await;
            }
            let _ = connection.closed().await;
        })?;
        let managed = Managed::start_without_beacon(&sim, &main, &main.records())?;
        let answer = within(
            &sim,
            Duration::from_secs(120),
            crate::connect::dial(sim.clock(), &managed.connections, &managed.endpoint, &peer),
        )
        .await?;
        let Err(failure) = answer else {
            return Err("a peer that answered no version was adopted".to_owned());
        };
        let cause = match &failure {
            ConnectFailure::NoDirectPath { cause, .. }
            | ConnectFailure::BeaconUnreachable { cause, .. } => cause,
            other => {
                return Err(format!(
                    "a peer that answered no version was answered `{other}`, not as the exchange"
                ));
            }
        };
        if !cause.contains("did not answer the version exchange") {
            return Err(format!(
                "the dial's cause is `{cause}`, not the exchange the peer never finished"
            ));
        }
        if managed.connections.live(&peer).is_some() {
            return Err("a peer that answered no version was adopted".to_owned());
        }
        if !refused_versions(&main)?.is_empty() {
            return Err(
                "a peer that answered no version left a version refusal in the log".to_owned(),
            );
        }
        raw.abort();
        let (_endpoint, connection) =
            raw_peer(&sim, &laptop, main.fingerprint(), main.addr(), None, None).await?;
        let end = within(&sim, Duration::from_secs(60), connection.closed()).await?;
        match &end {
            quinn::ConnectionError::ApplicationClosed(close)
                if std::str::from_utf8(&close.reason)
                    .is_ok_and(|text| text.contains("did not answer the version exchange")) => {}
            other => {
                return Err(format!(
                    "an accepted connection that answered no version closed with {other:?}"
                ));
            }
        }
        if managed.connections.live(&peer).is_some() {
            return Err("an accepted connection that answered no version was adopted".to_owned());
        }
        if !refused_versions(&main)?.is_empty() {
            return Err(
                "an accepted connection that answered no version left a version refusal in the log"
                    .to_owned(),
            );
        }
        Ok(())
    })
}

fn refused_versions(machine: &Machine) -> Result<Vec<Entry>, String> {
    Ok(machine
        .audit()?
        .entries()
        .map_err(|error| error.to_string())?
        .into_iter()
        .filter(|entry| matches!(entry.act, Act::VersionRefused { .. }))
        .collect())
}

pub(crate) fn a_copy_of_the_peer_on_another_build_is_not_a_route() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let spoken = mahbot_peers::internals::peer::PROTOCOL_VERSION;
        let theirs = spoken + 1;
        let (main, laptop) = paired_machines(&sim)?;
        let peer = laptop.fingerprint();
        let answered = Arc::new(AtomicUsize::new(0));
        let at_peer = Arc::clone(&answered);
        let raw = raw_side(&laptop, move |connection| {
            let at_peer = Arc::clone(&at_peer);
            async move {
                at_peer.fetch_add(1, Ordering::SeqCst);
                answer_exchange(&connection).await;
                let _ = connection.closed().await;
            }
        })?;
        let mut copies = Vec::new();
        for _ in 0..2 {
            let copy = sim.clone_of(&laptop).map_err(io_error)?;
            copy.trust(&main);
            main.records()
                .record_address(&peer, copy.addr(), NOW)
                .map_err(|error| error.to_string())?;
            let at_copy = Arc::clone(&answered);
            let served = raw_side(&copy, move |connection| {
                let at_copy = Arc::clone(&at_copy);
                async move {
                    at_copy.fetch_add(1, Ordering::SeqCst);
                    answer_version(&connection, theirs).await;
                    let _ = connection.closed().await;
                }
            })?;
            copies.push((copy, served));
        }
        main.records()
            .record_address(&peer, laptop.addr(), NOW)
            .map_err(|error| error.to_string())?;
        let managed = Managed::start_without_beacon(&sim, &main, &main.records())?;
        let (state, failure) = within(
            &sim,
            Duration::from_secs(120),
            managed.connections.ensure(&managed.endpoint, &peer),
        )
        .await?;
        if let Some(failure) = failure {
            return Err(format!(
                "a set that held the peer's own build was answered `{failure}`, not reached"
            ));
        }
        if managed.connections.live(&peer).is_none() {
            return Err("the address that speaks this build's version was not adopted".to_owned());
        }
        if answered.load(Ordering::SeqCst) != 3 {
            return Err(format!(
                "the dial reached {} of the peer's three addresses, not all",
                answered.load(Ordering::SeqCst)
            ));
        }
        let rows = refused_versions(&main)?;
        if rows.len() != 1 {
            return Err(format!(
                "one dial at a set that answered with two builds wrote {} rows, not one",
                rows.len()
            ));
        }
        let record = main
            .records()
            .reread(&peer)
            .map_err(|error| error.to_string())?
            .ok_or("the pair's record is gone after the dial")?;
        for (copy, _) in &copies {
            if record.addresses().contains(&copy.addr()) {
                return Err(format!(
                    "{} answered with another build and is still a route to the peer",
                    copy.addr()
                ));
            }
        }
        if !record.addresses().contains(&laptop.addr()) {
            return Err("the address that speaks this build's version left the record".to_owned());
        }
        if matches!(state, Recovery::Exhausted { .. }) {
            return Err(format!(
                "a set that held the peer's own build left the pair reading `{state}`, not reached"
            ));
        }
        if mahbot_peers::internals::peer::last_failure(&managed.connections, &peer).is_some() {
            return Err("a set that held the peer's own build left a refusal on file".to_owned());
        }
        if !managed.connections.disconnect(&peer) {
            return Err("the pair's connection was gone before the case could drop it".to_owned());
        }
        if let Recovery::Exhausted { last, .. } = managed.connections.recovery(&peer) {
            return Err(format!(
                "the pair dropped to `Exhausted {{ last: {last:?} }}`, so a copy's refusal spent \
                 the episode"
            ));
        }
        raw.abort();
        for (_, served) in copies {
            served.abort();
        }
        Ok(())
    })
}

pub(crate) fn a_withdrawn_machine_is_not_reached() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let admin = label("admin")?;
        main.rights()?
            .bind(&laptop.fingerprint(), binding_at(&admin)?)
            .map_err(|error| error.to_string())?;
        let _managed_main = Managed::start(&sim, &beacon, &main, &main.records())?;
        let managed_laptop = Managed::start(&sim, &beacon, &laptop, &laptop.records())?;
        within(
            &sim,
            Duration::from_secs(60),
            crate::connect::dial(
                sim.clock(),
                &managed_laptop.connections,
                &managed_laptop.endpoint,
                &main.fingerprint(),
            ),
        )
        .await?
        .map_err(|error| error.to_string())?;
        let claim = wait_claim(&sim, &laptop.records(), &main.fingerprint(), None).await?;
        if claim.fact().assistant() != &admin {
            return Err(format!(
                "the laptop's claim names `{}`, not `{}`",
                claim.fact().assistant(),
                admin
            ));
        }

        let keeper = spawn_keeper(&managed_laptop, &main);
        within(&sim, Duration::from_secs(60), async {
            while managed_laptop
                .connections
                .live(&main.fingerprint())
                .is_none()
            {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        laptop
            .rights()?
            .withdraw_trust(&main.fingerprint(), person("egor")?)
            .map_err(|error| error.to_string())?;
        if !laptop
            .records()
            .get(&main.fingerprint())
            .is_some_and(|record| record.is_withdrawn())
        {
            return Err("the laptop's record does not say the trust was withdrawn".to_owned());
        }

        let end = within(&sim, Duration::from_secs(120), keeper)
            .await?
            .map_err(|error| format!("the keeper's task did not finish: {error}"))?;
        if managed_laptop
            .connections
            .live(&main.fingerprint())
            .is_some()
        {
            return Err("the withdrawn pair still has a live connection".to_owned());
        }
        match &end {
            StopCause::NotTrusted(NotTrustedCause::Withdrawn) => {}
            other => {
                return Err(format!(
                    "the keeper ended `{other}`, not a refusal naming the withdrawal"
                ));
            }
        }

        match crate::connect::connect(&laptop, &main).await {
            Err(crate::connect::ConnectError::Connection(error)) => {
                let refusal = mahbot_peers::internals::net::refusal(&error);
                if refusal != Some(mahbot_peers::internals::tls::Refusal::Untrusted) {
                    return Err(format!(
                        "the withdrawn machine was refused as {refusal:?}, not as untrusted"
                    ));
                }
            }
            Ok(_) => {
                return Err("the withdrawn machine completed a handshake".to_owned());
            }
            Err(other) => {
                return Err(format!("the refusal came from the wrong layer: {other}"));
            }
        }
        Ok(())
    })
}

pub(crate) fn a_withdrawal_is_seen_by_another_store() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let admin = label("admin")?;
        main.rights()?
            .bind(&laptop.fingerprint(), binding_at(&admin)?)
            .map_err(|error| error.to_string())?;
        let _managed_main = Managed::start(&sim, &beacon, &main, &main.records())?;
        let manager_store = laptop.reopen_records()?;
        let handshake_store = laptop.reopen_records()?;
        let managed_laptop = Managed::start(&sim, &beacon, &laptop, &manager_store)?;
        within(
            &sim,
            Duration::from_secs(60),
            crate::connect::dial(
                sim.clock(),
                &managed_laptop.connections,
                &managed_laptop.endpoint,
                &main.fingerprint(),
            ),
        )
        .await?
        .map_err(|error| error.to_string())?;
        wait_claim(&sim, &manager_store, &main.fingerprint(), None).await?;
        let keeper = spawn_keeper(&managed_laptop, &main);
        within(&sim, Duration::from_secs(60), async {
            while managed_laptop
                .connections
                .live(&main.fingerprint())
                .is_none()
            {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        laptop
            .rights()?
            .withdraw_trust(&main.fingerprint(), person("egor")?)
            .map_err(|error| error.to_string())?;
        if manager_store
            .get(&main.fingerprint())
            .is_some_and(|record| record.is_withdrawn())
        {
            return Err("the manager's own store saw the withdrawal without reading".to_owned());
        }
        if handshake_store.trusts(&main.fingerprint()) {
            return Err(
                "a store loaded before the withdrawal still trusts the peer's key".to_owned(),
            );
        }
        let end = within(&sim, Duration::from_secs(120), keeper)
            .await?
            .map_err(|error| format!("the keeper's task did not finish: {error}"))?;
        match &end {
            StopCause::NotTrusted(NotTrustedCause::Withdrawn) => {}
            other => {
                return Err(format!(
                    "the keeper ended `{other}`, not a refusal naming the withdrawal"
                ));
            }
        }
        if managed_laptop
            .connections
            .live(&main.fingerprint())
            .is_some()
        {
            return Err("the withdrawn pair still has a live connection".to_owned());
        }
        match within(
            &sim,
            Duration::from_secs(60),
            crate::connect::dial(
                sim.clock(),
                &managed_laptop.connections,
                &managed_laptop.endpoint,
                &main.fingerprint(),
            ),
        )
        .await?
        {
            Err(ConnectFailure::NotTrusted {
                cause: NotTrustedCause::Withdrawn,
                ..
            }) => Ok(()),
            other => Err(format!(
                "a dial after the withdrawal answered {other:?}, not a refusal naming it"
            )),
        }
    })
}

pub(crate) fn a_rebind_takes_effect_at_the_next_connection() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let first = label("first")?;
        let second = label("second")?;
        let moment = crate::messages::layer_moment(main.clock.clone());
        let rights = mahbot_peers::internals::peer::rights::new(
            main.records(),
            main.audit()?,
            Arc::clone(&moment) as Arc<dyn mahbot_peers::peer::Moment>,
        );
        rights
            .bind(&laptop.fingerprint(), binding_at(&first)?)
            .map_err(|error| error.to_string())?;
        let managed_main = Managed::start(&sim, &beacon, &main, &main.records())?;
        let managed_laptop = Managed::start(&sim, &beacon, &laptop, &laptop.records())?;
        within(
            &sim,
            Duration::from_secs(60),
            crate::connect::dial(
                sim.clock(),
                &managed_laptop.connections,
                &managed_laptop.endpoint,
                &main.fingerprint(),
            ),
        )
        .await?
        .map_err(|error| error.to_string())?;
        let claim = wait_claim(&sim, &laptop.records(), &main.fingerprint(), None).await?;
        if claim.fact().assistant() != &first {
            return Err(format!(
                "the first connection's claim names `{}`, not `{}`",
                claim.fact().assistant(),
                first
            ));
        }

        let at = mahbot_peers::peer::Moment::now(&*moment);
        rights
            .bind(&laptop.fingerprint(), binding_at(&second)?)
            .map_err(|error| error.to_string())?;
        if !managed_main.connections.disconnect(&laptop.fingerprint()) {
            return Err("the rebind held no live connection to close".to_owned());
        }
        wait_no_live(&sim, &managed_laptop.connections, &main.fingerprint()).await?;
        within(
            &sim,
            Duration::from_secs(60),
            crate::connect::dial(
                sim.clock(),
                &managed_laptop.connections,
                &managed_laptop.endpoint,
                &main.fingerprint(),
            ),
        )
        .await?
        .map_err(|error| error.to_string())?;
        let claim = wait_claim(&sim, &laptop.records(), &main.fingerprint(), Some(&second)).await?;

        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &laptop.rights()?,
                &Question {
                    speaker: Speaker::Authenticated(main.fingerprint()),
                    pair: Pair::of_claim(&claim),
                    capability: Capability::WORK,
                },
                &NoFloor,
                at,
            )
            .map_err(|error| error.to_string())?,
        )?;
        if refusal
            != (Refusal::NoRight {
                capability: Capability::WORK,
            })
        {
            return Err(format!(
                "the claim allowed work on the laptop: the decision refused as {refusal}"
            ));
        }

        let binding = main
            .records()
            .get(&laptop.fingerprint())
            .and_then(|record| record.binding().cloned())
            .ok_or("the main's record holds no binding")?;
        let fact = binding.fact();
        if fact.assistant() != &second || fact_decided_at(fact) != at {
            return Err(format!(
                "the main's record names `{}` at {}, not `{}` at {at}",
                fact.assistant(),
                fact_decided_at(fact),
                second
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_right_withdrawn_or_ended_while_connected_refuses() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let admin = label("admin")?;
        let (main, laptop) = super::rights::paired_to(&sim, &admin)?;
        let rights = main.rights()?;
        let pair = Pair::new(laptop.fingerprint(), &admin);
        let egor = person("egor")?;
        let term = NOW.plus(Duration::from_secs(60));
        rights
            .grant(&pair, Capability::WORK, egor.clone(), None)
            .map_err(|error| error.to_string())?;
        rights
            .grant(
                &pair,
                Capability::SEE_SCREEN,
                egor.clone(),
                Some(Duration::from_secs(60)),
            )
            .map_err(|error| error.to_string())?;
        let _managed_main = Managed::start(&sim, &beacon, &main, &main.records())?;
        let managed_laptop = Managed::start(&sim, &beacon, &laptop, &laptop.records())?;
        within(
            &sim,
            Duration::from_secs(60),
            crate::connect::dial(
                sim.clock(),
                &managed_laptop.connections,
                &managed_laptop.endpoint,
                &main.fingerprint(),
            ),
        )
        .await?
        .map_err(|error| error.to_string())?;
        if managed_laptop
            .connections
            .live(&main.fingerprint())
            .is_none()
        {
            return Err("the pair holds no live connection to decide against".to_owned());
        }
        let ask = |capability: Capability| Question {
            speaker: Speaker::Authenticated(laptop.fingerprint()),
            pair: pair.clone(),
            capability,
        };
        for capability in [Capability::WORK, Capability::SEE_SCREEN] {
            let decision = mahbot_peers::internals::peer::rights::decide(
                &rights,
                &ask(capability),
                &NoFloor,
                NOW,
            )
            .map_err(|error| error.to_string())?;
            if decision.allowed().is_none() {
                return Err(format!(
                    "`{capability}` was not allowed before it stopped: {decision:?}"
                ));
            }
        }
        let withdrawn_at = NOW.plus(Duration::from_secs(1));
        sim.clock()
            .advance_to(sim.clock().now() + Duration::from_secs(1));
        rights
            .withdraw(&pair, Capability::WORK, egor)
            .map_err(|error| error.to_string())?;
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &ask(Capability::WORK),
                &NoFloor,
                withdrawn_at,
            )
            .map_err(|error| error.to_string())?,
        )?;
        if refusal != (Refusal::RightWithdrawn { at: withdrawn_at }) {
            return Err(format!(
                "the withdrawn right refused as {refusal}, not at {withdrawn_at}"
            ));
        }
        let after = NOW.plus(Duration::from_secs(61));
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &ask(Capability::SEE_SCREEN),
                &NoFloor,
                after,
            )
            .map_err(|error| error.to_string())?,
        )?;
        if refusal != (Refusal::RightEnded { at: term }) {
            return Err(format!(
                "the ended right refused as {refusal}, not at {term}"
            ));
        }
        if managed_laptop
            .connections
            .live(&main.fingerprint())
            .is_none()
        {
            return Err("the connection did not stay live across the decisions".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn a_withdrawal_by_another_store_refuses_the_next_question() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let admin = label("admin")?;
        let (main, laptop) = super::rights::paired_to(&sim, &admin)?;
        let pair = Pair::new(laptop.fingerprint(), &admin);
        let ask = Question {
            speaker: Speaker::Authenticated(laptop.fingerprint()),
            pair: pair.clone(),
            capability: Capability::WORK,
        };
        let first = main.rights()?;
        let second = mahbot_peers::internals::peer::rights::new(
            main.reopen_records()?,
            main.audit()?,
            crate::messages::layer_moment(main.clock.clone()),
        );
        let egor = person("egor")?;
        first
            .grant(&pair, Capability::WORK, egor.clone(), None)
            .map_err(|error| error.to_string())?;
        let allowed = mahbot_peers::internals::peer::rights::decide(&second, &ask, &NoFloor, NOW)
            .map_err(|error| error.to_string())?;
        if allowed.allowed().is_none() {
            return Err(format!(
                "the second store did not see the grant written after it loaded: {allowed:?}"
            ));
        }
        let at = NOW.plus(Duration::from_secs(1));
        let later = crate::messages::layer_moment(main.clock.clone());
        later.shift(Duration::from_secs(1));
        mahbot_peers::internals::peer::rights::new(
            main.records(),
            main.audit()?,
            Arc::clone(&later) as Arc<dyn mahbot_peers::peer::Moment>,
        )
        .withdraw(&pair, Capability::WORK, egor)
        .map_err(|error| error.to_string())?;
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(&second, &ask, &NoFloor, at)
                .map_err(|error| error.to_string())?,
        )?;
        if refusal != (Refusal::RightWithdrawn { at }) {
            return Err(format!(
                "the second store answered {refusal}, not the withdrawal at {at}"
            ));
        }
        Ok(())
    })
}
