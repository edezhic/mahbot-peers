//! The binding as a wire fact and the manager's handling of it.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use mahbot_peers::identity::PeerId;
use mahbot_peers::internals::peer::{
    Binding, Capability, ConnectFailure, Connections, FACT_VERSION, Fact, FactError, Label,
    MAX_EXCHANGE_BYTES, NoFloor, NotTrustedCause, Pair, Question, RECOVERY_DIALS, RecordError,
    Recovery, Refusal, Speaker, StopCause, Timestamp, fact_decided_at,
};
use mahbot_peers::internals::tls::PeerPolicy;

use crate::clock::block_on;
use crate::sim::{Sim, poll_until, within};

use super::connection::Managed;
use super::messages::{raw_peer, raw_peer_exchange_after_answer};
use super::peer::NOW;
use super::rights::{label, paired_machines, person, refused, wait_claim};
use super::support::{
    StrErr, answer_exchange, answer_exchange_bytes, answer_placeholder, io_error, spawn_keeper,
    unreadable_exchange, world,
};
use crate::raw::raw_side;

const FACT_MAGIC: &[u8] = b"mahbot-peer-binding";

/// The exchange measures its own frames before it keeps the claim, so waiting for the claim is
/// waiting for the measurement.
const EXCHANGE_TURNS: usize = 32;

fn binding_at(label: &Label) -> Result<Binding, String> {
    Ok(Binding::new(label.clone()))
}

fn fact_at(label: &Label) -> Result<Vec<u8>, String> {
    binding_at(label)?.fact().encode().str_err()
}

async fn wait_no_live(sim: &Sim, connections: &Connections, peer: &PeerId) -> Result<(), String> {
    poll_until(sim, Duration::from_secs(60), || {
        Ok(connections.live(peer).is_none().then_some(()))
    })
    .await
}

fn without_field(bytes: &[u8], drop_tag: u8) -> Result<Vec<u8>, String> {
    let mut out = bytes
        .get(..=FACT_MAGIC.len())
        .ok_or("the fact is shorter than its magic and placeholder")?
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
            let length = u16::try_from(body.len()).str_err()?;
            out.extend_from_slice(&length.to_be_bytes());
            out.extend_from_slice(body);
        }
        rest = after_body;
    }
    Ok(out)
}

/// The three-role shape an older build wrote: account, instance and assistant labels with a
/// decision moment. This build refuses it as an unknown field.
fn old_shape_fact(moment: Timestamp) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(FACT_MAGIC);
    bytes.push(FACT_VERSION);
    let mut field = |tag: u8, text: &[u8]| {
        let mut body = u16::try_from(text.len())
            .expect("a label fits in u16")
            .to_be_bytes()
            .to_vec();
        body.extend_from_slice(text);
        bytes.push(tag);
        bytes.extend_from_slice(
            &u16::try_from(body.len())
                .expect("a field fits in u16")
                .to_be_bytes(),
        );
        bytes.extend_from_slice(&body);
    };
    field(0x01, b"old-account");
    field(0x02, b"oldins");
    field(0x03, b"old-assistant");
    bytes.extend_from_slice(&[0x04, 0x00, 0x08]);
    bytes.extend_from_slice(&moment.unix_seconds().to_be_bytes());
    bytes
}

fn same_fields(found: &Fact, expected: &Fact) -> Result<(), String> {
    if found == expected {
        return Ok(());
    }
    Err(format!(
        "the fact decoded as `{}` at {}, not the one that was encoded",
        found.label(),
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
        let decided = |label: &Label| -> Result<Vec<u8>, String> {
            rights
                .bind(&laptop.fingerprint(), binding_at(label)?)
                .str_err()?;
            let binding = main
                .records()
                .get(&laptop.fingerprint())
                .and_then(|record| record.binding().cloned())
                .ok_or("the main's record holds no binding")?;
            binding.fact().encode().str_err()
        };
        let second_at_older = decided(&second)?;
        moment.shift(Duration::from_secs(1));
        let first_at_now = decided(&first)?;
        moment.shift(Duration::from_secs(1));
        let second_at_newer = decided(&second)?;

        store.record_claim(&peer, &first_at_now).str_err()?;
        let record = store.get(&peer).ok_or("the first fact left no record")?;
        let claim = record.claim().ok_or("the first fact left no claim")?;
        if claim.fact().label() != &first || claim.decided_at() != NOW {
            return Err(format!(
                "the first fact left `{}` at {}, not `{}` at {NOW}",
                claim.fact().label(),
                claim.decided_at(),
                first
            ));
        }

        store.record_claim(&peer, &second_at_older).str_err()?;
        let record = store
            .get(&peer)
            .ok_or("the stale fact removed the record")?;
        let claim = record.claim().ok_or("the stale fact removed the claim")?;
        if claim.fact().label() != &first || claim.decided_at() != NOW {
            return Err(format!(
                "an older fact decided at {older} replaced the claim with `{}` at {}",
                claim.fact().label(),
                claim.decided_at()
            ));
        }

        store.record_claim(&peer, &second_at_newer).str_err()?;
        let record = store.get(&peer).ok_or("the claim's record vanished")?;
        let claim = record.claim().ok_or("the newer fact left no claim")?;
        if claim.fact().label() != &second || claim.decided_at() != newer {
            return Err(format!(
                "the newer fact left `{}` at {}, not `{}` at {newer}",
                claim.fact().label(),
                claim.decided_at(),
                second
            ));
        }
        match store.record_claim(&peer, &old_shape_fact(newer)) {
            Err(RecordError::Claim { .. }) => {}
            Err(other) => {
                return Err(format!(
                    "an old three-role claim was refused as `{other}`, not as the peer's"
                ));
            }
            Ok(()) => return Err("an old three-role claim was kept".to_owned()),
        }
        let record = store
            .get(&peer)
            .ok_or("the old three-role claim removed the record")?;
        let claim = record
            .claim()
            .ok_or("the old three-role claim removed the claim")?;
        if claim.fact().label() != &second || claim.decided_at() != newer {
            return Err("an old three-role claim changed the claim on file".to_owned());
        }

        let stranger = sim.machine().map_err(io_error)?.fingerprint();
        store.record_claim(&stranger, &first_at_now).str_err()?;
        if laptop.reopen_records()?.get(&stranger).is_some() {
            return Err("a claim for a peer with no record created one".to_owned());
        }
        store.record_failure(&stranger).str_err()?;
        store.record_claim(&stranger, &first_at_now).str_err()?;
        if laptop.reopen_records()?.get(&stranger).is_some() {
            return Err("a failure or claim for a stranger wrote a record file".to_owned());
        }
        Ok(())
    })
}

/// A fact writes placeholder one, another placeholder byte is ignored, and genuine damage keeps
/// its own error.
pub(crate) fn a_fact_writes_version_one_and_damage_is_refused() -> Result<(), String> {
    block_on(async {
        let admin = label("admin")?;
        let fact = binding_at(&admin)?.fact().clone();
        let bytes = fact.encode().str_err()?;
        if bytes.get(FACT_MAGIC.len()) != Some(&1) {
            return Err(format!(
                "the fact wrote placeholder {:?}, not 1",
                bytes.get(FACT_MAGIC.len())
            ));
        }

        let decoded = Fact::decode(&bytes).str_err()?;
        same_fields(&decoded, &fact)?;
        let mut tags = Vec::new();
        let mut rest = &bytes[FACT_MAGIC.len() + 1..];
        while !rest.is_empty() {
            let (&tag, after) = rest.split_first().ok_or("a fact field has no tag")?;
            let (length, after) = after
                .split_first_chunk::<2>()
                .ok_or("a fact field has no length")?;
            let length = usize::from(u16::from_be_bytes(*length));
            let (_, after) = after
                .split_at_checked(length)
                .ok_or("a fact field runs past the end")?;
            tags.push(tag);
            rest = after;
        }
        if tags != [0x01, 0x02] {
            return Err(format!(
                "the fact writes fields {tags:?}, not a label and a decision moment"
            ));
        }

        let mut other_placeholder = bytes.clone();
        other_placeholder[FACT_MAGIC.len()] = FACT_VERSION.wrapping_add(1);
        let decoded = Fact::decode(&other_placeholder)
            .str_err()
            .map_err(|error| {
                format!("a fact with another placeholder byte was refused: {error}")
            })?;
        same_fields(&decoded, &fact)?;

        // A field this build does not write.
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

        let mut bad_length = bytes.clone();
        bad_length.extend_from_slice(&[0x7f, 0x00, 0x05, 0xde]);
        let refused = Fact::decode(&bad_length)
            .err()
            .ok_or("a fact with a field running past its end was read")?;
        if !matches!(refused, FactError::Field { tag: 0x7f, .. }) {
            return Err(format!(
                "a fact with a field running past its end read as {refused:?}, not a field refusal"
            ));
        }
        if refused.person_can_help() {
            return Err(
                "a fact with a field running past its end answered as a person's to mend"
                    .to_owned(),
            );
        }

        match Fact::decode(b"not a fact") {
            Err(FactError::Magic) => {}
            other => {
                return Err(format!(
                    "bytes that are not a fact read as {other:?}, not a magic refusal"
                ));
            }
        }

        let missing = without_field(&bytes, 0x01)?;
        let refused = Fact::decode(&missing)
            .err()
            .ok_or("a fact with no label field was read")?;
        if !matches!(refused, FactError::Missing { field: "label" }) {
            return Err(format!(
                "a fact with no label field read as {refused:?}, not a missing label"
            ));
        }
        if refused.person_can_help() {
            return Err("a fact missing a field answered as a person's to mend".to_owned());
        }

        let no_moment = without_field(&bytes, 0x02)?;
        let refused = Fact::decode(&no_moment)
            .err()
            .ok_or("a fact with no decision moment was read")?;
        if !matches!(
            refused,
            FactError::Missing {
                field: "decision moment"
            }
        ) {
            return Err(format!(
                "a fact with no decision moment read as {refused:?}, not a missing decision \
                 moment"
            ));
        }

        // A fact of the old three-role shape names fields this build does not read.
        let old_shape = old_shape_fact(NOW);
        let refused = Fact::decode(&old_shape)
            .err()
            .ok_or("a fact of the old three-role shape was read")?;
        if !matches!(refused, FactError::Field { tag: 0x03, .. }) {
            return Err(format!(
                "a fact of the old three-role shape read as {refused:?}, not an unknown field"
            ));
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
        store.record_claim(&peer, &fact_at(&admin)?).str_err()?;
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
                before.fact().label(),
                before.decided_at(),
                after.fact().label(),
                after.decided_at()
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_binding_only_connection_carried_nothing() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let (main, laptop) = paired_machines(&sim)?;
        let admin = label("admin")?;
        main.rights()?
            .bind(&laptop.fingerprint(), binding_at(&admin)?)
            .str_err()?;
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
        if claim.fact().label() != &admin {
            return Err(format!(
                "the laptop's claim names `{}`, not `{}`",
                claim.fact().label(),
                admin
            ));
        }
        Ok(())
    })
}

/// The opening exchange is read before adoption: an exchange this build cannot parse is not
/// adopted on either the dial or the accept path, and a differing placeholder byte is adopted.
pub(crate) fn an_unreadable_exchange_is_not_adopted() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let peer = laptop.fingerprint();
        let raw = raw_side(&laptop, |connection| async move {
            answer_exchange_bytes(&connection, &unreadable_exchange()).await;
            let _ = connection.closed().await;
        })?;
        let managed = Managed::start_without_beacon(&sim, &main, &main.records())?;
        let (_state, failure) = within(
            &sim,
            Duration::from_secs(120),
            managed.connections.ensure(&managed.endpoint, &peer),
        )
        .await?;
        let Some(failure) = failure else {
            return Err("a peer with an unreadable exchange answered a connection".to_owned());
        };
        let cause = match &failure {
            ConnectFailure::NoDirectPath { cause, .. }
            | ConnectFailure::BeaconUnreachable { cause, .. } => cause,
            other => {
                return Err(format!(
                    "a peer with an unreadable exchange was answered `{other}`, not a failed path"
                ));
            }
        };
        if !cause.contains("did not answer the opening exchange") {
            return Err(format!(
                "the dial's cause is `{cause}`, not the unreadable opening exchange"
            ));
        }
        let raw_address = laptop.addr().to_string();
        // The dial names the address it tried as context; the exchange failure itself names no
        // path and no address.
        let exchange_cause = cause
            .strip_prefix(&format!(
                "the address {raw_address} completed a handshake and "
            ))
            .unwrap_or(cause.as_str());
        if cause.contains('/') || cause.contains('\\') || exchange_cause.contains(&raw_address) {
            return Err(format!(
                "the unreadable-exchange cause names a path or address: `{cause}`"
            ));
        }
        if managed.connections.live(&peer).is_some() {
            return Err("a connection with an unreadable exchange was adopted".to_owned());
        }
        if !main.audit()?.entries().str_err()?.is_empty() {
            return Err("a dial with an unreadable exchange wrote an audit row".to_owned());
        }
        raw.abort();
        let (endpoint, connection, _answer) = raw_peer_exchange_after_answer(
            &sim,
            &laptop,
            main.fingerprint(),
            main.addr(),
            &unreadable_exchange(),
            || async { Ok(()) },
        )
        .await?;
        let end = within(&sim, Duration::from_secs(60), connection.closed()).await?;
        match &end {
            quinn::ConnectionError::ApplicationClosed(close)
                if std::str::from_utf8(&close.reason).is_ok_and(|text| {
                    text.contains("did not answer the opening exchange")
                        && !text.contains('/')
                        && !text.contains('\\')
                        && !text.contains(&laptop.addr().to_string())
                }) => {}
            other => {
                return Err(format!(
                    "an accepted connection with an unreadable exchange closed with {other:?}"
                ));
            }
        }
        if managed.connections.live(&peer).is_some() {
            return Err(
                "an accepted connection with an unreadable exchange was adopted".to_owned(),
            );
        }
        if !main.audit()?.entries().str_err()?.is_empty() {
            return Err("an accept with an unreadable exchange wrote an audit row".to_owned());
        }
        endpoint.close(0u32.into(), b"done");
        let placeholder = mahbot_peers::internals::peer::PROTOCOL_VERSION.wrapping_add(1);
        let raw = raw_side(&laptop, move |connection| async move {
            answer_placeholder(&connection, placeholder).await;
            let _ = connection.closed().await;
        })?;
        sim.clock().advance(Duration::from_secs(3600)).await;
        let (_state, failure) = within(
            &sim,
            Duration::from_secs(120),
            managed.connections.ensure(&managed.endpoint, &peer),
        )
        .await?;
        if let Some(failure) = failure {
            return Err(format!(
                "a peer with placeholder {placeholder} was answered `{failure}`, not adopted"
            ));
        }
        if managed.connections.live(&peer).is_none() {
            return Err(format!(
                "a peer with placeholder {placeholder} was not adopted"
            ));
        }
        raw.abort();
        Ok(())
    })
}

pub(crate) fn a_peer_that_answers_no_exchange_is_not_adopted() -> Result<(), String> {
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
            return Err("a peer that answered no exchange was adopted".to_owned());
        };
        let cause = match &failure {
            ConnectFailure::NoDirectPath { cause, .. }
            | ConnectFailure::BeaconUnreachable { cause, .. } => cause,
            other => {
                return Err(format!(
                    "a peer that answered no exchange was answered `{other}`, not as the exchange"
                ));
            }
        };
        if !cause.contains("did not answer the opening exchange") {
            return Err(format!(
                "the dial's cause is `{cause}`, not the exchange the peer never finished"
            ));
        }
        if managed.connections.live(&peer).is_some() {
            return Err("a peer that answered no exchange was adopted".to_owned());
        }
        if !main.audit()?.entries().str_err()?.is_empty() {
            return Err("a peer that answered no exchange wrote an audit row".to_owned());
        }
        raw.abort();
        let (_endpoint, connection) =
            raw_peer(&sim, &laptop, main.fingerprint(), main.addr(), None, None).await?;
        let end = within(&sim, Duration::from_secs(60), connection.closed()).await?;
        match &end {
            quinn::ConnectionError::ApplicationClosed(close)
                if std::str::from_utf8(&close.reason).is_ok_and(|text| {
                    text.contains("did not answer the opening exchange")
                        && !text.contains('/')
                        && !text.contains('\\')
                        && !text.contains(&laptop.addr().to_string())
                }) => {}
            other => {
                return Err(format!(
                    "an accepted connection that answered no exchange closed with {other:?}"
                ));
            }
        }
        if managed.connections.live(&peer).is_some() {
            return Err("an accepted connection that answered no exchange was adopted".to_owned());
        }
        if !main.audit()?.entries().str_err()?.is_empty() {
            return Err(
                "an accepted connection that answered no exchange wrote an audit row".to_owned(),
            );
        }
        Ok(())
    })
}

pub(crate) fn a_copy_whose_exchange_is_unreadable_keeps_its_address() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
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
                .str_err()?;
            let at_copy = Arc::clone(&answered);
            let served = raw_side(&copy, move |connection| {
                let at_copy = Arc::clone(&at_copy);
                async move {
                    at_copy.fetch_add(1, Ordering::SeqCst);
                    answer_exchange_bytes(&connection, &unreadable_exchange()).await;
                    let _ = connection.closed().await;
                }
            })?;
            copies.push((copy, served));
        }
        main.records()
            .record_address(&peer, laptop.addr(), NOW)
            .str_err()?;
        let managed = Managed::start_without_beacon(&sim, &main, &main.records())?;
        let (state, failure) = within(
            &sim,
            Duration::from_secs(120),
            managed.connections.ensure(&managed.endpoint, &peer),
        )
        .await?;
        if let Some(failure) = failure {
            return Err(format!(
                "a set that held the peer was answered `{failure}`, not reached"
            ));
        }
        if managed.connections.live(&peer).is_none() {
            return Err(
                "the address that answered the opening exchange was not adopted".to_owned(),
            );
        }
        if answered.load(Ordering::SeqCst) != 3 {
            return Err(format!(
                "the dial reached {} of the peer's three addresses, not all",
                answered.load(Ordering::SeqCst)
            ));
        }
        if !main.audit()?.entries().str_err()?.is_empty() {
            return Err("a dial past an unreadable exchange wrote an audit row".to_owned());
        }
        let record = main
            .records()
            .reread(&peer)
            .str_err()?
            .ok_or("the pair's record is gone after the dial")?;
        for (copy, _) in &copies {
            if !record.addresses().contains(&copy.addr()) {
                return Err(format!(
                    "{} answered with an unreadable exchange and was forgotten from the record",
                    copy.addr()
                ));
            }
        }
        if !record.addresses().contains(&laptop.addr()) {
            return Err(
                "the address that answered the opening exchange left the record".to_owned(),
            );
        }
        if matches!(state, Recovery::Exhausted { .. }) {
            return Err(format!(
                "a set that held the peer left the pair reading `{state}`, not reached"
            ));
        }
        if mahbot_peers::internals::peer::last_failure(&managed.connections, &peer).is_some() {
            return Err("a set that held the peer left a refusal on file".to_owned());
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
        let (sim, beacon) = world()?;
        let (main, laptop) = paired_machines(&sim)?;
        let admin = label("admin")?;
        main.rights()?
            .bind(&laptop.fingerprint(), binding_at(&admin)?)
            .str_err()?;
        let _managed_main = Managed::start(&sim, &beacon, &main, &main.records())?;
        let managed_laptop = Managed::start(&sim, &beacon, &laptop, &laptop.records())?;
        managed_laptop
            .dial(&sim, &main.fingerprint(), Duration::from_secs(60))
            .await?;
        let claim = wait_claim(&sim, &laptop.records(), &main.fingerprint(), None).await?;
        if claim.fact().label() != &admin {
            return Err(format!(
                "the laptop's claim names `{}`, not `{}`",
                claim.fact().label(),
                admin
            ));
        }

        let keeper = spawn_keeper(&managed_laptop, &main);
        poll_until(&sim, Duration::from_secs(60), || {
            Ok(managed_laptop
                .connections
                .live(&main.fingerprint())
                .is_some()
                .then_some(()))
        })
        .await?;
        laptop
            .rights()?
            .withdraw_trust(&main.fingerprint(), person("egor")?)
            .str_err()?;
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
        let (sim, beacon) = world()?;
        let (main, laptop) = paired_machines(&sim)?;
        let admin = label("admin")?;
        main.rights()?
            .bind(&laptop.fingerprint(), binding_at(&admin)?)
            .str_err()?;
        let _managed_main = Managed::start(&sim, &beacon, &main, &main.records())?;
        let manager_store = laptop.reopen_records()?;
        let handshake_store = laptop.reopen_records()?;
        let managed_laptop = Managed::start(&sim, &beacon, &laptop, &manager_store)?;
        managed_laptop
            .dial(&sim, &main.fingerprint(), Duration::from_secs(60))
            .await?;
        wait_claim(&sim, &manager_store, &main.fingerprint(), None).await?;
        let keeper = spawn_keeper(&managed_laptop, &main);
        poll_until(&sim, Duration::from_secs(60), || {
            Ok(managed_laptop
                .connections
                .live(&main.fingerprint())
                .is_some()
                .then_some(()))
        })
        .await?;
        laptop
            .rights()?
            .withdraw_trust(&main.fingerprint(), person("egor")?)
            .str_err()?;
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
        let (sim, beacon) = world()?;
        let (main, laptop) = paired_machines(&sim)?;
        let first = label("first")?;
        let second = label("second")?;
        let (rights, moment) = main.rights_with_moment()?;
        rights
            .bind(&laptop.fingerprint(), binding_at(&first)?)
            .str_err()?;
        let managed_main = Managed::start(&sim, &beacon, &main, &main.records())?;
        let managed_laptop = Managed::start(&sim, &beacon, &laptop, &laptop.records())?;
        managed_laptop
            .dial(&sim, &main.fingerprint(), Duration::from_secs(60))
            .await?;
        let claim = wait_claim(&sim, &laptop.records(), &main.fingerprint(), None).await?;
        if claim.fact().label() != &first {
            return Err(format!(
                "the first connection's claim names `{}`, not `{}`",
                claim.fact().label(),
                first
            ));
        }

        let at = mahbot_peers::peer::Moment::now(&*moment);
        rights
            .bind(&laptop.fingerprint(), binding_at(&second)?)
            .str_err()?;
        if !managed_main.connections.disconnect(&laptop.fingerprint()) {
            return Err("the rebind held no live connection to close".to_owned());
        }
        wait_no_live(&sim, &managed_laptop.connections, &main.fingerprint()).await?;
        managed_laptop
            .dial(&sim, &main.fingerprint(), Duration::from_secs(60))
            .await?;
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
            .str_err()?,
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
        if fact.label() != &second || fact_decided_at(fact) != at {
            return Err(format!(
                "the main's record names `{}` at {}, not `{}` at {at}",
                fact.label(),
                fact_decided_at(fact),
                second
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_right_withdrawn_or_ended_while_connected_refuses() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let admin = label("admin")?;
        let (main, laptop) = super::rights::paired_to(&sim, &admin)?;
        let rights = main.rights()?;
        let pair = Pair::new(laptop.fingerprint(), &admin);
        let egor = person("egor")?;
        let term = NOW.plus(Duration::from_secs(60));
        rights
            .grant(&pair, Capability::WORK, egor.clone(), None)
            .str_err()?;
        rights
            .grant(
                &pair,
                Capability::PUT_FILES,
                egor.clone(),
                Some(Duration::from_secs(60)),
            )
            .str_err()?;
        let _managed_main = Managed::start(&sim, &beacon, &main, &main.records())?;
        let managed_laptop = Managed::start(&sim, &beacon, &laptop, &laptop.records())?;
        managed_laptop
            .dial(&sim, &main.fingerprint(), Duration::from_secs(60))
            .await?;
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
        for capability in [Capability::WORK, Capability::PUT_FILES] {
            let decision = mahbot_peers::internals::peer::rights::decide(
                &rights,
                &ask(capability),
                &NoFloor,
                NOW,
            )
            .str_err()?;
            if decision.allowed().is_none() {
                return Err(format!(
                    "`{capability}` was not allowed before it stopped: {decision:?}"
                ));
            }
        }
        let withdrawn_at = NOW.plus(Duration::from_secs(1));
        sim.clock()
            .advance_to(sim.clock().now() + Duration::from_secs(1));
        rights.withdraw(&pair, Capability::WORK, egor).str_err()?;
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &ask(Capability::WORK),
                &NoFloor,
                withdrawn_at,
            )
            .str_err()?,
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
                &ask(Capability::PUT_FILES),
                &NoFloor,
                after,
            )
            .str_err()?,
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
            .str_err()?;
        let allowed = mahbot_peers::internals::peer::rights::decide(&second, &ask, &NoFloor, NOW)
            .str_err()?;
        if allowed.allowed().is_none() {
            return Err(format!(
                "the second store did not see the grant written after it loaded: {allowed:?}"
            ));
        }
        let at = NOW.plus(Duration::from_secs(1));
        let (later, later_moment) = main.rights_with_moment()?;
        later_moment.shift(Duration::from_secs(1));
        later.withdraw(&pair, Capability::WORK, egor).str_err()?;
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(&second, &ask, &NoFloor, at).str_err()?,
        )?;
        if refusal != (Refusal::RightWithdrawn { at }) {
            return Err(format!(
                "the second store answered {refusal}, not the withdrawal at {at}"
            ));
        }
        Ok(())
    })
}
