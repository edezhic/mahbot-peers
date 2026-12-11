//! The binding as a wire fact and the manager's handling of it: the claim keeps the
//! other machine's newer decision, a fact of another version is refused, a peer of
//! another peer-protocol version is refused before its connection is adopted — once per
//! dial however many addresses answered — one that answers no version, or an exchange
//! that cannot be read, is not adopted either, an address that answers with another build
//! is forgotten while the peer's own build in the same set is adopted, a copy that dials in
//! is refused without disturbing a live pair, a pair left with no address by that rule keeps
//! the version fact instead of stopping, the episode such a refusal spends is cleared by the
//! peer's own connection once it is updated — in the reason it keeps and in the state it
//! reads, with no keeper ending and no runner restarted — a malformed fact changes nothing, a
//! connection that only exchanged its binding carried nothing, a withdrawn machine is not
//! reached, and a rebind takes effect at the next connection.
//!
//! Every case runs over the simulated link and the injected clock. Nothing here opens
//! a socket or starts a process.
//!
//! # Why the withdrawn handshake is a full one
//!
//! `a_withdrawn_machine_is_not_reached` withdraws a machine's trust on the dialer and
//! then dials it. The pin is the certificate verifier, and a resumed TLS session never
//! asks it, so resumption is disabled on both sides (`tls::client_config_with_resolver`
//! and `tls::server_config` say why): the handshake after a withdrawal is a full one,
//! the pin runs, and the key the far side presents is refused as untrusted.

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

/// The bytes a fact opens with: the offset of its version byte is this length.
const FACT_MAGIC: &[u8] = b"mahbot-peer-binding";

/// How many task turns a case gives the exchange to finish on a clean link before it
/// closes the connection. The exchange measures its own frames before it keeps the
/// claim, so waiting for the claim is waiting for the measurement; a connection
/// closed before it landed is judged as one that carried nothing.
const EXCHANGE_TURNS: usize = 32;

/// The connection level a machine that binds records.
fn binding_at(assistant: &Label) -> Result<Binding, String> {
    Ok(Binding::new(
        Account::new("main-account").map_err(|error| error.to_string())?,
        Instance::new("main-instance").map_err(|error| error.to_string())?,
        assistant.clone(),
    ))
}

/// The bytes of the fact a binding travels as.
fn fact_at(assistant: &Label) -> Result<Vec<u8>, String> {
    binding_at(assistant)?
        .fact()
        .encode()
        .map_err(|error| error.to_string())
}

/// Wait until the pair holds no live connection, so the next dial is not judged by the
/// tie-break against the connection just closed.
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

/// The fact's bytes with one field's tag, length and body dropped, as a peer of a
/// build that does not know that field would send them.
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

/// Assert that a decoded fact carries the fields that were encoded.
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

/// The claim is the other machine's latest decision: an older fact does not undo it,
/// a newer one replaces it, and a claim is filed only on a record this machine already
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

        // The facts are the main's own decisions, recorded through its own layer at the moments
        // this case means: the machine stamps each from the clock it was built with.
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

        // A re-delivered stale fact is not the latest decision.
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

        // A newer fact is the other machine's latest decision, and it is durable.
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
        // A claim is one side of a pair, so it is filed only on a record this machine already
        // holds as a pair: a peer it holds none for is left without one rather than given a record
        // holding a claim and no key, which the record's own read refuses.
        let stranger = sim.machine().map_err(io_error)?.fingerprint();
        store
            .record_claim(&stranger, &first_at_now)
            .map_err(|error| error.to_string())?;
        if laptop.reopen_records()?.get(&stranger).is_some() {
            return Err("a claim for a peer with no record created one".to_owned());
        }
        // A record this machine holds as a stranger's — the failures it counted — is no more a
        // pair, and the claim is not filed there either: the record stays one this build reads.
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

/// A fact of another version is refused, naming both versions, and so is a fact carrying a field
/// this build does not write; a version of zero, bytes that are not a fact and a fact naming no
/// assistant stay refused by their own errors. A fact of another build is a person's to mend —
/// running the build that wrote it — and a field this build does not read is not.
///
/// There is no additivity and no forward compatibility in a fact either: the disk format it is
/// stored in demands an exact match, and a later build's fact is refused rather than read as this
/// build's prefix.
pub(crate) fn a_fact_of_another_version_is_refused() -> Result<(), String> {
    block_on(async {
        let admin = label("admin")?;
        let fact = binding_at(&admin)?.fact().clone();
        let bytes = fact.encode().map_err(|error| error.to_string())?;

        let decoded = Fact::decode(&bytes).map_err(|error| error.to_string())?;
        same_fields(&decoded, &fact)?;

        // A version above this build's.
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

        // A version byte of zero is not a fact.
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

        // Bytes that are not a fact at all.
        match Fact::decode(b"not a fact") {
            Err(FactError::Magic) => {}
            other => {
                return Err(format!(
                    "bytes that are not a fact read as {other:?}, not a magic refusal"
                ));
            }
        }

        // A fact that names no assistant cannot be read.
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

/// A fact this build cannot read is refused as the peer's bytes, naming the machine
/// that sent them, and the claim already on file is untouched.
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

/// A connection that only exchanged its binding carried nothing, so the keeper counts it
/// as a dial that carried nothing: the episode is used up instead of re-dialling for ever,
/// and the pair is still being watched rather than given up on.
pub(crate) fn a_binding_only_connection_carried_nothing() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let admin = label("admin")?;
        // The main binds the laptop, so every connection the laptop makes
        // is answered with a fact and the exchange runs to its end.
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
                // The episode is used up when the dials that carried nothing reach the cap:
                // that is what bounds a peer that accepts and drops, and it is what this case
                // waits for.
                if keeper.is_finished()
                    || matches!(
                        managed_laptop.connections.recovery(&main.fingerprint()),
                        Recovery::Exhausted { .. }
                    )
                {
                    return Ok::<(), String>(());
                }
                if let Some(live) = managed_laptop.connections.live(&main.fingerprint()) {
                    // Let the exchange finish on the clean link before the connection
                    // goes. It is the manager's handshake and not the pair's traffic, so
                    // its frames must have been written — and measured — on this very
                    // connection, or the case would say nothing about them.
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
                        // The claim is written after the measurement, so waiting for it
                        // is waiting for the exchange's frames to have been subtracted
                        // from this connection before it dies.
                        wait_claim(&sim, &claims, &main.fingerprint(), None).await?;
                        measured = true;
                    }
                    managed_laptop.connections.disconnect(&main.fingerprint());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        // The dials carried nothing, so the pair's episode is used up — and the keeper is
        // still running, because a peer that might stop dropping it is not given up on.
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
        // The exchange really ran: the laptop holds the fact the main sent.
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

/// A peer speaking another version of the peer protocol is refused as that fact, in both
/// directions.
///
/// The version is settled once per connection, by the binding exchange, before the connection is
/// adopted: the dial answers `ConnectFailure::Version` and spends the pair's episode at once, so
/// the state names the two versions; the accept closes the connection and spends nothing, because
/// an arrival is not a dial; neither adopts it, and each appends one `Act::VersionRefused` naming
/// both to the audit log. The refusal a product reads is `Refusal::Version` — a person runs the
/// same version on both machines — and never `NoPath`.
pub(crate) fn a_peer_of_another_version_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let spoken = mahbot_peers::internals::peer::PROTOCOL_VERSION;
        let theirs = spoken + 1;
        let (main, laptop) = paired_machines(&sim)?;
        let peer = laptop.fingerprint();
        // The dial: the peer's remembered address answers with the peer's identity and a number
        // this build does not speak, which is the one thing a case may not ask the library for.
        let raw = raw_side(&laptop, move |connection| async move {
            answer_version(&connection, theirs).await;
            let _ = connection.closed().await;
        })?;
        let managed = Managed::start(&sim, &beacon, &main, &main.records())?;
        // The keeper's own entry point, because a version refusal is a fact about the pair's
        // episode: a service-path dial on a pair no keeper has run for has no episode to spend.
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
        // The episode is spent at once rather than a dial at a time: the repair is a person's, so
        // the pair waits the slow re-check and the state names the two versions.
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
        // The refusal a product reads names the build, and a person is who fixes it.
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
        // The accept: a raw client presenting the peer's identity dials this machine and speaks
        // another number on the first stream.
        let (_endpoint, connection) = raw_peer(
            &sim,
            &laptop,
            main.fingerprint(),
            main.addr(),
            None,
            Some(theirs),
        )
        .await?;
        // The connection is closed rather than adopted, and the pair's recovery names why.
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

/// A peer that answers the handshake and says nothing on the version exchange is not adopted.
///
/// The exchange is what settles the version, so a stream that ends with no number on it is not a
/// peer this build can read: the connection is closed, nothing is adopted, and the dial names the
/// exchange rather than the tie-break or a blocked network. Nothing was read, so no disagreement is
/// recorded — there is no version to name.
pub(crate) fn a_peer_that_answers_no_version_is_not_adopted() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let peer = laptop.fingerprint();
        // The far side answers the handshake, reads the exchange's frame and finishes without
        // writing one of its own: no number, no fact.
        let raw = raw_side(&laptop, |connection| async move {
            if let Ok((_, mut recv)) = connection.accept_bi().await {
                let _ = recv.read_to_end(MAX_EXCHANGE_BYTES).await;
            }
            let _ = connection.closed().await;
        })?;
        // No beacon, so the direct attempt is the whole dial and its answer is the one a product
        // reads.
        let managed = Managed::start_without_beacon(&sim, &main, &main.records())?;
        let answer = within(
            &sim,
            Duration::from_secs(120),
            managed.connections.connect(&managed.endpoint, &peer),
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
        // The accept: a raw client presenting the peer's identity completes the handshake and
        // opens no stream at all, so this machine reads no version either.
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

/// Every version refusal in `machine`'s audit log, in the order the log holds them.
fn refused_versions(machine: &Machine) -> Result<Vec<Entry>, String> {
    Ok(machine
        .audit()?
        .entries()
        .map_err(|error| error.to_string())?
        .into_iter()
        .filter(|entry| matches!(entry.act, Act::VersionRefused { .. }))
        .collect())
}

/// An address that answers with the peer's key and another build is not a route to the peer.
///
/// A record that proved three paths for one peer makes the dial reach all of them at once, and two
/// of them are copies of the peer's key running another build: the copy is closed and forgotten
/// like an address that answered with another key, the address that speaks this build's version is
/// adopted, one row is written, and no episode is spent because the dial reached the peer.
pub(crate) fn a_copy_of_the_peer_on_another_build_is_not_a_route() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let spoken = mahbot_peers::internals::peer::PROTOCOL_VERSION;
        let theirs = spoken + 1;
        let (main, laptop) = paired_machines(&sim)?;
        let peer = laptop.fingerprint();
        // One peer at three addresses: the machine a person paired with, whose address the pairing
        // recorded first, and two copies of its key restored onto machines of their own, which is
        // how a record comes to hold several proved paths for one peer. The paired machine answers
        // this build's number and the copies answer another.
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
        // The paired machine's own address is recorded last, so it heads the remembered set; the
        // dial tries the whole set at once and adopts whatever answers this build's version.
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
        // The copies are not routes to the peer: their addresses are out of the record, and the
        // address that answered with this build's version is still there.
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
        // Nothing was spent, and the pair has no version refusal on file: the dial reached the
        // peer, and a refusal says what the pair last met. Disconnecting proves it, because the
        // state a product shows for a down pair is the one the episode left.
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

/// A machine whose trust was withdrawn is closed by the manager itself and refused by
/// the keeper with the withdrawal as its cause, and a handshake that reaches the pin is
/// refused as untrusted.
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
            managed_laptop
                .connections
                .connect(&managed_laptop.endpoint, &main.fingerprint()),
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

        // A keeper is already running, parked on the live connection: the withdrawal
        // must stop it, not only a keeper started afterwards.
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
        // The person on the laptop withdraws the machine the laptop is connected to.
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

        // The manager stops reaching for the pair, and says why. It closes what is live
        // itself, on its next round: the caller does not have to, and a caller holding
        // another store over the root could not reach this manager at all.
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

        // And the next handshake is refused for the key it presents: resumption is
        // off, so the handshake is a full one and the pin runs.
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

/// A withdrawal written through one store stops a manager built over another store of
/// the same root: the live connection is closed and the keeper stops naming the
/// withdrawal, with nothing asked of the caller.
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
        // The manager holds a store of its own, opened separately from the one the
        // rights layer withdraws through: two handles over one root, which is what a
        // product ends up with. A third, opened here and untouched until it is asked the
        // handshake's question below, is what keeps that question's answer from being
        // the manager's refreshed map.
        let manager_store = laptop.reopen_records()?;
        let handshake_store = laptop.reopen_records()?;
        let managed_laptop = Managed::start(&sim, &beacon, &laptop, &manager_store)?;
        within(
            &sim,
            Duration::from_secs(60),
            managed_laptop
                .connections
                .connect(&managed_laptop.endpoint, &main.fingerprint()),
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
        // The person withdraws through the machine's own store, not the manager's.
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
        // The handshake's own question, asked of the handle opened before the withdrawal
        // and never read since: it reads the record, so the key that was trusted a moment
        // ago is not any more.
        if handshake_store.trusts(&main.fingerprint()) {
            return Err(
                "a store loaded before the withdrawal still trusts the peer's key".to_owned(),
            );
        }
        // No disconnect, no reload: the manager asks the record and closes what is live.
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
        // And the manager will not dial it again.
        match within(
            &sim,
            Duration::from_secs(60),
            managed_laptop
                .connections
                .connect(&managed_laptop.endpoint, &main.fingerprint()),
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

/// A binding changed while the connection is up takes effect at the next connection,
/// and the claim it leaves still grants nothing.
pub(crate) fn a_rebind_takes_effect_at_the_next_connection() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let first = label("first")?;
        let second = label("second")?;
        // The layer stamps a decision with its own clock, so the case reads that clock at the
        // rebind instead of naming the moment.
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
            managed_laptop
                .connections
                .connect(&managed_laptop.endpoint, &main.fingerprint()),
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

        // The main changes its mind while the connection is up. The
        // connection carries the old binding until it is closed and made again.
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
            managed_laptop
                .connections
                .connect(&managed_laptop.endpoint, &main.fingerprint()),
        )
        .await?
        .map_err(|error| error.to_string())?;
        let claim = wait_claim(&sim, &laptop.records(), &main.fingerprint(), Some(&second)).await?;

        // The claim names the pair for the laptop's person and is still not authority.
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

/// A right withdrawn, and a right whose term passed, while the connection is up: the
/// next question refuses both, naming its own step and moment, and the connection
/// stays live — the decision reads the record afresh, not a view the connection took.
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
            managed_laptop
                .connections
                .connect(&managed_laptop.endpoint, &main.fingerprint()),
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
        // The layer stamps the withdrawal from the clock it was given, so the case moves that
        // clock to the instant it means.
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

/// A right withdrawn through one store over a root refuses the next question on
/// another store over the same root: the decision re-reads the record, so no answer
/// comes from a stale view — the shape another process on this machine has.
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
        // The second store is loaded now, before the grant, so its map is the stale
        // view the decision must not answer from.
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
        // The layer stamps the act with its own clock, so the withdrawal goes through a handle
        // whose clock reads the moment the case means.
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
