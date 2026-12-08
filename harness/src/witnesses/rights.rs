//! The connection level and the rights: the binding, the claim, the five
//! capabilities, the default, the host's floor, withdrawal, return, the audit, and
//! the keeper's rule for a connection that only exchanged its binding.
//!
//! Every case runs over the simulated link and the injected clock. Nothing here opens
//! a socket or starts a process; a claim that needs a real network or a real Windows
//! host is in the capability inventory as unproducible, with what would produce it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;

use mahbot_peers::identity::PeerId;
use mahbot_peers::internals::peer::audit::{
    MAX_ENTRY_BYTES, MAX_FILE_BYTES, PEER_BUDGET, PERSON_BUDGET,
};
use mahbot_peers::internals::peer::refusal_step;
use mahbot_peers::internals::peer::rights;
use mahbot_peers::internals::peer::{
    Act, AuditError, Authority, Capability, Claim, Decision, Entry, GrantKind, Issuer, Label,
    NoFloor, Pair, PersonName, Question, RecordError, RecordMalformed, Refusal, Rights,
    RightsError, Speaker, Standing, Step, Timestamp, WriteRefusal,
};
use mahbot_peers::peer::{AuditLog, DefaultAct, Restored};

use crate::clock::block_on;
use crate::machine::Machine;
use crate::sim::{Sim, within};

use super::peer::NOW;
use super::support::{binding, field, io_error, main_binding, pair};

/// The assistant a case declares. The product's guest declaration changes no decision
/// the crate makes, so the crate keeps the name alone; see `peer::access::Binding`.
pub(super) fn label(text: &str) -> Result<Label, String> {
    Label::new(text).map_err(|error| error.to_string())
}

pub(super) fn person(name: &str) -> Result<PersonName, String> {
    PersonName::new(name).map_err(|error| error.to_string())
}

/// A question asked by a connection the handshake proved.
fn question(peer: &Machine, assistant: &Label, capability: Capability) -> Question {
    Question {
        speaker: Speaker::Authenticated(peer.fingerprint()),
        pair: pair(peer, assistant),
        capability,
    }
}

/// A decision that must have refused, answering the refusal.
pub(super) fn refused(decision: Decision) -> Result<Refusal, String> {
    match decision {
        Decision::Refused { refusal } => Ok(refusal),
        Decision::Allowed { right } => Err(format!(
            "the decision allowed `{}` instead of refusing",
            right.capability()
        )),
    }
}

/// The rights on file for the pair, read fresh.
fn rights_on_file(
    rights: &Rights,
    pair: &Pair,
) -> Result<Vec<mahbot_peers::internals::peer::Right>, String> {
    rights.rights(pair).map_err(|error| error.to_string())
}

/// The right a return left the pair holding, or a sentence saying what it did instead.
fn default_right(returned: &Restored) -> Result<mahbot_peers::internals::peer::Right, String> {
    match &returned.default {
        DefaultAct::Held(right) => Ok(right.clone()),
        other => Err(format!(
            "the return did `{other:?}` instead of leaving the pair a right"
        )),
    }
}

/// The one right for a capability, or a failure naming what is there.
fn only_right(
    rights: &Rights,
    pair: &Pair,
    capability: Capability,
) -> Result<mahbot_peers::internals::peer::Right, String> {
    rights_on_file(rights, pair)?
        .into_iter()
        .find(|right| right.capability() == capability)
        .ok_or_else(|| format!("no `{capability}` right is on file"))
}

/// Two machines a person already paired, with `main` bound to `assistant`.
///
/// A machine that has decided its pair is the one whose record names it: a record with neither a
/// binding nor a claim names no pair, and a decision about a pair nothing named cannot confirm it.
pub(super) fn paired_to(sim: &Sim, assistant: &Label) -> Result<(Machine, Machine), String> {
    let (main, laptop) = paired_machines(sim)?;
    main.rights()?
        .bind(&laptop.fingerprint(), main_binding(assistant)?)
        .map_err(|error| error.to_string())?;
    Ok((main, laptop))
}

/// Two machines a person already paired, each remembering the other's address.
pub(super) fn paired_machines(sim: &Sim) -> Result<(Machine, Machine), String> {
    let left = sim.machine().map_err(io_error)?;
    let right = sim.machine().map_err(io_error)?;
    for (machine, peer) in [(&left, &right), (&right, &left)] {
        let store = machine.records();
        store
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        store
            .record_address(&peer.fingerprint(), peer.addr(), NOW)
            .map_err(|error| error.to_string())?;
    }
    Ok((left, right))
}

/// Wait until the exchange left `peer`'s claim in `store`, optionally one naming
/// `assistant`.
///
/// The exchange runs before the connection is adopted, and the claim is written after the
/// adoption, so a case that asserts on a claim waits for it the way a person waits for a
/// screen to fill: the clock is driven and the task polled. The read is `reread`,
/// so a store opened before the claim landed sees it: the claim is written by the
/// manager's own handle, not this one. A second connection replaces the claim only
/// when the other machine's newer fact arrives, so a case that asserts on a new
/// binding names the assistant it expects: the previous claim is still on file.
pub(super) async fn wait_claim(
    sim: &Sim,
    store: &mahbot_peers::internals::peer::RecordStore,
    peer: &PeerId,
    named: Option<&Label>,
) -> Result<Claim, String> {
    within(sim, Duration::from_secs(60), async {
        loop {
            if let Ok(Some(record)) = store.reread(peer)
                && let Some(claim) = record.claim()
                && named.is_none_or(|named| claim.fact().assistant() == named)
            {
                return Ok::<Claim, String>(claim);
            }
            tokio::task::yield_now().await;
        }
    })
    .await?
}

// ---------------------------------------------------------------------------
// The binding and the claim
// ---------------------------------------------------------------------------

pub(crate) fn connection_binding_is_decided_by_one_machine() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = crate::beacon::TestBeacon::start(&sim).map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let admin = label("admin")?;
        let rights = main.rights()?;
        // The main binds, and the default acts for the pair it makes.
        let issued = rights
            .bind(&laptop.fingerprint(), main_binding(&admin)?)
            .map_err(|error| error.to_string())?;
        let Some(issued) = issued else {
            return Err("the default did not issue for the new pair".to_owned());
        };
        if issued.capability() != Capability::WRITE || issued.issuer() != &Issuer::Default {
            return Err(format!(
                "the default issued `{}` by `{}`, not `write to me` by the default",
                issued.capability(),
                issued.issuer()
            ));
        }
        // The binding is durable on the machine that decided it: a fresh open reads it.
        let reopened = main.reopen_records()?;
        let record = reopened
            .get(&laptop.fingerprint())
            .ok_or("the record did not survive the store")?;
        let stored = record
            .binding()
            .ok_or("the binding did not survive the store")?;
        if stored.fact().assistant() != &admin {
            return Err("the stored binding names another assistant".to_owned());
        }
        // The other side is shown the claim over the direct connection, and allows
        // nothing on its strength.
        let _managed_main =
            crate::witnesses::connection::Managed::start(&sim, &beacon, &main, &main.records())?;
        let managed_laptop = crate::witnesses::connection::Managed::start(
            &sim,
            &beacon,
            &laptop,
            &laptop.records(),
        )?;
        let _connection = managed_laptop
            .connections
            .connect(&managed_laptop.endpoint, &main.fingerprint())
            .await
            .map_err(|error| error.to_string())?;
        let claim = wait_claim(&sim, &laptop.records(), &main.fingerprint(), None).await?;
        if claim.fact().assistant() != &admin {
            return Err(format!(
                "the claim names `{}`, not `{}`",
                claim.fact().assistant(),
                admin
            ));
        }
        if claim.fact().account().label().as_str() != "main-account"
            || claim.fact().instance().label().as_str() != "main-instance"
        {
            return Err(
                "the claim does not carry the labels the machine that bound supplied".to_owned(),
            );
        }
        // Nothing is allowed because another machine said so: the crate's own pair
        // helper reads the binding this machine decided, and the laptop decided none,
        // so the claim is only the label the laptop's person names the pair by.
        let laptop_rights = laptop.rights()?;
        let claim_pair = Pair::of_claim(&claim);
        if laptop_rights
            .bound_pair(&main.fingerprint())
            .map_err(|error| error.to_string())?
            .is_some()
        {
            return Err("the laptop reports a binding it never decided".to_owned());
        }
        if rights
            .bound_pair(&laptop.fingerprint())
            .map_err(|error| error.to_string())?
            .as_ref()
            != Some(&Pair::new(laptop.fingerprint(), &admin))
        {
            return Err(
                "the machine that bound reports a pair that is not its binding's".to_owned(),
            );
        }
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &laptop_rights,
                &Question {
                    speaker: Speaker::Authenticated(main.fingerprint()),
                    pair: claim_pair,
                    capability: Capability::WORK,
                },
                &NoFloor,
                NOW,
            )
            .map_err(|error| error.to_string())?,
        )?;
        if refusal
            != (Refusal::NoRight {
                capability: Capability::WORK,
            })
        {
            return Err(format!("the claim allowed or refused as {refusal}"));
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// The default and the five capabilities
// ---------------------------------------------------------------------------

/// The log's entries, read fresh through the same handle the decision writes.
fn acts(rights: &Rights) -> Result<Vec<Entry>, String> {
    rights::audit(rights)
        .entries()
        .map_err(|error| error.to_string())
}

/// Assert the log holds an act of `shape` at `at`.
fn holds(
    entries: &[Entry],
    at: Timestamp,
    what: &str,
    shape: impl Fn(&Act) -> bool,
) -> Result<(), String> {
    if entries
        .iter()
        .any(|entry| entry.at == at && shape(&entry.act))
    {
        Ok(())
    } else {
        Err(format!("the log holds no {what} at {at}"))
    }
}

/// The default is one capability, `write to me`, issued once when a pair comes into
/// being — and no other of the five, file ingress included — and the log records it as a
/// created grant by the default.
pub(crate) fn default_issues_write_to_me_and_nothing_else() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let rights = main.rights()?;
        let pair = pair(&laptop, &guest);
        let issued = mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &pair, NOW)
            .map_err(|error| error.to_string())?
            .ok_or("the default issued nothing for a new pair")?;
        if issued.capability() != Capability::WRITE {
            return Err(format!(
                "the default issued `{}`, not `write to me`",
                issued.capability()
            ));
        }
        if issued.issuer() != &Issuer::Default {
            return Err(format!("the default issued by `{}`", issued.issuer()));
        }
        let file = rights_on_file(&rights, &pair)?;
        if file.len() != 1 {
            return Err(format!(
                "the default left {} rights on file, not one",
                file.len()
            ));
        }
        if file[0].capability() != Capability::WRITE {
            return Err(format!(
                "the default's one right is `{}`, not `write to me`",
                file[0].capability()
            ));
        }
        // Every capability this build knows, not a list a sixth would slip past: the default
        // issues "write to me" and no other, and `PUT_FILES` in particular has no row — a
        // default never grants file ingress.
        for capability in Capability::ALL {
            if capability == Capability::WRITE {
                continue;
            }
            if file.iter().any(|right| right.capability() == capability) {
                return Err(format!("the default issued `{capability}` as well"));
            }
        }
        let entries = acts(&rights)?;
        let last = entries
            .last()
            .ok_or("the log is empty after the default acted")?;
        if last.at != NOW {
            return Err(format!(
                "the default's grant is dated {}, not {NOW}",
                last.at
            ));
        }
        match &last.act {
            Act::Granted {
                capability,
                issuer,
                kind,
                ..
            } if *capability == Capability::WRITE
                && *issuer == Issuer::Default
                && *kind == GrantKind::Created => {}
            other => {
                return Err(format!(
                    "the log's last entry is {other:?}, not the default's grant"
                ));
            }
        }
        Ok(())
    })
}

/// "Put files on me" and "take files from me" are two capabilities, not one read two ways.
///
/// The byte a record carries is five for file ingress and six and nine are no capability at
/// all; the two names differ, because a reader that confused them would read a grant to land
/// files as a grant to take them. The five are the whole list, and a byte this build does not
/// know is no capability of it.
pub(crate) fn the_two_file_permissions_are_distinct() -> Result<(), String> {
    block_on(async {
        if Capability::PUT_FILES.as_byte() != 5 {
            return Err(format!(
                "`put files on me` is byte {}, not five",
                Capability::PUT_FILES.as_byte()
            ));
        }
        if Capability::from_byte(5) != Some(Capability::PUT_FILES) {
            return Err(format!(
                "byte five reads as `{:?}`, not `put files on me`",
                Capability::from_byte(5)
            ));
        }
        for unknown in [6u8, 9u8] {
            if let Some(capability) = Capability::from_byte(unknown) {
                return Err(format!(
                    "byte {unknown} reads as `{capability}`, a capability this build has"
                ));
            }
        }
        let put = Capability::PUT_FILES.to_string();
        let take = Capability::TAKE_FILES.to_string();
        if put != "put files on me" {
            return Err(format!("`put files on me` reads as `{put}`"));
        }
        if take != "take files from me" {
            return Err(format!("`take files from me` reads as `{take}`"));
        }
        Ok(())
    })
}

/// The default acts once for a pair, and a new assistant is a new pair.
///
/// A machine's binding is its decision about the pair, so the product's verb for a new pair issues
/// the default there; a second acquaintance for the same pair does nothing, a person's withdrawal
/// is never re-created, and a machine bound to another assistant starts from that pair's own
/// default.
pub(crate) fn the_default_never_acts_again() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let rights = main.rights()?;
        let pair = pair(&laptop, &guest);
        rights
            .bind(&laptop.fingerprint(), main_binding(&guest)?)
            .map_err(|error| error.to_string())?
            .ok_or("the default did not act for a new pair")?;
        if mahbot_peers::internals::peer::rights::on_acquaintance(
            &rights,
            &pair,
            NOW.plus(Duration::from_secs(1)),
        )
        .map_err(|error| error.to_string())?
        .is_some()
        {
            return Err("the default acted a second time for the same pair".to_owned());
        }
        if rights_on_file(&rights, &pair)?.len() != 1 {
            return Err("the second acquaintance changed the rights on file".to_owned());
        }
        let at = NOW.plus(Duration::from_secs(2));
        // The layer stamps the act with its own clock, so the withdrawal goes through a handle
        // whose clock reads the moment the case means; the rest of the case stays at `NOW`.
        let later = crate::messages::layer_moment(main.clock.clone());
        later.shift(Duration::from_secs(2));
        let later = mahbot_peers::internals::peer::rights::new(
            main.records(),
            main.audit()?,
            Arc::clone(&later) as Arc<dyn mahbot_peers::peer::Moment>,
        );
        let egor = person("egor")?;
        let withdrawn = later
            .withdraw(&pair, Capability::WRITE, egor.clone())
            .map_err(|error| error.to_string())?;
        if withdrawn.withdrawn_at() != Some(at) {
            return Err(format!(
                "the withdrawal is dated {:?}, not {at}",
                withdrawn.withdrawn_at()
            ));
        }
        if mahbot_peers::internals::peer::rights::on_acquaintance(
            &rights,
            &pair,
            NOW.plus(Duration::from_secs(3)),
        )
        .map_err(|error| error.to_string())?
        .is_some()
        {
            return Err("the default re-created a right a person withdrew".to_owned());
        }
        let file = rights_on_file(&rights, &pair)?;
        if file.len() != 1 || file[0].withdrawn_at() != Some(at) {
            return Err("the withdrawn right did not stay on file as withdrawn".to_owned());
        }
        // The other way a right stops: a person gives the default's right a term, and
        // the default does not re-create it when the term passes. Another assistant is another
        // pair, so its default is its own.
        let other = label("other")?;
        let other_pair = Pair::new(laptop.fingerprint(), &other);
        rights
            .bind(&laptop.fingerprint(), main_binding(&other)?)
            .map_err(|error| error.to_string())?
            .ok_or("the default did not act for a second new pair")?;
        rights
            .grant(
                &other_pair,
                Capability::WRITE,
                Authority::Person(egor.clone()),
                Some(Duration::from_secs(10)),
            )
            .map_err(|error| error.to_string())?;
        let after = NOW.plus(Duration::from_secs(11));
        if mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &other_pair, after)
            .map_err(|error| error.to_string())?
            .is_some()
        {
            return Err("the default re-created a right whose term passed".to_owned());
        }
        let file = rights_on_file(&rights, &other_pair)?;
        if file.len() != 1
            || !matches!(
                mahbot_peers::internals::peer::rights::right_standing(&file[0], after),
                Standing::Ended(_)
            )
        {
            return Err(format!(
                "the ended default right is {file:?}, not one ended row"
            ));
        }
        Ok(())
    })
}

/// A guest's default is the same single `write to me`; a person may widen it, and the
/// log records the widening as that person's created grant.
pub(crate) fn a_guest_assistant_gets_the_default_and_a_person_may_widen_it() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let rights = main.rights()?;
        let pair = pair(&laptop, &guest);
        rights
            .bind(&laptop.fingerprint(), main_binding(&guest)?)
            .map_err(|error| error.to_string())?;
        // The binding names the assistant the product called a guest, and the
        // default it issued is the same single right every assistant gets.
        let record = main
            .records()
            .get(&laptop.fingerprint())
            .ok_or("the binding left no record")?;
        if !record
            .binding()
            .is_some_and(|binding| binding.fact().assistant() == &guest)
        {
            return Err("the record does not keep the assistant's name".to_owned());
        }
        let file = rights_on_file(&rights, &pair)?;
        if file.len() != 1 || file[0].capability() != Capability::WRITE {
            return Err(format!(
                "a guest's default left {} rights, not only `write to me`",
                file.len()
            ));
        }
        let egor = person("egor")?;
        let widened = rights
            .grant(
                &pair,
                Capability::WORK,
                Authority::Person(egor.clone()),
                None,
            )
            .map_err(|error| error.to_string())?;
        if widened.capability() != Capability::WORK {
            return Err(format!(
                "the widened right is `{}`, not `work on me`",
                widened.capability()
            ));
        }
        if widened.issuer() != &Issuer::Person(egor.clone()) {
            return Err(format!(
                "the widened right is issued by `{}`",
                widened.issuer()
            ));
        }
        let entries = acts(&rights)?;
        let last = entries
            .last()
            .ok_or("the widening left no entry in the log")?;
        match &last.act {
            Act::Granted {
                capability,
                issuer,
                kind,
                ..
            } if *capability == Capability::WORK
                && *issuer == Issuer::Person(egor.clone())
                && *kind == GrantKind::Created => {}
            other => {
                return Err(format!(
                    "the log's last entry is {other:?}, not the person's widening"
                ));
            }
        }
        Ok(())
    })
}

/// A right a person withdrew refuses the next question at the right step, stays on
/// file as withdrawn at that moment, and is written down with the person's name.
pub(crate) fn a_right_withdrawn_refuses_the_next_question() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let guest = label("guest")?;
        let (main, laptop) = paired_to(&sim, &guest)?;
        // The layer stamps each act with its own clock, so the case moves that clock where an act
        // is meant to be later.
        let moment = crate::messages::layer_moment(main.clock.clone());
        let rights = mahbot_peers::internals::peer::rights::new(
            main.records(),
            main.audit()?,
            Arc::clone(&moment) as Arc<dyn mahbot_peers::peer::Moment>,
        );
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        rights
            .grant(
                &pair,
                Capability::WORK,
                Authority::Person(egor.clone()),
                None,
            )
            .map_err(|error| error.to_string())?;
        let first = mahbot_peers::internals::peer::rights::decide(
            &rights,
            &question(&laptop, &guest, Capability::WORK),
            &NoFloor,
            NOW,
        )
        .map_err(|error| error.to_string())?;
        match first.allowed() {
            Some(right)
                if right.capability() == Capability::WORK
                    && right.issuer() == &Issuer::Person(egor.clone())
                    && right.withdrawn_at().is_none() => {}
            _ => {
                return Err(format!(
                    "the granted right did not allow the first question, or the answer did \
                     not name it: {first:?}"
                ));
            }
        }
        let at = NOW.plus(Duration::from_secs(5));
        moment.shift(Duration::from_secs(5));
        rights
            .withdraw(&pair, Capability::WORK, egor.clone())
            .map_err(|error| error.to_string())?;
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WORK),
                &NoFloor,
                at,
            )
            .map_err(|error| error.to_string())?,
        )?;
        if refusal != (Refusal::RightWithdrawn { at }) {
            return Err(format!(
                "the withdrawn right refused as {refusal}, not at {at}"
            ));
        }
        if refusal_step(&refusal) != Step::Right {
            return Err(format!(
                "the withdrawal refused at step `{}`",
                refusal_step(&refusal)
            ));
        }
        let right = only_right(&rights, &pair, Capability::WORK)?;
        if right.withdrawn_at() != Some(at) {
            return Err(format!(
                "the right is withdrawn at {:?}, not {at}",
                right.withdrawn_at()
            ));
        }
        let entries = acts(&rights)?;
        holds(&entries, at, "a withdrawal by egor", |act| {
            matches!(act, Act::Withdrawn { by, capability, .. }
                if *by == egor && *capability == Capability::WORK)
        })?;
        Ok(())
    })
}

/// A right whose term passed refuses with the term's moment, is recorded once, and a
/// person's later grant restores it as a restore.
pub(crate) fn a_right_that_ends_refuses_and_is_recorded_once() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let guest = label("guest")?;
        let (main, laptop) = paired_to(&sim, &guest)?;
        let rights = main.rights()?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        rights
            .grant(
                &pair,
                Capability::WORK,
                Authority::Person(egor.clone()),
                Some(Duration::from_secs(60)),
            )
            .map_err(|error| error.to_string())?;
        let live = mahbot_peers::internals::peer::rights::decide(
            &rights,
            &question(&laptop, &guest, Capability::WORK),
            &NoFloor,
            NOW,
        )
        .map_err(|error| error.to_string())?;
        if live.allowed().is_none() {
            return Err(format!(
                "the term had not passed but the answer was {live:?}"
            ));
        }
        let after = NOW.plus(Duration::from_secs(61));
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WORK),
                &NoFloor,
                after,
            )
            .map_err(|error| error.to_string())?,
        )?;
        let ended_at = NOW.plus(Duration::from_secs(60));
        if refusal != (Refusal::RightEnded { at: ended_at }) {
            return Err(format!(
                "the ended right refused as {refusal}, not at {ended_at}"
            ));
        }
        if refusal_step(&refusal) != Step::Right {
            return Err(format!(
                "the ending refused at step `{}`",
                refusal_step(&refusal)
            ));
        }
        // The same ending, asked again once the row carries the moment it was noticed:
        // the answer must still name the term's end, not when this machine looked.
        let again = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WORK),
                &NoFloor,
                after,
            )
            .map_err(|error| error.to_string())?,
        )?;
        if again != (Refusal::RightEnded { at: ended_at }) {
            return Err(format!(
                "the ending reported {again} on the second question, not its term at {ended_at}"
            ));
        }
        let swept = mahbot_peers::internals::peer::rights::end_expired(
            &rights,
            NOW.plus(Duration::from_secs(120)),
        )
        .map_err(|error| error.to_string())?;
        if swept != 0 {
            return Err(format!(
                "the sweep recorded {swept} endings the question already recorded"
            ));
        }
        let entries = acts(&rights)?;
        let endings = entries
            .iter()
            .filter(|entry| {
                matches!(&entry.act, Act::Ended { pair: recorded, capability }
                    if recorded == &pair && *capability == Capability::WORK)
            })
            .count();
        if endings != 1 {
            return Err(format!(
                "the log holds {endings} endings for the right, not one"
            ));
        }
        let right = only_right(&rights, &pair, Capability::WORK)?;
        if !matches!(
            mahbot_peers::internals::peer::rights::right_standing(&right, after),
            Standing::Ended(_)
        ) {
            return Err(format!(
                "the right stands {:?} after its term",
                mahbot_peers::internals::peer::rights::right_standing(&right, after)
            ));
        }
        let later = NOW.plus(Duration::from_secs(120));
        let restored = rights
            .grant(
                &pair,
                Capability::WORK,
                Authority::Person(egor.clone()),
                None,
            )
            .map_err(|error| error.to_string())?;
        if mahbot_peers::internals::peer::rights::right_standing(&restored, later) != Standing::Live
        {
            return Err(format!(
                "the restored right stands {:?}",
                mahbot_peers::internals::peer::rights::right_standing(&restored, later)
            ));
        }
        let entries = acts(&rights)?;
        let last = entries.last().ok_or("the restore left no entry")?;
        match &last.act {
            Act::Granted {
                capability, kind, ..
            } if *capability == Capability::WORK && *kind == GrantKind::Restored => {}
            other => {
                return Err(format!(
                    "the person's grant is recorded as {other:?}, not a restore"
                ));
            }
        }

        // A term that passes with no question asked is recorded by the sweep, once, and
        // a second sweep records nothing.
        rights
            .grant(
                &pair,
                Capability::TAKE_FILES,
                Authority::Person(egor),
                Some(Duration::from_secs(60)),
            )
            .map_err(|error| error.to_string())?;
        let swept = mahbot_peers::internals::peer::rights::end_expired(
            &rights,
            later.plus(Duration::from_secs(120)),
        )
        .map_err(|error| error.to_string())?;
        if swept != 1 {
            return Err(format!(
                "the sweep recorded {swept} endings for the one term that passed"
            ));
        }
        let row = only_right(&rights, &pair, Capability::TAKE_FILES)?;
        if row.ended_at().is_none() {
            return Err("the sweep wrote the ending but did not mark the row".to_owned());
        }
        if mahbot_peers::internals::peer::rights::end_expired(
            &rights,
            later.plus(Duration::from_secs(120)),
        )
        .map_err(|error| error.to_string())?
            != 0
        {
            return Err("a second sweep recorded the same ending again".to_owned());
        }
        Ok(())
    })
}

/// The host's floor refuses a right that exists without withdrawing it, is recorded as
/// a refusal, keeps rights it does not name, and cannot add one.
pub(crate) fn the_hosts_floor_refuses_a_granted_right_and_the_grant_stays() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let guest = label("guest")?;
        let (main, laptop) = paired_to(&sim, &guest)?;
        let rights = main.rights()?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &pair, NOW)
            .map_err(|error| error.to_string())?;
        rights
            .grant(&pair, Capability::WORK, Authority::Person(egor), None)
            .map_err(|error| error.to_string())?;
        let floor = |_: &Pair, capability: Capability| {
            (capability == Capability::WORK).then(|| "not on this host".to_owned())
        };
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WORK),
                &floor,
                NOW,
            )
            .map_err(|error| error.to_string())?,
        )?;
        if refusal
            != (Refusal::Floor {
                reason: "not on this host".to_owned(),
            })
        {
            return Err(format!("the floor refused as {refusal}"));
        }
        if refusal_step(&refusal) != Step::Floor {
            return Err(format!(
                "the floor refused at step `{}`",
                refusal_step(&refusal)
            ));
        }
        let right = only_right(&rights, &pair, Capability::WORK)?;
        if mahbot_peers::internals::peer::rights::right_standing(&right, NOW) != Standing::Live {
            return Err(format!(
                "the floor left the right {:?} instead of live",
                mahbot_peers::internals::peer::rights::right_standing(&right, NOW)
            ));
        }
        let entries = acts(&rights)?;
        if !entries.iter().any(|entry| {
            matches!(&entry.act, Act::Refused { refusal: Refusal::Floor { reason }, .. }
                if reason == "not on this host")
        }) {
            return Err("the floor's refusal is not in the log".to_owned());
        }
        if entries.iter().any(|entry| {
            matches!(&entry.act, Act::Withdrawn { capability, .. }
                if *capability == Capability::WORK)
        }) {
            return Err("the floor's refusal was recorded as a withdrawal".to_owned());
        }
        // The floor keeps a right it does not name, and cannot add one.
        let write = mahbot_peers::internals::peer::rights::decide(
            &rights,
            &question(&laptop, &guest, Capability::WRITE),
            &floor,
            NOW,
        )
        .map_err(|error| error.to_string())?;
        if write.allowed().is_none() {
            return Err(format!(
                "the floor refused a right it does not name: {write:?}"
            ));
        }
        let no_right = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::SEE_SCREEN),
                &floor,
                NOW,
            )
            .map_err(|error| error.to_string())?,
        )?;
        if no_right
            != (Refusal::NoRight {
                capability: Capability::SEE_SCREEN,
            })
        {
            return Err(format!(
                "a capability with no right refused as {no_right}, not for want of a right"
            ));
        }
        Ok(())
    })
}

/// A person's grant of a capability this machine cannot carry out is refused with the typed
/// error, and nothing is written: no row and no entry.
///
/// The four supplies are the delivery sink, the file sink, the capture and the executor. "Take
/// files from me" is served by nothing and the rule deliberately does not apply to it.
pub(crate) fn a_grant_the_machine_cannot_serve_writes_nothing() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let pair = pair(&laptop, &guest);
        let rights = rights::unserved(
            main.records(),
            main.audit()?,
            crate::messages::layer_moment(main.clock.clone()),
        );
        let egor = person("egor")?;
        let entries_before = acts(&rights)?.len();
        for capability in [
            Capability::WRITE,
            Capability::PUT_FILES,
            Capability::SEE_SCREEN,
            Capability::WORK,
        ] {
            match rights.grant(&pair, capability, Authority::Person(egor.clone()), None) {
                Err(RightsError::NotSupplied { capability: named }) if named == capability => {}
                other => {
                    return Err(format!(
                        "a grant of `{capability}` this machine cannot serve was answered \
                         {other:?}"
                    ));
                }
            }
            if !rights_on_file(&rights, &pair)?.is_empty() {
                return Err(format!(
                    "a refused grant of `{capability}` left a row on file"
                ));
            }
            if acts(&rights)?.len() != entries_before {
                return Err(format!(
                    "a refused grant of `{capability}` wrote a log entry"
                ));
            }
        }
        // "Take files from me" is served by nothing and the rule does not apply to it.
        rights
            .grant(&pair, Capability::TAKE_FILES, Authority::Person(egor), None)
            .map_err(|error| format!("a grant of `take files from me` was refused: {error}"))?;
        let rows = rights_on_file(&rights, &pair)?;
        if rows.len() != 1 {
            return Err(format!(
                "the one served capability left {} rows, not one: {rows:?}",
                rows.len()
            ));
        }
        if acts(&rights)?.len() != entries_before + 1 {
            return Err("the served grant did not write one entry".to_owned());
        }
        Ok(())
    })
}

/// A floor that blocks delays only its own caller: another peer's decision completes while the
/// first is inside the floor, because the floor is asked with no act lock held.
pub(crate) fn a_floor_that_blocks_holds_up_only_its_own_caller() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let main = sim.machine().map_err(io_error)?;
        let first = sim.machine().map_err(io_error)?;
        let second = sim.machine().map_err(io_error)?;
        for peer in [&first, &second] {
            for (machine, other) in [(&main, peer), (peer, &main)] {
                machine
                    .records()
                    .record_pairing(other.identity.public_key(), NOW)
                    .map_err(|error| error.to_string())?;
            }
        }
        let rights = Arc::new(main.rights()?);
        let admin = label("admin")?;
        rights
            .bind(&first.fingerprint(), main_binding(&admin)?)
            .map_err(|error| error.to_string())?;
        rights
            .bind(&second.fingerprint(), main_binding(&admin)?)
            .map_err(|error| error.to_string())?;
        let first_pair = pair(&first, &admin);
        let second_pair = pair(&second, &admin);
        // The floor holds the first pair inside it until the case lets it go.
        let blocked = first_pair.clone();
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let finished = Arc::new(Barrier::new(2));
        let (floor_entered, floor_release) = (Arc::clone(&entered), Arc::clone(&release));
        let floor = Arc::new(move |pair: &Pair, _: Capability| -> Option<String> {
            if *pair == blocked {
                floor_entered.wait();
                floor_release.wait();
            }
            None
        });
        let outcome = Arc::new(Mutex::new(None));
        let blocked_question = Question {
            speaker: Speaker::Authenticated(first.fingerprint()),
            pair: first_pair,
            capability: Capability::WRITE,
        };
        let worker = {
            let rights = Arc::clone(&rights);
            let floor = Arc::clone(&floor);
            let outcome = Arc::clone(&outcome);
            let finished = Arc::clone(&finished);
            std::thread::spawn(move || {
                let decision = rights::decide(&rights, &blocked_question, &*floor, NOW)
                    .map(|decision| decision.allowed().is_some())
                    .map_err(|error| error.to_string());
                *outcome.lock().expect("the case's outcome is not poisoned") = Some(decision);
                finished.wait();
            })
        };
        // The first decision is inside the floor now, and holds nothing the second one needs.
        entered.wait();
        let second_decision = rights::decide(
            &rights,
            &Question {
                speaker: Speaker::Authenticated(second.fingerprint()),
                pair: second_pair,
                capability: Capability::WRITE,
            },
            &*floor,
            NOW,
        )
        .map_err(|error| error.to_string())?;
        if second_decision.allowed().is_none() {
            return Err(format!(
                "another peer's decision was refused while the floor was blocked: {second_decision:?}"
            ));
        }
        release.wait();
        finished.wait();
        worker
            .join()
            .map_err(|_| "the blocked decision's thread panicked".to_owned())?;
        let blocked_outcome = outcome
            .lock()
            .expect("the case's outcome is not poisoned")
            .take();
        match blocked_outcome {
            Some(Ok(true)) => Ok(()),
            other => Err(format!(
                "the decision that was blocked inside the floor answered {other:?}"
            )),
        }
    })
}

/// A floor that panics is answered as a refusal no person can help, and the layer survives it:
/// the next decision on the same layer works, and the act lock was never poisoned.
pub(crate) fn a_floor_that_panics_is_a_refusal_and_the_layer_survives() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let guest = label("guest")?;
        let (main, laptop) = paired_to(&sim, &guest)?;
        let rights = main.rights()?;
        let armed = AtomicBool::new(true);
        let floor = move |_: &Pair, _: Capability| -> Option<String> {
            if armed.swap(false, Ordering::SeqCst) {
                panic!("the case's floor was told to panic");
            }
            None
        };
        let refusal = refused(
            rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WRITE),
                &floor,
                NOW,
            )
            .map_err(|error| error.to_string())?,
        )?;
        if refusal != Refusal::FloorBroken {
            return Err(format!(
                "a floor that panicked refused as {refusal}, not as broken"
            ));
        }
        if refusal_step(&refusal) != Step::Floor {
            return Err(format!(
                "a broken floor refused at step `{}`",
                refusal_step(&refusal)
            ));
        }
        if refusal.person_can_help() {
            return Err("a broken floor's refusal is reported as one a person can help".to_owned());
        }
        if !acts(&rights)?.iter().any(|entry| {
            matches!(
                &entry.act,
                Act::Refused {
                    refusal: Refusal::FloorBroken,
                    ..
                }
            )
        }) {
            return Err("the broken floor's refusal is not in the log".to_owned());
        }
        // The same layer answers the next decision: the lock the floor was asked without is
        // not poisoned, and the pair's right still stands.
        let decision = rights::decide(
            &rights,
            &question(&laptop, &guest, Capability::WRITE),
            &floor,
            NOW,
        )
        .map_err(|error| format!("the layer did not survive the panic: {error}"))?;
        if decision.allowed().is_none() {
            return Err(format!(
                "the decision after a broken floor was refused: {decision:?}"
            ));
        }
        Ok(())
    })
}

/// A withdrawal, a rebind or a record that vanishes while the floor is being asked wins over
/// the floor's answer: the record is read again before the answer is used.
pub(crate) fn a_change_while_the_floor_is_asked_wins() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let guest = label("guest")?;
        let (main, laptop) = paired_to(&sim, &guest)?;
        let rights = Arc::new(main.rights()?);
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        // A person's withdrawal lands while the floor is asked.
        let withdrawing = {
            let rights = Arc::clone(&rights);
            let pair = pair.clone();
            let egor = egor.clone();
            move |_: &Pair, _: Capability| -> Option<String> {
                rights
                    .withdraw(&pair, Capability::WRITE, egor.clone())
                    .map(drop)
                    .ok();
                None
            }
        };
        let refusal = refused(
            rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WRITE),
                &withdrawing,
                NOW,
            )
            .map_err(|error| error.to_string())?,
        )?;
        match refusal {
            Refusal::RightWithdrawn { at } if at == NOW => {}
            other => {
                return Err(format!(
                    "a withdrawal that landed inside the floor was answered {other}"
                ));
            }
        }
        // The right comes back, and a rebind lands while the floor is asked.
        rights
            .grant(
                &pair,
                Capability::WRITE,
                Authority::Person(egor.clone()),
                None,
            )
            .map_err(|error| error.to_string())?;
        let other_assistant = label("other")?;
        let rebinding = {
            let rights = Arc::clone(&rights);
            let peer = laptop.fingerprint();
            let binding = main_binding(&other_assistant)?;
            move |_: &Pair, _: Capability| -> Option<String> {
                rights.bind(&peer, binding.clone()).map(drop).ok();
                None
            }
        };
        let refusal = refused(
            rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WRITE),
                &rebinding,
                NOW,
            )
            .map_err(|error| error.to_string())?,
        )?;
        if refusal
            != (Refusal::NoRight {
                capability: Capability::WRITE,
            })
        {
            return Err(format!(
                "a rebind that landed inside the floor was answered {refusal}"
            ));
        }
        // The record is put back, the right granted again, and the record vanishes while the
        // floor is asked.
        rights
            .bind(&laptop.fingerprint(), main_binding(&guest)?)
            .map_err(|error| error.to_string())?;
        rights
            .grant(&pair, Capability::WRITE, Authority::Person(egor), None)
            .map_err(|error| error.to_string())?;
        let root = main.root.clone();
        let vanishing = {
            let peer = laptop.fingerprint();
            move |_: &Pair, _: Capability| -> Option<String> {
                root.remove_record(&peer).ok();
                None
            }
        };
        let refusal = refused(
            rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WRITE),
                &vanishing,
                NOW,
            )
            .map_err(|error| error.to_string())?,
        )?;
        if refusal
            != (Refusal::NoRight {
                capability: Capability::WRITE,
            })
        {
            return Err(format!(
                "a record that vanished inside the floor was answered {refusal}"
            ));
        }
        Ok(())
    })
}

/// An unbound pair's default is filed under the peer, not the assistant: a far side that
/// renames its assistant earns no fresh "write to me", and a withdrawal stands.
pub(crate) fn a_renamed_claim_earns_no_fresh_default() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let admin = label("admin")?;
        let other = label("other")?;
        let store = laptop.records();
        let peer = main.fingerprint();
        store
            .record_claim(
                &peer,
                &main_binding(&admin)?
                    .fact()
                    .encode()
                    .map_err(|error| error.to_string())?,
            )
            .map_err(|error| error.to_string())?;
        // The layer stamps each act with its own clock, so the case moves that clock where an act
        // is meant to be later.
        let moment = crate::messages::layer_moment(laptop.clock.clone());
        let rights = mahbot_peers::internals::peer::rights::new(
            laptop.records(),
            laptop.audit()?,
            Arc::clone(&moment) as Arc<dyn mahbot_peers::peer::Moment>,
        );
        let admin_pair = pair(&main, &admin);
        let issued = rights::on_acquaintance(&rights, &admin_pair, NOW)
            .map_err(|error| error.to_string())?
            .ok_or("the unbound pair's default was not issued")?;
        if issued.capability() != Capability::WRITE {
            return Err(format!(
                "the unbound pair's default issued `{}`",
                issued.capability()
            ));
        }
        let at = NOW.plus(Duration::from_secs(1));
        moment.shift(Duration::from_secs(1));
        rights
            .withdraw(&admin_pair, Capability::WRITE, person("egor")?)
            .map_err(|error| error.to_string())?;
        // The far side renames its assistant: a newer claim naming another assistant.
        store
            .record_claim(
                &peer,
                &main_binding(&other)?
                    .fact()
                    .encode()
                    .map_err(|error| error.to_string())?,
            )
            .map_err(|error| error.to_string())?;
        let other_pair = pair(&main, &other);
        if rights::on_acquaintance(&rights, &other_pair, NOW.plus(Duration::from_secs(2)))
            .map_err(|error| error.to_string())?
            .is_some()
        {
            return Err("a renamed claim earned a fresh default".to_owned());
        }
        let rows = rights_on_file(&rights, &admin_pair)?;
        if rows.len() != 1 || rows[0].withdrawn_at() != Some(at) {
            return Err(format!(
                "the withdrawn default is {rows:?}, not one row withdrawn at {at}"
            ));
        }
        if !rights_on_file(&rights, &other_pair)?.is_empty() {
            return Err("the renamed pair holds a right it was never granted".to_owned());
        }
        // The marker is the peer's, whatever assistant the claim names.
        let record = store.get(&peer).ok_or("the claim left no record")?;
        if record.default_spent(&other_pair).is_none() {
            return Err("the default's marker is not filed under the peer".to_owned());
        }
        Ok(())
    })
}

/// An unbound pair bound later gets the bound pair's default once: the per-peer marker neither
/// blocks it nor grants a second row on top of it.
pub(crate) fn an_unbound_pair_bound_later_gets_its_default_once() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let admin = label("admin")?;
        let store = laptop.records();
        let peer = main.fingerprint();
        store
            .record_claim(
                &peer,
                &main_binding(&guest)?
                    .fact()
                    .encode()
                    .map_err(|error| error.to_string())?,
            )
            .map_err(|error| error.to_string())?;
        let rights = laptop.rights()?;
        let guest_pair = pair(&main, &guest);
        rights::on_acquaintance(&rights, &guest_pair, NOW)
            .map_err(|error| error.to_string())?
            .ok_or("the unbound pair's default was not issued")?;
        // The machine binds the peer to another assistant: a new pair, whose default is issued
        // even though the per-peer marker is spent.
        let issued = rights
            .bind(&peer, main_binding(&admin)?)
            .map_err(|error| error.to_string())?
            .ok_or("the bound pair's default was not issued")?;
        if issued.capability() != Capability::WRITE || issued.issuer() != &Issuer::Default {
            return Err(format!(
                "the bound pair's default issued `{}` by `{}`",
                issued.capability(),
                issued.issuer()
            ));
        }
        let admin_pair = pair(&main, &admin);
        let rows = rights_on_file(&rights, &admin_pair)?;
        if rows.len() != 1 {
            return Err(format!(
                "the bound pair's default left {} rows, not one",
                rows.len()
            ));
        }
        // The marker under the bound pair is what stops a second act; the per-peer marker does
        // not add anything.
        if rights::on_acquaintance(&rights, &admin_pair, NOW.plus(Duration::from_secs(2)))
            .map_err(|error| error.to_string())?
            .is_some()
        {
            return Err("the bound pair's default acted twice".to_owned());
        }
        if rights_on_file(&rights, &admin_pair)?.len() != 1 {
            return Err("a second acquaintance added a row to the bound pair".to_owned());
        }
        // The unbound pair's row is untouched: the bound default neither replaced nor merged it.
        if rights_on_file(&rights, &guest_pair)?.len() != 1 {
            return Err("binding the peer changed the unbound pair's row".to_owned());
        }
        Ok(())
    })
}

/// A write attributed to a peer is refused before it changes anything and written
/// down: a peer asking for a right is a fact worth keeping.
pub(crate) fn a_peer_attributed_write_is_refused_and_recorded() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let other = sim.machine().map_err(io_error)?;
        let guest = label("guest")?;
        let rights = main.rights()?;
        let pair = pair(&laptop, &guest);
        match rights.grant(
            &pair,
            Capability::WORK,
            Authority::Peer(other.fingerprint()),
            None,
        ) {
            Err(RightsError::Write(WriteRefusal::RemoteAuthority { peer }))
                if peer == other.fingerprint() => {}
            Err(error) => return Err(format!("the peer's write was refused as `{error}`")),
            Ok(_) => return Err("a peer's word created a right".to_owned()),
        }
        if rights_on_file(&rights, &pair)?
            .iter()
            .any(|right| right.capability() == Capability::WORK)
        {
            return Err("a peer's word left a `work on me` right on file".to_owned());
        }
        let entries = acts(&rights)?;
        let last = entries.last().ok_or("the refused write left no entry")?;
        match &last.act {
            Act::WriteRefused {
                reason: WriteRefusal::RemoteAuthority { peer },
                capability,
                ..
            } if *peer == other.fingerprint() && *capability == Capability::WORK => {}
            other_act => {
                return Err(format!(
                    "the log's last entry is {other_act:?}, not the refused write"
                ));
            }
        }
        Ok(())
    })
}

/// Trust is checked before any right: an unknown machine and a withdrawn one are both
/// refused at the authenticate step.
pub(crate) fn an_untrusted_machine_is_refused_before_any_right() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let stranger = sim.machine().map_err(io_error)?;
        let guest = label("guest")?;
        let rights = main.rights()?;
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&stranger, &guest, Capability::WORK),
                &NoFloor,
                NOW,
            )
            .map_err(|error| error.to_string())?,
        )?;
        if refusal != Refusal::NotPaired {
            return Err(format!("a machine with no record refused as {refusal}"));
        }
        if refusal_step(&refusal) != Step::Authenticate {
            return Err(format!(
                "an unknown machine refused at step `{}`",
                refusal_step(&refusal)
            ));
        }
        rights
            .withdraw_trust(&laptop.fingerprint(), person("egor")?)
            .map_err(|error| error.to_string())?;
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WORK),
                &NoFloor,
                NOW,
            )
            .map_err(|error| error.to_string())?,
        )?;
        if refusal != Refusal::TrustWithdrawn {
            return Err(format!(
                "a machine whose trust was withdrawn refused as {refusal}"
            ));
        }
        if refusal_step(&refusal) != Step::Authenticate {
            return Err(format!(
                "a machine whose trust was withdrawn refused at step `{}`",
                refusal_step(&refusal)
            ));
        }
        let record = main
            .records()
            .get(&laptop.fingerprint())
            .ok_or("the paired machine's record vanished")?;
        if !record.is_withdrawn() {
            return Err("the untrusted pair's record is not withdrawn".to_owned());
        }
        Ok(())
    })
}

/// A question with no handshake behind it, or one whose key is not the pair's machine,
/// is refused at the authenticate step.
pub(crate) fn an_unauthenticated_question_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let stranger = sim.machine().map_err(io_error)?;
        let guest = label("guest")?;
        let rights = main.rights()?;
        let pair = pair(&laptop, &guest);
        let nobody = Question {
            speaker: Speaker::Unauthenticated,
            pair: pair.clone(),
            capability: Capability::WORK,
        };
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(&rights, &nobody, &NoFloor, NOW)
                .map_err(|error| error.to_string())?,
        )?;
        if refusal != Refusal::NotAuthenticated {
            return Err(format!("a question with no speaker refused as {refusal}"));
        }
        if refusal_step(&refusal) != Step::Authenticate {
            return Err(format!(
                "a question with no speaker refused at step `{}`",
                refusal_step(&refusal)
            ));
        }
        let impostor = Question {
            speaker: Speaker::Authenticated(stranger.fingerprint()),
            pair,
            capability: Capability::WORK,
        };
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(&rights, &impostor, &NoFloor, NOW)
                .map_err(|error| error.to_string())?,
        )?;
        if refusal != Refusal::NotAuthenticated {
            return Err(format!(
                "a key that is not the pair's machine refused as {refusal}"
            ));
        }
        if refusal_step(&refusal) != Step::Authenticate {
            return Err(format!(
                "another machine's key refused at step `{}`",
                refusal_step(&refusal)
            ));
        }
        Ok(())
    })
}

/// Rights are durable: after both machines reopen their stores and logs from the
/// roots, each still allows the right it granted.
pub(crate) fn rights_survive_a_restart_of_both_machines() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let guest = label("guest")?;
        let (main, laptop) = paired_to(&sim, &guest)?;
        // The other side has decided its pair too, or its own record names none.
        laptop
            .rights()?
            .bind(
                &main.fingerprint(),
                binding("laptop-account", "laptop-instance", &guest)?,
            )
            .map_err(|error| error.to_string())?;
        let egor = person("egor")?;
        let pair_main = pair(&laptop, &guest);
        let pair_laptop = pair(&main, &guest);
        {
            let rights = main.rights()?;
            mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &pair_main, NOW)
                .map_err(|error| error.to_string())?;
            rights
                .grant(
                    &pair_main,
                    Capability::WORK,
                    Authority::Person(egor.clone()),
                    None,
                )
                .map_err(|error| error.to_string())?;
        }
        {
            let rights = laptop.rights()?;
            mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &pair_laptop, NOW)
                .map_err(|error| error.to_string())?;
            rights
                .grant(
                    &pair_laptop,
                    Capability::WORK,
                    Authority::Person(egor),
                    None,
                )
                .map_err(|error| error.to_string())?;
        }
        // Only the files are left: both stores are reopened from the roots.
        let reopened_main = mahbot_peers::internals::peer::rights::new(
            main.reopen_records()?,
            main.audit()?,
            crate::messages::layer_moment(main.clock.clone()),
        );
        let reopened_laptop = mahbot_peers::internals::peer::rights::new(
            laptop.reopen_records()?,
            laptop.audit()?,
            crate::messages::layer_moment(laptop.clock.clone()),
        );
        let after = NOW.plus(Duration::from_secs(1));
        let main_answer = mahbot_peers::internals::peer::rights::decide(
            &reopened_main,
            &question(&laptop, &guest, Capability::WORK),
            &NoFloor,
            after,
        )
        .map_err(|error| error.to_string())?;
        if main_answer.allowed().is_none() {
            return Err(format!(
                "the reopened machine refused its own right: {main_answer:?}"
            ));
        }
        let laptop_answer = mahbot_peers::internals::peer::rights::decide(
            &reopened_laptop,
            &question(&main, &guest, Capability::WORK),
            &NoFloor,
            after,
        )
        .map_err(|error| error.to_string())?;
        if laptop_answer.allowed().is_none() {
            return Err(format!(
                "the other reopened machine refused its own right: {laptop_answer:?}"
            ));
        }
        Ok(())
    })
}

/// Withdrawing trust removes every right and the default's marker, refuses the next
/// question, and records how many rows went.
pub(crate) fn withdrawing_trust_removes_the_rights() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let rights = main.rights()?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &pair, NOW)
            .map_err(|error| error.to_string())?;
        rights
            .grant(
                &pair,
                Capability::WORK,
                Authority::Person(egor.clone()),
                None,
            )
            .map_err(|error| error.to_string())?;
        let removed = rights
            .withdraw_trust(&laptop.fingerprint(), egor.clone())
            .map_err(|error| error.to_string())?;
        if removed != 2 {
            return Err(format!(
                "the withdrawal removed {removed} rights, not the two on file"
            ));
        }
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WORK),
                &NoFloor,
                NOW,
            )
            .map_err(|error| error.to_string())?,
        )?;
        if refusal != Refusal::TrustWithdrawn {
            return Err(format!("the withdrawn machine refused as {refusal}"));
        }
        let record = main
            .records()
            .get(&laptop.fingerprint())
            .ok_or("the withdrawn machine's record vanished")?;
        if !record.is_withdrawn() {
            return Err("the record does not say the trust was withdrawn".to_owned());
        }
        if !record.rights().is_empty() {
            return Err(format!(
                "the withdrawal left {} rights on file",
                record.rights().len()
            ));
        }
        if record.default_spent(&pair).is_some() {
            return Err("the withdrawal left the default's marker behind".to_owned());
        }
        let entries = acts(&rights)?;
        holds(
            &entries,
            NOW,
            "a trust withdrawal by egor",
            |act| matches!(act, Act::TrustWithdrawn { by, rights: 2, .. } if *by == egor),
        )?;
        Ok(())
    })
}

/// Returning a withdrawn machine reissues only the default; a person's earlier right
/// does not come back.
pub(crate) fn restoring_trust_reissues_only_the_default() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        // The layer stamps each act with its own clock, so the case moves that clock where an act
        // is meant to be later.
        let moment = crate::messages::layer_moment(main.clock.clone());
        let rights = mahbot_peers::internals::peer::rights::new(
            main.records(),
            main.audit()?,
            Arc::clone(&moment) as Arc<dyn mahbot_peers::peer::Moment>,
        );
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &pair, NOW)
            .map_err(|error| error.to_string())?;
        rights
            .grant(
                &pair,
                Capability::WORK,
                Authority::Person(egor.clone()),
                None,
            )
            .map_err(|error| error.to_string())?;
        rights
            .withdraw_trust(&laptop.fingerprint(), egor.clone())
            .map_err(|error| error.to_string())?;
        let at = NOW.plus(Duration::from_secs(1));
        moment.shift(Duration::from_secs(1));
        let returned = rights
            .restore_trust(&pair, egor.clone())
            .map_err(|error| error.to_string())?;
        let issued = default_right(&returned)?;
        if issued.capability() != Capability::WRITE || issued.issuer() != &Issuer::Default {
            return Err(format!(
                "the return reissued `{}` by `{}`, not `write to me` by the default",
                issued.capability(),
                issued.issuer()
            ));
        }
        let file = rights_on_file(&rights, &pair)?;
        if file.len() != 1 || file[0].capability() != Capability::WRITE {
            return Err(format!(
                "the return left {} rights, not only the default",
                file.len()
            ));
        }
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WORK),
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
                "the restored machine's old right refused as {refusal}, not for want of a right"
            ));
        }
        let entries = acts(&rights)?;
        holds(
            &entries,
            at,
            "a trust return by egor",
            |act| matches!(act, Act::TrustRestored { by, .. } if *by == egor),
        )?;
        holds(&entries, at, "the default's reissue", |act| {
            matches!(
                act,
                Act::Granted {
                    issuer: Issuer::Default,
                    ..
                }
            )
        })?;
        Ok(())
    })
}

/// A withdrawal takes the file grant with it, and the return does not give it back.
///
/// "Put files on me" is a person's grant like any other: withdrawing trust removes it with
/// every other right, and returning the machine reissues only the default `write to me`, so
/// file ingress has to be granted again by a person. The log says so: the withdrawal, the
/// return, the default's grant — and no grant of the file permission at or after the return.
/// A second return finds the trust already back and answers `NotWithdrawn`.
pub(crate) fn a_withdrawal_removes_the_file_grant_and_a_return_does_not_reissue_it()
-> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        // The layer stamps each act with its own clock, so the case moves that clock where an act
        // is meant to be later.
        let moment = crate::messages::layer_moment(main.clock.clone());
        let rights = mahbot_peers::internals::peer::rights::new(
            main.records(),
            main.audit()?,
            Arc::clone(&moment) as Arc<dyn mahbot_peers::peer::Moment>,
        );
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &pair, NOW)
            .map_err(|error| error.to_string())?;
        rights
            .grant(
                &pair,
                Capability::PUT_FILES,
                Authority::Person(egor.clone()),
                None,
            )
            .map_err(|error| error.to_string())?;
        let granted = rights_on_file(&rights, &pair)?;
        if granted.len() != 2
            || !granted
                .iter()
                .any(|right| right.capability() == Capability::PUT_FILES)
        {
            return Err(format!(
                "the pair holds {} rights after the file grant, not the default and the file \
                 permission",
                granted.len()
            ));
        }
        let removed = rights
            .withdraw_trust(&laptop.fingerprint(), egor.clone())
            .map_err(|error| error.to_string())?;
        if removed != 2 {
            return Err(format!(
                "the withdrawal removed {removed} rights, not the two on file"
            ));
        }
        let at = NOW.plus(Duration::from_secs(1));
        moment.shift(Duration::from_secs(1));
        let returned = rights
            .restore_trust(&pair, egor.clone())
            .map_err(|error| error.to_string())?;
        let issued = default_right(&returned)?;
        if issued.capability() != Capability::WRITE || issued.issuer() != &Issuer::Default {
            return Err(format!(
                "the return reissued `{}` by `{}`, not `write to me` by the default",
                issued.capability(),
                issued.issuer()
            ));
        }
        let file = rights_on_file(&rights, &pair)?;
        if file.len() != 1 || file[0].capability() != Capability::WRITE {
            return Err(format!(
                "the return left {} rights, not only the default",
                file.len()
            ));
        }
        if file
            .iter()
            .any(|right| right.capability() == Capability::PUT_FILES)
        {
            return Err("the return gave the file permission back".to_owned());
        }
        // A second return has nothing to do: the trust is back and the default is not owed.
        match rights.restore_trust(&pair, egor.clone()) {
            Err(RightsError::NotWithdrawn { peer }) if peer == laptop.fingerprint() => {}
            other => {
                return Err(format!(
                    "a second return answered `{other:?}`, not that the trust was not withdrawn"
                ));
            }
        }
        let entries = acts(&rights)?;
        holds(
            &entries,
            NOW,
            "a trust withdrawal by egor",
            |act| matches!(act, Act::TrustWithdrawn { by, .. } if *by == egor),
        )?;
        holds(
            &entries,
            at,
            "a trust return by egor",
            |act| matches!(act, Act::TrustRestored { by, .. } if *by == egor),
        )?;
        holds(&entries, at, "the default's grant", |act| {
            matches!(
                act,
                Act::Granted { capability, issuer, kind, .. }
                    if *capability == Capability::WRITE
                        && *issuer == Issuer::Default
                        && *kind == GrantKind::Created
            )
        })?;
        if entries.iter().any(|entry| {
            entry.at >= at
                && matches!(
                    &entry.act,
                    Act::Granted { capability, .. } if *capability == Capability::PUT_FILES
                )
        }) {
            return Err("the log holds a grant of the file permission after the return".to_owned());
        }
        Ok(())
    })
}

/// A machine moved to another assistant starts from the new pair's default and
/// inherits nothing; the pair it left keeps the right a person granted.
pub(crate) fn a_moved_machine_starts_from_the_new_pairs_default() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let alpha = label("alpha")?;
        let beta = label("beta")?;
        let rights = main.rights()?;
        let egor = person("egor")?;
        let pair_alpha = pair(&laptop, &alpha);
        let pair_beta = pair(&laptop, &beta);
        rights
            .bind(&laptop.fingerprint(), main_binding(&alpha)?)
            .map_err(|error| error.to_string())?
            .ok_or("the first binding did not issue the default")?;
        rights
            .grant(&pair_alpha, Capability::WORK, Authority::Person(egor), None)
            .map_err(|error| error.to_string())?;
        let at = NOW.plus(Duration::from_secs(1));
        let issued = rights
            .bind(&laptop.fingerprint(), main_binding(&beta)?)
            .map_err(|error| error.to_string())?
            .ok_or("the new binding did not issue the default")?;
        if issued.capability() != Capability::WRITE {
            return Err(format!(
                "the new pair started with `{}`, not `write to me`",
                issued.capability()
            ));
        }
        let file = rights_on_file(&rights, &pair_beta)?;
        if file.len() != 1 || file[0].capability() != Capability::WRITE {
            return Err(format!(
                "the new pair holds {} rights, not only the default",
                file.len()
            ));
        }
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &beta, Capability::WORK),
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
            return Err(format!("the new pair inherited `work on me`: {refusal}"));
        }
        let work = only_right(&rights, &pair_alpha, Capability::WORK)?;
        if mahbot_peers::internals::peer::rights::right_standing(&work, at) != Standing::Live {
            return Err(format!(
                "the old pair's `work on me` is {:?}",
                mahbot_peers::internals::peer::rights::right_standing(&work, at)
            ));
        }
        Ok(())
    })
}

/// A person's clearing of a closed pair's attempt lock reopens it and is recorded with
/// the person and the moment.
pub(crate) fn clearing_the_attempt_lock_is_recorded() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let store = main.records();
        for _ in 0..3 {
            store
                .record_failure(&laptop.fingerprint())
                .map_err(|error| error.to_string())?;
        }
        if !store.is_closed(&laptop.fingerprint()) {
            return Err("three failures did not close the pair".to_owned());
        }
        let rights = main.rights()?;
        let egor = person("egor")?;
        rights
            .clear_attempt_lock(&laptop.fingerprint(), egor.clone())
            .map_err(|error| error.to_string())?;
        if store.is_closed(&laptop.fingerprint()) {
            return Err("the clearing left the pair closed".to_owned());
        }
        let entries = acts(&rights)?;
        holds(
            &entries,
            NOW,
            "an attempt-lock clearing by egor",
            |act| matches!(act, Act::AttemptLockCleared { by, .. } if *by == egor),
        )?;
        Ok(())
    })
}

/// A half-written last entry is a torn tail, not corruption: opening the log keeps the
/// complete entries and cuts the file back to the last one.
pub(crate) fn the_audit_discards_a_torn_tail() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let guest = label("guest")?;
        machine
            .records()
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        mahbot_peers::internals::peer::rights::on_acquaintance(
            &machine.rights()?,
            &pair(&peer, &guest),
            NOW,
        )
        .map_err(|error| error.to_string())?;
        let storage = machine.storage();
        let log = machine.audit()?;
        if log.entries().map_err(|error| error.to_string())?.len() != 1 {
            return Err("the one act did not leave one entry".to_owned());
        }
        let whole = storage.read_audit().map_err(io_error)?;
        // A write that stopped after the length and three bytes of the body.
        let mut torn = whole.clone();
        torn.extend_from_slice(&40u32.to_be_bytes());
        torn.extend_from_slice(&[0x01, 0x02, 0x03]);
        storage.write_audit(&torn).map_err(io_error)?;
        let reopened = machine.audit()?;
        let entries = reopened.entries().map_err(|error| error.to_string())?;
        if entries.len() != 1 {
            return Err(format!(
                "the reopened log holds {} entries, not the one real entry",
                entries.len()
            ));
        }
        let repaired = storage.read_audit().map_err(io_error)?;
        if repaired.len() >= torn.len() {
            return Err(format!(
                "the torn tail was kept: {} bytes, not fewer than {}",
                repaired.len(),
                torn.len()
            ));
        }
        if repaired != whole {
            return Err("the repair did not cut back to the last complete entry".to_owned());
        }
        Ok(())
    })
}

/// A log another account can read is refused as insecure, and the refusal names it.
#[cfg(unix)]
pub(crate) fn the_audit_is_private_to_the_account() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let log = machine.audit()?;
        // The mode is the rule on unix, so the case changes it; everything else goes
        // through the machine's own storage handle.
        std::fs::set_permissions(log.path(), std::fs::Permissions::from_mode(0o644))
            .map_err(io_error)?;
        let error = match machine.storage().audit() {
            Ok(_) => return Err("a log another account can read was opened".to_owned()),
            Err(error) => error,
        };
        match &error {
            AuditError::Insecure { path, .. } if path.as_path() == log.path() => {}
            other => {
                return Err(format!("the open refused as `{other}`, not as insecure"));
            }
        }
        if !error
            .to_string()
            .contains(&log.path().display().to_string())
        {
            return Err(format!("the refusal does not name the file: {error}"));
        }
        Ok(())
    })
}

/// Each refusal belongs to exactly one step, and no two reasons are the same answer.
pub(crate) fn every_refusal_names_its_own_step() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let guest = label("guest")?;
        let (main, laptop) = paired_to(&sim, &guest)?;
        let stranger = sim.machine().map_err(io_error)?;
        let guest = label("guest")?;
        let rights = main.rights()?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        let mut refusals = Vec::new();
        // Not authenticated: no completed handshake stands behind the question.
        refusals.push(refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &Question {
                    speaker: Speaker::Unauthenticated,
                    pair: pair.clone(),
                    capability: Capability::WORK,
                },
                &NoFloor,
                NOW,
            )
            .map_err(|error| error.to_string())?,
        )?);
        // Not paired: the store holds no record for the machine.
        refusals.push(refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&stranger, &guest, Capability::WORK),
                &NoFloor,
                NOW,
            )
            .map_err(|error| error.to_string())?,
        )?);
        // No right: a capability the pair never held.
        refusals.push(refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::SEE_SCREEN),
                &NoFloor,
                NOW,
            )
            .map_err(|error| error.to_string())?,
        )?);
        // Withdrawn.
        rights
            .grant(
                &pair,
                Capability::TAKE_FILES,
                Authority::Person(egor.clone()),
                None,
            )
            .map_err(|error| error.to_string())?;
        rights
            .withdraw(&pair, Capability::TAKE_FILES, egor.clone())
            .map_err(|error| error.to_string())?;
        refusals.push(refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::TAKE_FILES),
                &NoFloor,
                NOW.plus(Duration::from_secs(2)),
            )
            .map_err(|error| error.to_string())?,
        )?);
        // Ended.
        rights
            .grant(
                &pair,
                Capability::WORK,
                Authority::Person(egor.clone()),
                Some(Duration::from_secs(10)),
            )
            .map_err(|error| error.to_string())?;
        refusals.push(refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WORK),
                &NoFloor,
                NOW.plus(Duration::from_secs(14)),
            )
            .map_err(|error| error.to_string())?,
        )?);
        // The host's floor, over a right that exists.
        rights
            .grant(&pair, Capability::WRITE, Authority::Person(egor), None)
            .map_err(|error| error.to_string())?;
        let floor = |_: &Pair, capability: Capability| {
            (capability == Capability::WRITE).then(|| "no writing today".to_owned())
        };
        refusals.push(refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WRITE),
                &floor,
                NOW.plus(Duration::from_secs(16)),
            )
            .map_err(|error| error.to_string())?,
        )?);
        let expected = [
            Step::Authenticate,
            Step::Authenticate,
            Step::Right,
            Step::Right,
            Step::Right,
            Step::Floor,
        ];
        if refusals.len() != expected.len() {
            return Err(format!(
                "the case produced {} refusals, not {}",
                refusals.len(),
                expected.len()
            ));
        }
        for (refusal, step) in refusals.iter().zip(expected) {
            if refusal_step(refusal) != step {
                return Err(format!(
                    "`{refusal}` reports step `{}`, not `{step}`",
                    refusal_step(refusal)
                ));
            }
        }
        for (index, refusal) in refusals.iter().enumerate() {
            for other in &refusals[index + 1..] {
                if refusal == other {
                    return Err(format!("two refusals are equal: `{refusal}`"));
                }
            }
        }
        Ok(())
    })
}

/// One run's seven kinds of act are all in the log, each at the moment the layer stamped from
/// the machine's clock and with the acting person's name where a person acted.
pub(crate) fn the_audit_records_every_act() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        // The layer stamps each act with its own clock, so the case moves that clock to the
        // moment each act is meant to be recorded at.
        let moment = crate::messages::layer_moment(main.clock.clone());
        let rights = mahbot_peers::internals::peer::rights::new(
            main.records(),
            main.audit()?,
            Arc::clone(&moment) as Arc<dyn mahbot_peers::peer::Moment>,
        );
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        let granted = NOW;
        let refused_at = NOW.plus(Duration::from_secs(1));
        let ended_at = NOW.plus(Duration::from_secs(13));
        let withdrawn_at = NOW.plus(Duration::from_secs(15));
        let trust_gone = NOW.plus(Duration::from_secs(16));
        let returned_at = NOW.plus(Duration::from_secs(17));
        let cleared_at = NOW.plus(Duration::from_secs(18));
        rights
            .grant(
                &pair,
                Capability::WORK,
                Authority::Person(egor.clone()),
                None,
            )
            .map_err(|error| error.to_string())?;
        mahbot_peers::internals::peer::rights::decide(
            &rights,
            &question(&laptop, &guest, Capability::SEE_SCREEN),
            &NoFloor,
            refused_at,
        )
        .map_err(|error| error.to_string())?;
        // Two seconds after the first grant.
        moment.shift(Duration::from_secs(2));
        rights
            .grant(
                &pair,
                Capability::TAKE_FILES,
                Authority::Person(egor.clone()),
                Some(Duration::from_secs(10)),
            )
            .map_err(|error| error.to_string())?;
        mahbot_peers::internals::peer::rights::decide(
            &rights,
            &question(&laptop, &guest, Capability::TAKE_FILES),
            &NoFloor,
            ended_at,
        )
        .map_err(|error| error.to_string())?;
        // Twelve seconds on, at the moment the screen right is seen at.
        moment.shift(Duration::from_secs(12));
        rights
            .grant(
                &pair,
                Capability::SEE_SCREEN,
                Authority::Person(egor.clone()),
                None,
            )
            .map_err(|error| error.to_string())?;
        moment.shift(Duration::from_secs(1));
        rights
            .withdraw(&pair, Capability::SEE_SCREEN, egor.clone())
            .map_err(|error| error.to_string())?;
        moment.shift(Duration::from_secs(1));
        rights
            .withdraw_trust(&laptop.fingerprint(), egor.clone())
            .map_err(|error| error.to_string())?;
        moment.shift(Duration::from_secs(1));
        rights
            .restore_trust(&pair, egor.clone())
            .map_err(|error| error.to_string())?;
        let store = main.records();
        for _ in 0..3 {
            store
                .record_failure(&laptop.fingerprint())
                .map_err(|error| error.to_string())?;
        }
        moment.shift(Duration::from_secs(1));
        rights
            .clear_attempt_lock(&laptop.fingerprint(), egor.clone())
            .map_err(|error| error.to_string())?;
        let entries = acts(&rights)?;
        holds(&entries, granted, "a grant by egor", |act| {
            matches!(act, Act::Granted { issuer: Issuer::Person(name), kind: GrantKind::Created, capability, .. }
                if *name == egor && *capability == Capability::WORK)
        })?;
        holds(&entries, refused_at, "a refusal", |act| {
            matches!(
                act,
                Act::Refused {
                    refusal: Refusal::NoRight {
                        capability: Capability::SEE_SCREEN
                    },
                    ..
                }
            )
        })?;
        holds(
            &entries,
            ended_at,
            "an ending",
            |act| matches!(act, Act::Ended { capability, .. } if *capability == Capability::TAKE_FILES),
        )?;
        holds(&entries, withdrawn_at, "a withdrawal by egor", |act| {
            matches!(act, Act::Withdrawn { by, capability, .. }
                if *by == egor && *capability == Capability::SEE_SCREEN)
        })?;
        holds(
            &entries,
            trust_gone,
            "a trust withdrawal by egor",
            |act| matches!(act, Act::TrustWithdrawn { by, .. } if *by == egor),
        )?;
        holds(
            &entries,
            returned_at,
            "a trust return by egor",
            |act| matches!(act, Act::TrustRestored { by, .. } if *by == egor),
        )?;
        holds(
            &entries,
            cleared_at,
            "an attempt-lock clearing by egor",
            |act| matches!(act, Act::AttemptLockCleared { by, .. } if *by == egor),
        )?;
        Ok(())
    })
}

/// The four untrusted reasons the authenticate step answers are kept apart in the log, and each
/// reads back as itself.
///
/// Three are written by the live decision that refused — no record, a closed pair, a withdrawn
/// trust. A row naming the fourth reads back as `Refusal::RecordUnusable` with no detail: the log
/// records the act, not the record's words.
pub(crate) fn the_authenticate_refusals_are_kept_apart() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let stranger = sim.machine().map_err(io_error)?;
        let guest = label("guest")?;
        let egor = person("egor")?;
        let rights = main.rights()?;
        let not_paired_at = NOW;
        refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&stranger, &guest, Capability::WORK),
                &NoFloor,
                not_paired_at,
            )
            .map_err(|error| error.to_string())?,
        )?;
        let closed_at = NOW.plus(Duration::from_secs(1));
        for _ in 0..3 {
            main.records()
                .record_failure(&laptop.fingerprint())
                .map_err(|error| error.to_string())?;
        }
        refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WORK),
                &NoFloor,
                closed_at,
            )
            .map_err(|error| error.to_string())?,
        )?;
        rights
            .clear_attempt_lock(&laptop.fingerprint(), egor.clone())
            .map_err(|error| error.to_string())?;
        rights
            .withdraw_trust(&laptop.fingerprint(), egor)
            .map_err(|error| error.to_string())?;
        let withdrawn_at = NOW.plus(Duration::from_secs(4));
        refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WORK),
                &NoFloor,
                withdrawn_at,
            )
            .map_err(|error| error.to_string())?,
        )?;
        let entries = acts(&rights)?;
        holds(&entries, not_paired_at, "a not-paired refusal", |act| {
            matches!(
                act,
                Act::Refused {
                    refusal: Refusal::NotPaired,
                    ..
                }
            )
        })?;
        holds(&entries, closed_at, "a closed refusal", |act| {
            matches!(
                act,
                Act::Refused {
                    refusal: Refusal::Closed,
                    ..
                }
            )
        })?;
        holds(&entries, withdrawn_at, "a withdrawn-trust refusal", |act| {
            matches!(
                act,
                Act::Refused {
                    refusal: Refusal::TrustWithdrawn,
                    ..
                }
            )
        })?;
        // A row the live decision cannot write: an unreadable record is answered to the peer and
        // never recorded, so the code is exercised here as a hand-edited log would carry it.
        let unreadable_at = NOW.plus(Duration::from_secs(5));
        let name = guest.as_str().as_bytes();
        let mut assistant = u16::try_from(name.len())
            .map_err(|_| "the assistant's label is too long".to_owned())?
            .to_be_bytes()
            .to_vec();
        assistant.extend_from_slice(name);
        let mut act = vec![2u8]; // a refusal
        for (tag, body) in [
            (0x01u8, laptop.fingerprint().as_bytes().to_vec()),
            (0x02, assistant),
            (0x03, vec![Capability::WORK.as_byte()]),
            (0x08, vec![1u8]), // the authenticate step
            (0x09, vec![5u8]), // the unreadable reason
        ] {
            act.extend(field(tag, &body));
        }
        let mut entry = field(0x01, &unreadable_at.unix_seconds().to_be_bytes());
        entry.extend(field(0x02, &act));
        let mut file = main.storage().read_audit().map_err(io_error)?;
        file.extend_from_slice(
            &u32::try_from(entry.len())
                .map_err(|_| "the entry is too long to frame".to_owned())?
                .to_be_bytes(),
        );
        file.extend_from_slice(&entry);
        main.storage().write_audit(&file).map_err(io_error)?;
        let entries = acts(&rights)?;
        holds(
            &entries,
            unreadable_at,
            "an unreadable refusal with no detail",
            |act| {
                matches!(
                    act,
                    Act::Refused {
                        refusal: Refusal::RecordUnusable { detail },
                        ..
                    } if detail.is_empty()
                )
            },
        )
    })
}

/// Write a right for capability `9` — a byte this build does not know — into `machine`'s
/// record for `peer`, and answer the field's bytes.
///
/// The shape is a newer build's: the assistant, no term, the default issuer, no withdrawal,
/// and an ending with no term. The field is appended to the record as a newer build would have
/// written it, because nothing in this build can produce it: a capability this build does not
/// know is a field it does not read, and the whole record is refused.
fn craft_unknown_capability(
    machine: &Machine,
    peer: &PeerId,
    assistant: &Label,
) -> Result<Vec<u8>, String> {
    let name = assistant.as_str().as_bytes();
    let mut body = vec![9u8];
    body.extend_from_slice(
        &u16::try_from(name.len())
            .map_err(|_| "the assistant's label is too long".to_owned())?
            .to_be_bytes(),
    );
    body.extend_from_slice(name);
    body.extend_from_slice(&[0, 1, 0, 1]); // no term, the default issuer, no withdrawal
    body.extend_from_slice(&NOW.unix_seconds().to_be_bytes()); // the ending

    let crafted = field(0x09, &body);
    let storage = machine.storage();
    let mut bytes = storage.read_record(peer).map_err(io_error)?;
    bytes.extend_from_slice(&crafted);
    storage.write_record(peer, &bytes).map_err(io_error)?;
    Ok(crafted)
}

/// A right for a capability this build does not know is refused as a malformed field naming that
/// capability, and the record is never rewritten.
///
/// A capability is part of the field's shape, so a byte this build does not know is a field it
/// does not read: there is no "kept untouched" for it, and no question is ever answered beside
/// one, because no store can be opened over the file.
pub(crate) fn a_right_for_an_unknown_capability_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let main = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let guest = label("guest")?;
        let store = main.records();
        store
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        let pair = pair(&peer, &guest);
        let rights = main.rights()?;
        mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &pair, NOW)
            .map_err(|error| error.to_string())?;
        // A newer build's right, which this build cannot write itself.
        let crafted = craft_unknown_capability(&main, &peer.fingerprint(), &guest)?;
        drop(rights);
        drop(store);

        let storage = main.storage();
        let path = mahbot_peers::peer::paths::record(main.root.path(), &peer.fingerprint());
        let planted = storage.read_record(&peer.fingerprint()).map_err(io_error)?;
        match main.root.records_typed() {
            Err(RecordError::Malformed {
                path: refused,
                reason: RecordMalformed::Field { tag: 0x09, detail },
            }) => {
                if !detail.contains("capability this build does not know") {
                    return Err(format!(
                        "the right for byte nine was refused as `{detail}`, not as a capability \
                         this build does not know"
                    ));
                }
                if refused != path {
                    return Err(format!(
                        "the right for byte nine was refused naming {}, not {}",
                        refused.display(),
                        path.display()
                    ));
                }
            }
            Err(error) => {
                return Err(format!(
                    "the right for byte nine was refused as `{error}`, not as its field"
                ));
            }
            Ok(_) => {
                return Err("a record holding the right for byte nine was read".to_owned());
            }
        }
        if storage.read_record(&peer.fingerprint()).map_err(io_error)? != planted {
            return Err("the refusal rewrote the record".to_owned());
        }
        if !planted
            .windows(crafted.len())
            .any(|window| window == crafted.as_slice())
        {
            return Err("the crafted field is not in the file it was written to".to_owned());
        }
        Ok(())
    })
}

/// A grant is written to the log before the record changes: a record write that fails
/// leaves the grant recorded and the right unwritten, which is the order a crash can
/// only break in the direction the design allows.
#[cfg(unix)]
pub(crate) fn the_audit_is_written_before_the_record_changes() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let rights = main.rights()?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        rights
            .grant(
                &pair,
                Capability::WORK,
                Authority::Person(egor.clone()),
                None,
            )
            .map_err(|error| error.to_string())?;
        // The record's directory is closed to writes, so the next grant's audit entry
        // lands and its record write cannot.
        main.storage()
            .set_records_dir_mode(0o555)
            .map_err(io_error)?;
        let refused = rights.grant(&pair, Capability::SEE_SCREEN, Authority::Person(egor), None);
        main.storage()
            .set_records_dir_mode(0o700)
            .map_err(io_error)?;
        match refused {
            Err(RightsError::Record(_)) => {}
            other => {
                return Err(format!(
                    "the grant against a closed record directory answered {other:?}"
                ));
            }
        }
        // The act is on file; the right it describes is not.
        let entries = acts(&rights)?;
        let last = entries.last().ok_or("the failed grant left no entry")?;
        match &last.act {
            Act::Granted {
                capability, kind, ..
            } if *capability == Capability::SEE_SCREEN && *kind == GrantKind::Created => {}
            other => {
                return Err(format!(
                    "the log's last entry is {other:?}, not the grant whose write failed"
                ));
            }
        }
        let file = rights_on_file(&rights, &pair)?;
        if file
            .iter()
            .any(|right| right.capability() == Capability::SEE_SCREEN)
        {
            return Err("the failed write left the right on file".to_owned());
        }
        if !file
            .iter()
            .any(|right| right.capability() == Capability::WORK)
        {
            return Err("the failed write disturbed the right that was already there".to_owned());
        }
        Ok(())
    })
}

/// A person's write takes the records' lock before it writes anything, so an act that cannot have
/// the lock is refused before either half of it is written: while another handle holds
/// `peers/lock`, a grant answers `Busy`, leaves no entry and leaves no right, and the same grant
/// lands once the lock is released.
///
/// The bound is what makes the answer rather than a hang: the write tries the lock a fixed number
/// of times and then answers, so this case ends. A write that waited without a bound would hold
/// this task — the only one that can drop the held lock — and the watchdog would be the failure.
pub(crate) fn a_person_write_that_cannot_have_the_lock_writes_nothing() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let rights = main.rights()?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        let before = acts(&rights)?.len();
        let held = main.storage().lock_record().map_err(io_error)?;
        let refused = rights.grant(
            &pair,
            Capability::WORK,
            Authority::Person(egor.clone()),
            None,
        );
        drop(held);
        match refused {
            Err(RightsError::Record(RecordError::Busy { .. })) => {}
            other => {
                return Err(format!(
                    "a grant under a held records lock answered {other:?}, not `Busy`"
                ));
            }
        }
        if acts(&rights)?.len() != before {
            return Err("a grant that could not have the lock left an entry".to_owned());
        }
        if rights_on_file(&rights, &pair)?
            .iter()
            .any(|right| right.capability() == Capability::WORK)
        {
            return Err("a grant that could not have the lock left the right on file".to_owned());
        }
        rights
            .grant(&pair, Capability::WORK, Authority::Person(egor), None)
            .map_err(|error| error.to_string())?;
        if !rights_on_file(&rights, &pair)?
            .iter()
            .any(|right| right.capability() == Capability::WORK)
        {
            return Err("the same grant did not land once the lock was released".to_owned());
        }
        Ok(())
    })
}

/// A machine moved to another assistant is that pair: a question naming the pair it
/// left is refused for want of a right, the refusal is recorded against that pair, and
/// the old row stays on file as a record of what it held.
pub(crate) fn a_question_for_a_pair_the_machine_left_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let alpha = label("alpha")?;
        let beta = label("beta")?;
        let rights = main.rights()?;
        let egor = person("egor")?;
        let pair_alpha = pair(&laptop, &alpha);
        rights
            .bind(&laptop.fingerprint(), main_binding(&alpha)?)
            .map_err(|error| error.to_string())?
            .ok_or("the first binding did not issue the default")?;
        rights
            .grant(&pair_alpha, Capability::WORK, Authority::Person(egor), None)
            .map_err(|error| error.to_string())?;
        let at = NOW.plus(Duration::from_secs(1));
        rights
            .bind(&laptop.fingerprint(), main_binding(&beta)?)
            .map_err(|error| error.to_string())?
            .ok_or("the new binding did not issue the default")?;
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &alpha, Capability::WORK),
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
                "the pair the machine left refused as {refusal}, not for want of a right"
            ));
        }
        let entries = acts(&rights)?;
        let last = entries.last().ok_or("the refusal left no entry")?;
        match &last.act {
            Act::Refused {
                pair,
                capability,
                refusal:
                    Refusal::NoRight {
                        capability: Capability::WORK,
                    },
            } if pair == &pair_alpha && *capability == Capability::WORK => {}
            other => {
                return Err(format!(
                    "the log's last entry is {other:?}, not the refused alpha `work on me`"
                ));
            }
        }
        let allowed = mahbot_peers::internals::peer::rights::decide(
            &rights,
            &question(&laptop, &beta, Capability::WRITE),
            &NoFloor,
            at,
        )
        .map_err(|error| error.to_string())?;
        if allowed.allowed().is_none() {
            return Err(format!(
                "the new pair's default did not allow `write to me`: {allowed:?}"
            ));
        }
        let work = only_right(&rights, &pair_alpha, Capability::WORK)?;
        if mahbot_peers::internals::peer::rights::right_standing(&work, at) != Standing::Live {
            return Err(format!(
                "the old pair's `work on me` is {:?}, not live",
                mahbot_peers::internals::peer::rights::right_standing(&work, at)
            ));
        }
        Ok(())
    })
}

/// Returning a withdrawn machine, and a new acquaintance, issue the default for the
/// pair its binding names, whatever pair the caller passed; the pair the caller passed
/// gets nothing.
pub(crate) fn restoring_trust_issues_the_default_for_the_binding_pair() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let alpha = label("alpha")?;
        let beta = label("beta")?;
        let rights = main.rights()?;
        let egor = person("egor")?;
        let pair_alpha = pair(&laptop, &alpha);
        let pair_beta = pair(&laptop, &beta);
        rights
            .bind(&laptop.fingerprint(), main_binding(&alpha)?)
            .map_err(|error| error.to_string())?
            .ok_or("the binding did not issue the default")?;
        rights
            .grant(
                &pair_alpha,
                Capability::WORK,
                Authority::Person(egor.clone()),
                None,
            )
            .map_err(|error| error.to_string())?;
        rights
            .withdraw_trust(&laptop.fingerprint(), egor.clone())
            .map_err(|error| error.to_string())?;
        let at = NOW.plus(Duration::from_secs(1));
        let returned = rights
            .restore_trust(&pair_beta, egor.clone())
            .map_err(|error| error.to_string())?;
        let issued = default_right(&returned)?;
        if issued.assistant() != &alpha {
            return Err(format!(
                "the returned default is for `{}`, not the binding's `{alpha}`",
                issued.assistant()
            ));
        }
        if issued.capability() != Capability::WRITE {
            return Err(format!(
                "the return reissued `{}`, not `write to me`",
                issued.capability()
            ));
        }
        if !rights_on_file(&rights, &pair_beta)?.is_empty() {
            return Err("the return wrote a right for the pair the caller passed".to_owned());
        }
        let file = rights_on_file(&rights, &pair_alpha)?;
        if file.len() != 1 || file[0].capability() != Capability::WRITE {
            return Err(format!(
                "the binding's pair holds {} rights, not only the default",
                file.len()
            ));
        }
        let entries = acts(&rights)?;
        if entries.len() < 2 {
            return Err("the return left fewer than two entries".to_owned());
        }
        let restored = &entries[entries.len() - 2];
        let granted = &entries[entries.len() - 1];
        match &restored.act {
            Act::TrustRestored { peer, by } if *peer == laptop.fingerprint() && *by == egor => {}
            other => {
                return Err(format!(
                    "the second-to-last entry is {other:?}, not the trust return"
                ));
            }
        }
        match &granted.act {
            Act::Granted {
                pair,
                capability,
                issuer,
                kind,
                ..
            } if pair == &pair_alpha
                && *capability == Capability::WRITE
                && *issuer == Issuer::Default
                && *kind == GrantKind::Created => {}
            other => {
                return Err(format!(
                    "the last entry is {other:?}, not the binding pair's default grant"
                ));
            }
        }
        // A new acquaintance names the binding's pair too: the caller's pair gets
        // nothing, and the bound pair's one default act is already spent.
        if mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &pair_beta, at)
            .map_err(|error| error.to_string())?
            .is_some()
        {
            return Err(
                "a new acquaintance issued a right for the pair the caller passed".to_owned(),
            );
        }
        if !rights_on_file(&rights, &pair_beta)?.is_empty() {
            return Err(
                "a new acquaintance wrote a right for the pair the caller passed".to_owned(),
            );
        }
        Ok(())
    })
}

/// When the default finds the pair already holds the capability a person granted, its
/// entry names that person and that person's term; the log never attributes the
/// person's right to the default, and the row on file is untouched.
pub(crate) fn the_defaults_already_held_entry_names_the_person() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let bound = label("bound")?;
        let rights = main.rights()?;
        let pair = pair(&laptop, &bound);
        let egor = person("egor")?;
        let term = Duration::from_secs(3600);
        let granted = rights
            .grant(
                &pair,
                Capability::WRITE,
                Authority::Person(egor.clone()),
                Some(term),
            )
            .map_err(|error| error.to_string())?;
        let expires_at = granted.expires_at();
        if expires_at != Some(NOW.plus(term)) {
            return Err(format!(
                "the person's grant expires at {expires_at:?}, not at {}",
                NOW.plus(term)
            ));
        }
        let at = NOW.plus(Duration::from_secs(1));
        let returned = mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &pair, at)
            .map_err(|error| error.to_string())?
            .ok_or("the default answered nothing for a pair that already held the right")?;
        if returned.issuer() != &Issuer::Person(egor.clone()) {
            return Err(format!(
                "the default's answer is issued by `{}`, not the person",
                returned.issuer()
            ));
        }
        if returned.expires_at() != expires_at {
            return Err(format!(
                "the default's answer expires at {:?}, not the person's {expires_at:?}",
                returned.expires_at()
            ));
        }
        let entries = acts(&rights)?;
        let last = entries.last().ok_or("the default left no entry")?;
        match &last.act {
            Act::Granted {
                capability,
                issuer,
                expires_at: entry_expiry,
                kind,
                ..
            } if *capability == Capability::WRITE
                && *issuer == Issuer::Person(egor.clone())
                && *entry_expiry == expires_at
                && *kind == GrantKind::AlreadyHeld => {}
            other => {
                return Err(format!(
                    "the log's last entry is {other:?}, not the person's right held already"
                ));
            }
        }
        let row = only_right(&rights, &pair, Capability::WRITE)?;
        if row.issuer() != &Issuer::Person(egor.clone()) || row.expires_at() != expires_at {
            return Err(format!(
                "the row on file is `{}` expiring {:?}, not the person's",
                row.issuer(),
                row.expires_at()
            ));
        }
        Ok(())
    })
}

/// The default's own acts are peer-driven: the grant it issues on acquaintance and the marker that
/// the pair already held the right make room in the peer-driven part and never touch the person's,
/// so a machine's history of acquaintances can never push out an act a person took.
pub(crate) fn the_defaults_acts_are_peer_driven() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, first) = paired_machines(&sim)?;
        small_log(&main)?;
        let rights = main.rights()?;
        let log = main.audit()?;
        let admin = label("admin")?;
        let egor = person("egor")?;
        let first_pair = pair(&first, &admin);
        // One peer-driven entry for the fill to repeat: the default's grant for the first pair.
        mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &first_pair, NOW)
            .map_err(|error| error.to_string())?
            .ok_or("the default issued nothing for a new pair")?;
        fill_log(&main, SMALL_LOG_BYTES)?;
        // A person's act has the person's part to itself: nothing gives way for it.
        rights
            .grant(
                &first_pair,
                Capability::WORK,
                Authority::Person(egor.clone()),
                None,
            )
            .map_err(|error| error.to_string())?;
        let after_person = log.removed().map_err(|error| error.to_string())?;
        if after_person != mahbot_peers::internals::peer::audit::Removed::default() {
            return Err(format!(
                "a person's act made room for itself in another part: {after_person:?}"
            ));
        }
        // A third pair, whose right a person writes first: the default records that pair as
        // already holding it rather than issuing one.
        let third = sim.machine().map_err(io_error)?;
        main.records()
            .record_pairing(third.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        let third_pair = pair(&third, &admin);
        rights
            .grant(
                &third_pair,
                Capability::WRITE,
                Authority::Person(egor.clone()),
                None,
            )
            .map_err(|error| error.to_string())?;
        // The default's grant for a second pair belongs to the peer-driven part, which is full:
        // the entry makes room there and the person's part is untouched.
        let second = sim.machine().map_err(io_error)?;
        main.records()
            .record_pairing(second.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        let second_pair = pair(&second, &admin);
        let at = NOW.plus(Duration::from_secs(1));
        mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &second_pair, at)
            .map_err(|error| error.to_string())?
            .ok_or("the default issued nothing for the second pair")?;
        let after_grant = log.removed().map_err(|error| error.to_string())?;
        if after_grant.peer == 0 || after_grant.person != 0 {
            return Err(format!(
                "the default's grant made room {after_grant:?}, not in the peer-driven part alone"
            ));
        }
        // The marker that the pair already held the right is peer-driven too.
        fill_log(&main, SMALL_LOG_BYTES)?;
        let returned = mahbot_peers::internals::peer::rights::on_acquaintance(
            &rights,
            &third_pair,
            at.plus(Duration::from_secs(1)),
        )
        .map_err(|error| error.to_string())?;
        if returned.is_none() {
            return Err(
                "the default answered nothing for a pair that already held the right".to_owned(),
            );
        }
        let after_marker = log.removed().map_err(|error| error.to_string())?;
        if after_marker.peer <= after_grant.peer || after_marker.person != 0 {
            return Err(format!(
                "the default's already-held marker made room {after_marker:?}, not in the \
                 peer-driven part alone"
            ));
        }
        // Every act a person took is still there after all of it.
        let entries = acts(&rights)?;
        let held = entries
            .iter()
            .filter(|entry| {
                // A person's act, not the default's marker naming that person as issuer.
                matches!(
                    &entry.act,
                    Act::Granted {
                        issuer: Issuer::Person(who),
                        kind: GrantKind::Created | GrantKind::Widened | GrantKind::Restored,
                        ..
                    } if *who == egor
                )
            })
            .count();
        if held != 2 {
            return Err(format!(
                "the default's own acts left {held} of the person's two grants in the log"
            ));
        }
        Ok(())
    })
}

/// The audit's privacy is checked on every append, on the descriptor it writes through:
/// a log another account can read refuses the next append, and the file's mode restored
/// lets the one after it land.
#[cfg(unix)]
pub(crate) fn the_audit_rechecks_privacy_on_every_append() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let egor = person("egor")?;
        machine
            .records()
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        let log = machine.audit()?;
        let moment = crate::messages::layer_moment(machine.clock.clone());
        let rights = mahbot_peers::internals::peer::rights::new(
            machine.records(),
            log.clone(),
            Arc::clone(&moment) as Arc<dyn mahbot_peers::peer::Moment>,
        );
        let admin = label("admin")?;
        let pair = pair(&peer, &admin);
        let grant =
            |capability| rights.grant(&pair, capability, Authority::Person(egor.clone()), None);
        grant(Capability::WORK).map_err(|error| error.to_string())?;
        std::fs::set_permissions(log.path(), std::fs::Permissions::from_mode(0o644))
            .map_err(io_error)?;
        moment.shift(Duration::from_secs(1));
        let error = match grant(Capability::TAKE_FILES) {
            Ok(_) => {
                return Err("an append to a log another account can read succeeded".to_owned());
            }
            Err(RightsError::Audit(error)) => error,
            Err(other) => {
                return Err(format!("the append refused as `{other}`, not by the log"));
            }
        };
        match &error {
            AuditError::Insecure { path, .. } if path.as_path() == log.path() => {}
            other => {
                return Err(format!("the append refused as `{other}`, not as insecure"));
            }
        }
        if !error
            .to_string()
            .contains(&log.path().display().to_string())
        {
            return Err(format!("the refusal does not name the file: {error}"));
        }
        std::fs::set_permissions(log.path(), std::fs::Permissions::from_mode(0o600))
            .map_err(io_error)?;
        // Each append is a second after the one before it.
        let at = NOW.plus(Duration::from_secs(2));
        moment.shift(Duration::from_secs(1));
        grant(Capability::TAKE_FILES).map_err(|error| error.to_string())?;
        let entries = log.entries().map_err(|error| error.to_string())?;
        if !entries.iter().any(|entry| entry.at == at) {
            return Err("the append after the mode was restored is not in the log".to_owned());
        }
        Ok(())
    })
}

/// A create cut inside the header leaves the header's own prefix, so opening the log
/// completes the header rather than refusing it; bytes that are not that prefix are
/// corruption, and a short header carrying another build's version byte is that version.
pub(crate) fn the_audit_repairs_a_torn_header() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let egor = person("egor")?;
        let storage = machine.storage();
        // Create the log, then cut its header in half, as a create that died would.
        machine.audit()?;
        let header = storage.read_audit().map_err(io_error)?;
        if header.is_empty() {
            return Err("the new log holds no header".to_owned());
        }
        storage
            .write_audit(&header[..header.len() / 2])
            .map_err(io_error)?;
        let reopened = machine.audit()?;
        let repaired = storage.read_audit().map_err(io_error)?;
        if repaired != header {
            return Err(format!(
                "the reopened log holds {} bytes, not the whole header's {}",
                repaired.len(),
                header.len()
            ));
        }
        machine
            .records()
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        let at = NOW;
        mahbot_peers::internals::peer::rights::new(
            machine.records(),
            reopened.clone(),
            crate::messages::layer_moment(machine.clock.clone()),
        )
        .grant(
            &pair(&peer, &label("admin")?),
            Capability::WORK,
            Authority::Person(egor),
            None,
        )
        .map_err(|error| error.to_string())?;
        let entries = reopened.entries().map_err(|error| error.to_string())?;
        if !entries.iter().any(|entry| entry.at == at) {
            return Err("the entry appended after the repair is not in the log".to_owned());
        }
        // A header this build did not write is refused as that version, naming the path and both
        // numbers: the log's own format follows the same exact-match rule as every other durable
        // format, and the file is never rewritten under a version this build does not read.
        let mut wrong = header.clone();
        let version_at = b"mahbot-peer-audit".len();
        if let Some(byte) = wrong.get_mut(version_at) {
            *byte = byte.wrapping_add(1);
        } else {
            return Err("the log's header is shorter than its magic".to_owned());
        }
        storage.write_audit(&wrong).map_err(io_error)?;
        match storage.audit() {
            Err(AuditError::Malformed { path, detail }) => {
                if path.file_name().and_then(|name| name.to_str()) != Some("audit.log") {
                    return Err(format!(
                        "a log of another version was refused without naming its path: {}",
                        path.display()
                    ));
                }
                if !detail.contains("the version byte is 2; this build writes 1") {
                    return Err(format!(
                        "a log of another version was refused as `{detail}`, not as that version"
                    ));
                }
            }
            Ok(_) => return Err("a log of another version was opened".to_owned()),
            Err(other) => {
                return Err(format!(
                    "a log of another version refused as `{other}`, not as malformed"
                ));
            }
        }
        if storage.read_audit().map_err(io_error)? != wrong {
            return Err("the log of another version was rewritten".to_owned());
        }
        // A header cut short under another build's number is that fact as well, not a truncated
        // start: the version byte is read before the rest of the header is asked for.
        let mut short = b"mahbot-peer-audit".to_vec();
        short.push(wrong[version_at]);
        storage.write_audit(&short).map_err(io_error)?;
        match storage.audit() {
            Err(AuditError::Malformed { detail, .. }) => {
                if !detail.contains("the version byte is 2; this build writes 1") {
                    return Err(format!(
                        "a short header of another version was refused as `{detail}`, not as that \
                         version"
                    ));
                }
            }
            Ok(_) => return Err("a short header of another version was opened".to_owned()),
            Err(other) => {
                return Err(format!(
                    "a short header of another version refused as `{other}`, not as malformed"
                ));
            }
        }
        storage.write_audit(b"garbage").map_err(io_error)?;
        match storage.audit() {
            Err(AuditError::Malformed { .. }) => {}
            Ok(_) => return Err("a file that is not the log's header was opened".to_owned()),
            Err(other) => {
                return Err(format!(
                    "a file that is not the log's header refused as `{other}`, not as malformed"
                ));
            }
        }
        Ok(())
    })
}

/// An audit field carrying bytes after its label is not this build's shape of that field: the log
/// refuses the entry rather than reading a name this build never wrote.
pub(crate) fn an_audit_field_with_bytes_after_its_label_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let storage = machine.storage();
        machine.audit()?;
        let header = storage.read_audit().map_err(io_error)?;
        // A complete grant whose assistant label carries a byte after its value: read as
        // the value's prefix, the act would decode as a grant naming a name this build
        // never wrote. The field is refused instead, and the act is kept as its code.
        let name = label("admin")?;
        let mut label_body = u16::try_from(name.as_str().len())
            .map_err(|_| "the label is too long to frame".to_owned())?
            .to_be_bytes()
            .to_vec();
        label_body.extend_from_slice(name.as_str().as_bytes());
        label_body.push(0); // one byte after the value
        let mut act = vec![1u8]; // a grant
        for (tag, body) in [
            (0x01u8, peer.fingerprint().as_bytes().to_vec()),
            (0x02, label_body),
            (0x03, vec![1u8]), // the capability
            (0x04, vec![1u8]), // the default issuer
            (0x0b, vec![1u8]), // created
        ] {
            act.extend(field(tag, &body));
        }
        let mut entry = field(0x01, &NOW.unix_seconds().to_be_bytes());
        entry.extend(field(0x02, &act));
        let mut file = header;
        file.extend_from_slice(
            &u32::try_from(entry.len())
                .map_err(|_| "the entry is too long to frame".to_owned())?
                .to_be_bytes(),
        );
        file.extend_from_slice(&entry);
        storage.write_audit(&file).map_err(io_error)?;
        match storage.audit().and_then(|log| log.entries()) {
            Err(AuditError::Malformed { .. }) => Ok(()),
            Ok(entries) => Err(format!(
                "a grant with bytes after its label's value was read as {:?}, not refused",
                entries.last().map(|entry| &entry.act)
            )),
            Err(other) => Err(format!(
                "a grant with bytes after its label's value refused as `{other}`, not as malformed"
            )),
        }
    })
}

// ---------------------------------------------------------------------------
// The log's two parts, the return, and the attempt lock
// ---------------------------------------------------------------------------

/// The log's fixed header: the magic, the version byte, the generation, the two counters of
/// entries that gave way, the two parts' byte budgets and the reserved bytes.
pub(super) const AUDIT_HEADER: usize = mahbot_peers::internals::peer::audit::HEADER_LEN;

/// The smallest budget a part of the log may have: one whole entry and its length word.
///
/// The header refuses a part smaller than this, so a case that wants a part filled by a handful
/// of entries rather than by sixteen mebibytes names it.
pub(super) const LEAST_PART: u64 = MAX_ENTRY_BYTES as u64 + 4;

/// The bytes a log whose two parts are both [`LEAST_PART`] holds: the header and both parts.
pub(super) const SMALL_LOG_BYTES: u64 = AUDIT_HEADER as u64 + 2 * LEAST_PART;

/// The last entry frame in a log's bytes: its length word and its body.
fn last_frame(bytes: &[u8]) -> Result<&[u8], String> {
    let mut rest = bytes
        .get(AUDIT_HEADER..)
        .ok_or("the log is shorter than its header")?;
    let mut last = None;
    while let Some((&length, after)) = rest.split_first_chunk::<4>() {
        let length = u32::from_be_bytes(length) as usize;
        if after.get(..length).is_none() {
            break;
        }
        last = Some(&rest[..4 + length]);
        rest = &after[length..];
    }
    last.ok_or_else(|| "the log holds no entry frame".to_owned())
}

/// Fill the log with copies of its last entry until one more would pass `target`.
///
/// The copies are whole entries, so the log stays a log, and an entry's part is what its act
/// says: the caller leaves a peer-driven entry last when the fill is about that part, and a
/// person's act last when it is about the person's. The file is written through the machine's own
/// storage handle, so the case stays inside the root the rig confines it to.
pub(super) fn fill_log(machine: &Machine, target: u64) -> Result<(), String> {
    let storage = machine.storage();
    let whole = storage.read_audit().map_err(io_error)?;
    let frame = last_frame(&whole)?.to_vec();
    let mut filled = whole;
    while (filled.len() + frame.len()) as u64 <= target {
        filled.extend_from_slice(&frame);
    }
    storage.write_audit(&filled).map_err(io_error)
}

/// A log holding a whole header and nothing else, with the crate's own budgets: what a case
/// writes to hand a running machine an empty log.
pub(super) fn empty_log() -> Vec<u8> {
    mahbot_peers::internals::peer::audit::empty(PERSON_BUDGET, PEER_BUDGET)
}

/// Give `machine`'s log the smallest parts the format allows.
///
/// A log states its own budgets in its header, and every handle that opens it afterwards honours
/// them, so this is the seam a case uses instead of filling sixteen mebibytes: the log is removed
/// and created again, because the create is the one call that writes a header.
pub(super) fn small_log(machine: &Machine) -> Result<(), String> {
    match machine.storage().remove_audit() {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.to_string()),
    }
    mahbot_peers::internals::peer::audit::open_with(machine.root.path(), LEAST_PART, LEAST_PART)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// One refusal from `peer`, written into `machine`'s log, so the peer-driven part holds an entry
/// of its own.
///
/// `capability` must be one the pair holds no row for, or the decision would allow it and write
/// nothing: the refusal is the entry the caller wants.
pub(super) fn refuse_one(
    machine: &Machine,
    peer: &Machine,
    assistant: &Label,
    capability: Capability,
) -> Result<(), String> {
    match mahbot_peers::internals::peer::rights::decide(
        &machine.rights()?,
        &question(peer, assistant, capability),
        &NoFloor,
        NOW,
    )
    .map_err(|error| error.to_string())?
    {
        Decision::Refused { .. } => Ok(()),
        Decision::Allowed { right } => Err(format!(
            "the pair was allowed `{}`, so the refusal the log was to hold was never written",
            right.capability()
        )),
    }
}

/// A log whose peer-driven part is full makes room for the next refusal, and gives away only the
/// entries of the peer that caused the overflow: a second peer's activity and every person's act
/// stay, and what gave way is counted in the header.
pub(crate) fn a_full_log_makes_room_and_a_peer_keeps_to_its_own() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let other = sim.machine().map_err(io_error)?;
        main.records()
            .record_pairing(other.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        let guest = label("guest")?;
        let pair = pair(&laptop, &guest);
        let others = super::support::pair(&other, &guest);
        let egor = person("egor")?;
        let at = NOW;
        small_log(&main)?;
        let moment = crate::messages::layer_moment(main.clock.clone());
        let rights = mahbot_peers::internals::peer::rights::new(
            main.records(),
            main.audit()?,
            Arc::clone(&moment) as Arc<dyn mahbot_peers::peer::Moment>,
        );
        // A person's grant, a refusal from another peer, and the refusal whose copies will fill
        // the part: the last entry is the peer-driven one the fill repeats.
        rights
            .grant(
                &pair,
                Capability::WORK,
                Authority::Person(egor.clone()),
                None,
            )
            .map_err(|error| error.to_string())?;
        refuse_one(&main, &other, &guest, Capability::WORK)?;
        refuse_one(&main, &laptop, &guest, Capability::SEE_SCREEN)?;
        let log = main.audit()?;
        let held = log.removed().map_err(|error| error.to_string())?;
        if held != (mahbot_peers::internals::peer::audit::Removed::default()) {
            return Err(format!("a log that has given nothing away reads {held:?}"));
        }
        fill_log(&main, SMALL_LOG_BYTES)?;
        // The flood: one more refusal from the same peer. Its part has no room, so the log makes
        // some, evicting that peer's own older entries first.
        refuse_one(&main, &laptop, &guest, Capability::SEE_SCREEN)?;
        let removed = log.removed().map_err(|error| error.to_string())?;
        if removed.peer == 0 {
            return Err(
                "a refusal that made room in the peer-driven part counted nothing".to_owned(),
            );
        }
        if removed.person != 0 {
            return Err(format!(
                "a peer's flood pushed {} of a person's acts out of the log",
                removed.person
            ));
        }
        let entries = log.entries().map_err(|error| error.to_string())?;
        let Some(last) = entries.last() else {
            return Err("the log holds no entry after the refusal that made room".to_owned());
        };
        if !matches!(&last.act, Act::Refused { pair: named, .. } if *named == pair) {
            return Err(format!(
                "the entry the refusal that made room wrote is {:?}, not that refusal",
                last.act
            ));
        }
        if !entries.iter().any(|entry| {
            matches!(
                &entry.act,
                Act::Refused { pair: named, .. } if *named == others
            )
        }) {
            return Err(
                "the peer that caused the overflow took another peer's refusal with it".to_owned(),
            );
        }
        if !entries.iter().any(|entry| {
            matches!(
                &entry.act,
                Act::Granted { capability, .. } if *capability == Capability::WORK
            )
        }) {
            return Err("the peer's flood took a person's grant with it".to_owned());
        }
        if (main.storage().read_audit().map_err(io_error)?.len() as u64) > SMALL_LOG_BYTES {
            return Err("the flood took the log past the cap its header states".to_owned());
        }
        // A person's act is written whatever the peer-driven part holds, and the person's part
        // gives nothing away for it: nothing of the flood reached it in the first place.
        let granted_at = at.plus(Duration::from_secs(1));
        moment.shift(Duration::from_secs(1));
        rights
            .grant(&pair, Capability::TAKE_FILES, Authority::Person(egor), None)
            .map_err(|error| error.to_string())?;
        let after = log.removed().map_err(|error| error.to_string())?;
        if after.person != 0 {
            return Err(format!(
                "a person's own act pushed {} of their acts out of the log",
                after.person
            ));
        }
        let entries = log.entries().map_err(|error| error.to_string())?;
        if !entries
            .iter()
            .any(|entry| entry.at == granted_at && matches!(&entry.act, Act::Granted { .. }))
        {
            return Err("a person's grant with the peer-driven part full left no entry".to_owned());
        }
        Ok(())
    })
}

/// A log another hand left over the cap its header states is brought back under it by the next
/// append, whatever part that append belongs to: the peer-driven part is over its budget while the
/// person's has room, so a person's act alone would never make the log fit its own cap again, and
/// the file would creep on until a read refused every action, transfer and view.
pub(crate) fn a_log_over_its_cap_is_brought_back_under_it() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        small_log(&main)?;
        let moment = crate::messages::layer_moment(main.clock.clone());
        let rights = mahbot_peers::internals::peer::rights::new(
            main.records(),
            main.audit()?,
            Arc::clone(&moment) as Arc<dyn mahbot_peers::peer::Moment>,
        );
        // A person's grant, and a refusal whose frame is what the fill repeats: the fill grows the
        // peer-driven part only, so the person's part keeps the room its next act needs.
        rights
            .grant(
                &pair,
                Capability::WORK,
                Authority::Person(egor.clone()),
                None,
            )
            .map_err(|error| error.to_string())?;
        refuse_one(&main, &laptop, &guest, Capability::SEE_SCREEN)?;
        let log = main.audit()?;
        fill_log(&main, SMALL_LOG_BYTES + LEAST_PART)?;
        let over = main.storage().read_audit().map_err(io_error)?.len() as u64;
        if over <= SMALL_LOG_BYTES {
            return Err(format!(
                "the fill left the log at {over} bytes, not over the {SMALL_LOG_BYTES} its header \
                 states"
            ));
        }
        // A person's act: the person's part has room, and the log is over its cap all the same.
        let granted_at = NOW.plus(Duration::from_secs(1));
        moment.shift(Duration::from_secs(1));
        rights
            .grant(&pair, Capability::TAKE_FILES, Authority::Person(egor), None)
            .map_err(|error| error.to_string())?;
        let after = main.storage().read_audit().map_err(io_error)?.len() as u64;
        if after > SMALL_LOG_BYTES {
            return Err(format!(
                "the log is {after} bytes after an append, past the {SMALL_LOG_BYTES} its header \
                 states"
            ));
        }
        let removed = log.removed().map_err(|error| error.to_string())?;
        if removed.peer == 0 {
            return Err("bringing the log back under its cap counted nothing given way".to_owned());
        }
        if removed.person != 0 {
            return Err(format!(
                "bringing the log back under its cap pushed {} of a person's acts out",
                removed.person
            ));
        }
        let entries = log.entries().map_err(|error| error.to_string())?;
        if !entries
            .iter()
            .any(|entry| entry.at == granted_at && matches!(&entry.act, Act::Granted { .. }))
        {
            return Err("the person's act that made room left no entry".to_owned());
        }
        Ok(())
    })
}

/// A peer with no history of its own takes only what its entry needs: with the peer-driven part
/// at its budget and filled by another peer, the oldest give way only as far as the new entry
/// needs, not a quarter of the part's budget.
pub(crate) fn a_peer_with_no_history_takes_only_what_it_needs() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let other = sim.machine().map_err(io_error)?;
        main.records()
            .record_pairing(other.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        let guest = label("guest")?;
        small_log(&main)?;
        // The part is filled by one peer's refusals, up to its budget, so the entry that overflows
        // it needs one more entry's room.
        refuse_one(&main, &laptop, &guest, Capability::SEE_SCREEN)?;
        fill_log(&main, AUDIT_HEADER as u64 + LEAST_PART)?;
        let log = main.audit()?;
        if log.removed().map_err(|error| error.to_string())?
            != mahbot_peers::internals::peer::audit::Removed::default()
        {
            return Err("the fill gave entries away without an append".to_owned());
        }
        let filled = log.entries().map_err(|error| error.to_string())?.len();
        // A peer with no entry in the log overflows it.
        refuse_one(&main, &other, &guest, Capability::SEE_SCREEN)?;
        let removed = log.removed().map_err(|error| error.to_string())?;
        if removed.person != 0 {
            return Err(format!(
                "a peer's overflow took {} of a person's acts",
                removed.person
            ));
        }
        // A quarter of the budget would be about a quarter of the entries the fill wrote; this
        // entry needed one, or two if the two peers' entries are framed differently.
        if removed.peer == 0 || removed.peer > 2 {
            return Err(format!(
                "a peer with no history of its own pushed {} of the {filled} entries the other \
                 peer wrote out for one entry of its own",
                removed.peer
            ));
        }
        let entries = log.entries().map_err(|error| error.to_string())?;
        if !entries.iter().any(|entry| {
            matches!(&entry.act, Act::Refused { pair: named, .. } if *named == pair(&other, &guest))
        }) {
            return Err("the overflow left no entry for the peer that caused it".to_owned());
        }
        Ok(())
    })
}

/// The person's part gives way only to another of the person's own acts: a peer's refusal with
/// that part full is written into the peer-driven part and evicts nothing of the person's, while
/// a person's next grant does make room there — and counts it.
pub(crate) fn a_persons_part_gives_way_only_to_another_persons_act() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        small_log(&main)?;
        let rights = main.rights()?;
        rights
            .grant(
                &pair,
                Capability::WORK,
                Authority::Person(egor.clone()),
                None,
            )
            .map_err(|error| error.to_string())?;
        let log = main.audit()?;
        // The fill repeats the person's grant, so it is the person's part that is full.
        fill_log(&main, SMALL_LOG_BYTES)?;
        let filled = log.entries().map_err(|error| error.to_string())?.len();
        refuse_one(&main, &laptop, &guest, Capability::SEE_SCREEN)?;
        let held = log.removed().map_err(|error| error.to_string())?;
        if held.person != 0 {
            return Err(format!(
                "a peer's refusal pushed {} of a person's acts out of the log",
                held.person
            ));
        }
        let entries = log.entries().map_err(|error| error.to_string())?;
        if entries.len() != filled + 1 {
            return Err(format!(
                "the log holds {} entries after one refusal and a person's part that was full, \
                 not {}",
                entries.len(),
                filled + 1
            ));
        }
        // The person's own act makes room in the person's part, and counts what gave way.
        rights
            .grant(&pair, Capability::TAKE_FILES, Authority::Person(egor), None)
            .map_err(|error| error.to_string())?;
        let after = log.removed().map_err(|error| error.to_string())?;
        if after.person == 0 {
            return Err(
                "a person's act with their part full counted nothing as given way".to_owned(),
            );
        }
        if after.peer != held.peer {
            return Err(format!(
                "a person's act pushed {} of the peer-driven part out of the log",
                after.peer - held.peer
            ));
        }
        let entries = log.entries().map_err(|error| error.to_string())?;
        if !entries.iter().any(|entry| {
            matches!(
                &entry.act,
                Act::Granted { capability, .. } if *capability == Capability::TAKE_FILES
            )
        }) {
            return Err("the person's grant that made room was not written".to_owned());
        }
        if !entries
            .iter()
            .any(|entry| matches!(&entry.act, Act::Refused { .. }))
        {
            return Err("the person's act took the peer's refusal with it".to_owned());
        }
        Ok(())
    })
}

/// A compaction keeps the entries that survive in the order they were written, and the header
/// counts exactly what gave way: the peer-driven part is a ring that loses its oldest entries
/// first, and a person's act is not among them.
pub(crate) fn a_compaction_keeps_the_survivors_in_order() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let pair = pair(&laptop, &guest);
        small_log(&main)?;
        let rights = main.rights()?;
        rights
            .grant(
                &pair,
                Capability::WORK,
                Authority::Person(person("egor")?),
                None,
            )
            .map_err(|error| error.to_string())?;
        let log = main.audit()?;
        // Refusals at their own moments, until the peer-driven part has overflowed: the budget is
        // the smallest the format allows, so a few hundred entries fill it.
        let mut written = 0u64;
        let mut compacted = false;
        for second in 1..=1_000u64 {
            let at = NOW.plus(Duration::from_secs(second));
            refused(
                mahbot_peers::internals::peer::rights::decide(
                    &rights,
                    &question(&laptop, &guest, Capability::SEE_SCREEN),
                    &NoFloor,
                    at,
                )
                .map_err(|error| error.to_string())?,
            )?;
            written += 1;
            if log.removed().map_err(|error| error.to_string())?.peer > 0 {
                compacted = true;
                break;
            }
        }
        if !compacted {
            return Err(format!(
                "the peer-driven part took {written} refusals without ever making room"
            ));
        }
        let entries = log.entries().map_err(|error| error.to_string())?;
        let times: Vec<Timestamp> = entries.iter().map(|entry| entry.at).collect();
        if times.windows(2).any(|pair| pair[1] < pair[0]) {
            return Err(
                "the log's entries came back out of the order they were written".to_owned(),
            );
        }
        let Some(first) = entries.first() else {
            return Err("the compacted log holds no entry".to_owned());
        };
        if first.at != NOW || !matches!(&first.act, Act::Granted { .. }) {
            return Err(format!(
                "the compacted log opens with {:?} at {}, not the person's grant",
                first.act, first.at
            ));
        }
        let Some(last) = entries.last() else {
            return Err("the compacted log holds no entry".to_owned());
        };
        if last.at != NOW.plus(Duration::from_secs(written)) {
            return Err(format!(
                "the log ends at {}, not at the last refusal's moment",
                last.at
            ));
        }
        let survived = entries
            .iter()
            .filter(|entry| matches!(&entry.act, Act::Refused { .. }))
            .count() as u64;
        let removed = log.removed().map_err(|error| error.to_string())?;
        if removed.peer != written - survived {
            return Err(format!(
                "{} refusals gave way, and the header counts {}",
                written - survived,
                removed.peer
            ));
        }
        if removed.person != 0 {
            return Err(format!(
                "a compaction counted {} of a person's acts as given way",
                removed.person
            ));
        }
        // The survivors are the newest refusals: the ring loses the oldest first.
        let oldest = entries
            .iter()
            .filter(|entry| matches!(&entry.act, Act::Refused { .. }))
            .map(|entry| entry.at)
            .min();
        if oldest != Some(NOW.plus(Duration::from_secs(written - survived + 1))) {
            return Err(format!(
                "the oldest surviving refusal is at {oldest:?}, not the one that follows the {} \
                 that gave way",
                removed.peer
            ));
        }
        Ok(())
    })
}

/// A log that is not there is an empty one: a person may delete it under a running machine, and
/// the next act creates it again with a header of its own. A handle whose cache describes the
/// deleted log is not fooled by the recreated one's matching generation: the bytes at the cached
/// boundary are only a hint that the file is the one it counted, so a walk that began at them is
/// thrown away unless it comes out clean and the log is walked from its header.
pub(crate) fn a_missing_log_reads_as_empty_and_is_recreated() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        // The layer stamps each act with its own clock, so the case moves that clock to the
        // moment each act is meant to be recorded at.
        let moment = crate::messages::layer_moment(main.clock.clone());
        let rights = mahbot_peers::internals::peer::rights::new(
            main.records(),
            main.audit()?,
            Arc::clone(&moment) as Arc<dyn mahbot_peers::peer::Moment>,
        );
        rights
            .grant(
                &pair,
                Capability::WORK,
                Authority::Person(egor.clone()),
                None,
            )
            .map_err(|error| error.to_string())?;
        let log = main.audit()?;
        if log.entries().map_err(|error| error.to_string())?.is_empty() {
            return Err("the log the grant was written to holds nothing".to_owned());
        }
        main.storage().remove_audit().map_err(io_error)?;
        if !log.entries().map_err(|error| error.to_string())?.is_empty() {
            return Err("a log that is not there was read as holding entries".to_owned());
        }
        let removed = log.removed().map_err(|error| error.to_string())?;
        if removed != mahbot_peers::internals::peer::audit::Removed::default() {
            return Err(format!(
                "a log that is not there reads {removed:?} given away"
            ));
        }
        // The next act creates the file again, with a header of its own.
        let at = NOW.plus(Duration::from_secs(1));
        moment.shift(Duration::from_secs(1));
        rights
            .grant(
                &pair,
                Capability::TAKE_FILES,
                Authority::Person(egor.clone()),
                None,
            )
            .map_err(|error| error.to_string())?;
        let entries = log.entries().map_err(|error| error.to_string())?;
        let [entry] = &entries[..] else {
            return Err(format!(
                "the log the second grant created holds {} entries, not one",
                entries.len()
            ));
        };
        if entry.at != at {
            return Err(format!(
                "the recreated log's entry is at {}, not at the moment of the act",
                entry.at
            ));
        }
        // A log deleted and created again by another handle, framed differently and longer than
        // the one this handle's cache describes: a fresh log starts at generation zero like an
        // uncompacted one, so the cached boundary is only a hint — and a walk that began at the
        // cache never cuts a tail, so the append lands in the log that is there.
        let long = NOW.plus(Duration::from_secs(2));
        let floor = |_: &Pair, _: Capability| Some("x".repeat(600));
        refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WORK),
                &floor,
                long,
            )
            .map_err(|error| error.to_string())?,
        )?;
        main.storage().remove_audit().map_err(io_error)?;
        let other_moment = crate::messages::layer_moment(main.clock.clone());
        other_moment.shift(Duration::from_secs(3));
        let other = mahbot_peers::internals::peer::rights::new(
            main.records(),
            main.audit()?,
            Arc::clone(&other_moment) as Arc<dyn mahbot_peers::peer::Moment>,
        );
        for _ in 0..8u64 {
            other
                .grant(
                    &pair,
                    Capability::WORK,
                    Authority::Person(egor.clone()),
                    None,
                )
                .map_err(|error| error.to_string())?;
            other_moment.shift(Duration::from_secs(1));
        }
        let last = NOW.plus(Duration::from_secs(20));
        moment.shift(Duration::from_secs(19));
        rights
            .grant(&pair, Capability::TAKE_FILES, Authority::Person(egor), None)
            .map_err(|error| error.to_string())?;
        let entries = log.entries().map_err(|error| error.to_string())?;
        if entries.len() != 9 {
            return Err(format!(
                "the log another handle created holds {} entries, not the eight it wrote and the \
                 one appended over it",
                entries.len()
            ));
        }
        if entries.last().map(|entry| entry.at) != Some(last) {
            return Err("the append over the recreated log did not land last".to_owned());
        }
        Ok(())
    })
}

/// One refusal written into a fresh log over a fresh pair: what a case about the log's lock file
/// starts from.
struct OneRefusal {
    /// The simulation, kept alive for the case's duration.
    _sim: Sim,
    main: Machine,
    laptop: Machine,
    guest: Label,
    log: AuditLog,
    lock: std::path::PathBuf,
}

/// Write one refusal into a fresh log over a fresh pair.
fn one_refusal() -> Result<OneRefusal, String> {
    let sim = Sim::new().map_err(io_error)?;
    let (main, laptop) = paired_machines(&sim)?;
    let guest = label("guest")?;
    refuse_one(&main, &laptop, &guest, Capability::SEE_SCREEN)?;
    let log = main.audit()?;
    let lock = mahbot_peers::peer::paths::audit_lock(main.root.path());
    Ok(OneRefusal {
        _sim: sim,
        main,
        laptop,
        guest,
        log,
        lock,
    })
}

/// The record's answer and the live view are one rule under two names: a row a person withdrew stays
/// on file and is not live, and a live one is in both.
pub(crate) fn the_record_and_the_live_view_agree() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        let rights = main.rights()?;
        rights
            .grant(
                &pair,
                Capability::WORK,
                Authority::Person(egor.clone()),
                None,
            )
            .map_err(|error| error.to_string())?;
        if rights_on_file(&rights, &pair)?.len() != 1
            || rights.live(&pair).map_err(|error| error.to_string())?.len() != 1
        {
            return Err("a live row is not one row on file and one row live".to_owned());
        }
        rights
            .withdraw(&pair, Capability::WORK, egor)
            .map_err(|error| error.to_string())?;
        if rights_on_file(&rights, &pair)?.len() != 1 {
            return Err("a withdrawn row left the record".to_owned());
        }
        if !rights
            .live(&pair)
            .map_err(|error| error.to_string())?
            .is_empty()
        {
            return Err("a withdrawn row is reported live".to_owned());
        }
        Ok(())
    })
}

/// A read of the log is never refused by an absent lock file: the log is read unlocked and answers,
/// and the next write creates the lock file again.
pub(crate) fn a_read_survives_a_missing_lock_file() -> Result<(), String> {
    let one = one_refusal()?;
    if !one.lock.exists() {
        return Err("the append left no lock file beside the log".to_owned());
    }
    std::fs::remove_file(&one.lock).map_err(io_error)?;
    let entries = one.log.entries().map_err(|error| error.to_string())?;
    if entries.len() != 1 {
        return Err(format!(
            "a log whose lock file was removed read {} entries, not the one it holds",
            entries.len()
        ));
    }
    one.log.removed().map_err(|error| error.to_string())?;
    refuse_one(&one.main, &one.laptop, &one.guest, Capability::SEE_SCREEN)?;
    if !one.lock.exists() {
        return Err("the append after the removal did not create the lock file again".to_owned());
    }
    Ok(())
}

/// A read is not refused by a lock file another account can reach, while a *log* another account can
/// reach still is: the tolerance is the lock file's and not the privacy rule's.
#[cfg(unix)]
pub(crate) fn a_read_survives_an_insecure_lock_file() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let one = one_refusal()?;
    std::fs::set_permissions(&one.lock, std::fs::Permissions::from_mode(0o644))
        .map_err(io_error)?;
    let entries = one.log.entries().map_err(|error| error.to_string())?;
    if entries.len() != 1 {
        return Err(format!(
            "a log whose lock file another account can reach read {} entries, not the one it holds",
            entries.len()
        ));
    }
    one.log.removed().map_err(|error| error.to_string())?;
    // The log's own file is still the rule's.
    let path = mahbot_peers::peer::paths::audit(one.main.root.path());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).map_err(io_error)?;
    match one.log.entries() {
        Err(AuditError::Insecure { .. }) => {}
        other => {
            return Err(format!(
                "a log another account can reach was read as {other:?}, not refused"
            ));
        }
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(io_error)?;
    Ok(())
}

/// A handle whose cache describes the log before another compacted it is told so by the generation
/// in the header: its next append walks the log that is there, so the entry lands after the
/// survivors instead of over them.
pub(crate) fn a_stale_handle_finds_the_compacted_log() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        small_log(&main)?;
        // Two handles over one log: the second walks it first, so its cache describes the file
        // the first is about to replace.
        let first = main.rights()?;
        let second = mahbot_peers::internals::peer::rights::new(
            main.records(),
            main.audit()?,
            crate::messages::layer_moment(main.clock.clone()),
        );
        refused(
            mahbot_peers::internals::peer::rights::decide(
                &second,
                &question(&laptop, &guest, Capability::SEE_SCREEN),
                &NoFloor,
                NOW,
            )
            .map_err(|error| error.to_string())?,
        )?;
        // The part is filled behind both handles, and the first handle's append is the one that
        // makes room: the log is compacted, and the second handle's descriptor is the old file.
        fill_log(&main, SMALL_LOG_BYTES)?;
        let compacted_at = NOW.plus(Duration::from_secs(1));
        refused(
            mahbot_peers::internals::peer::rights::decide(
                &first,
                &question(&laptop, &guest, Capability::SEE_SCREEN),
                &NoFloor,
                compacted_at,
            )
            .map_err(|error| error.to_string())?,
        )?;
        let log = main.audit()?;
        let removed = log.removed().map_err(|error| error.to_string())?;
        if removed.peer == 0 {
            return Err("the first handle's append did not compact the log".to_owned());
        }
        // The stale handle appends: the generation is what tells it the file it knew is gone.
        let after = NOW.plus(Duration::from_secs(2));
        refused(
            mahbot_peers::internals::peer::rights::decide(
                &second,
                &question(&laptop, &guest, Capability::SEE_SCREEN),
                &NoFloor,
                after,
            )
            .map_err(|error| error.to_string())?,
        )?;
        let entries = log.entries().map_err(|error| error.to_string())?;
        let times: Vec<Timestamp> = entries.iter().map(|entry| entry.at).collect();
        if times.windows(2).any(|pair| pair[1] < pair[0]) {
            return Err(
                "the log's entries came back out of the order they were written".to_owned(),
            );
        }
        let Some(last) = entries.last() else {
            return Err("the compacted log holds no entry".to_owned());
        };
        if last.at != after {
            return Err(format!(
                "the stale handle's entry is not the last one: the log ends at {}",
                last.at
            ));
        }
        if !entries
            .iter()
            .any(|entry| entry.at == compacted_at && matches!(&entry.act, Act::Refused { .. }))
        {
            return Err("the entry the compaction made room for is not in the log".to_owned());
        }
        Ok(())
    })
}

/// A question that notices an ending with the peer-driven part full writes the ending anyway,
/// marks the row and counts what gave way: the log makes room rather than leaving an ending
/// nobody recorded. The sweep over every pair then finds the row already marked and counts
/// nothing, because a row and its entry are written together.
pub(crate) fn an_ending_is_written_with_the_peer_part_full() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let pair = pair(&laptop, &guest);
        small_log(&main)?;
        let rights = main.rights()?;
        // A right whose term passes, and one refusal whose copies fill the peer-driven part.
        let expires_at = NOW.plus(Duration::from_secs(10));
        rights
            .grant(
                &pair,
                Capability::WORK,
                Authority::Person(person("egor")?),
                Some(Duration::from_secs(10)),
            )
            .map_err(|error| error.to_string())?;
        refuse_one(&main, &laptop, &guest, Capability::SEE_SCREEN)?;
        fill_log(&main, SMALL_LOG_BYTES)?;
        let log = main.audit()?;
        let after = NOW.plus(Duration::from_secs(20));
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WORK),
                &NoFloor,
                after,
            )
            .map_err(|error| error.to_string())?,
        )?;
        if refusal != (Refusal::RightEnded { at: expires_at }) {
            return Err(format!(
                "the ended right answered {refusal}, not its term at {expires_at}"
            ));
        }
        // The ending has an entry, so the row carries the moment it was marked.
        let row = only_right(&rights, &pair, Capability::WORK)?;
        if row.ended_at() != Some(after) {
            return Err(format!(
                "the row's ending is {:?}, not the moment {after} the ending was noticed",
                row.ended_at()
            ));
        }
        let ended = acts(&rights)?
            .iter()
            .filter(|entry| {
                matches!(
                    &entry.act,
                    Act::Ended { pair: named, .. } if *named == pair
                )
            })
            .count();
        if ended != 1 {
            return Err(format!("the log holds {ended} endings, not one"));
        }
        let removed = log.removed().map_err(|error| error.to_string())?;
        if removed.peer == 0 {
            return Err(
                "the ending made room in the peer-driven part and counted nothing".to_owned(),
            );
        }
        if removed.person != 0 {
            return Err(format!(
                "the ending pushed {} of a person's acts out of the log",
                removed.person
            ));
        }
        // The row and its entry are written together, so the sweep has nothing left to mark.
        if mahbot_peers::internals::peer::rights::end_expired(&rights, after)
            .map_err(|error| error.to_string())?
            != 0
        {
            return Err("the sweep counted a row that was already marked ended".to_owned());
        }
        Ok(())
    })
}

/// A torn write near the cap is cut before the cap is judged: a log pushed just past
/// `MAX_FILE_BYTES` by a half-written entry opens, and comes back under its cap, instead
/// of becoming unopenable for ever.
pub(crate) fn a_torn_tail_past_the_cap_is_cut_before_the_cap_is_judged() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        machine
            .records()
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        let rights = machine.rights()?;
        rights
            .grant(
                &pair(&peer, &label("admin")?),
                Capability::WORK,
                Authority::Person(person("egor")?),
                None,
            )
            .map_err(|error| error.to_string())?;
        fill_log(&machine, MAX_FILE_BYTES)?;
        let storage = machine.storage();
        let before = storage.read_audit().map_err(io_error)?.len() as u64;
        if before > MAX_FILE_BYTES {
            return Err("the fill took the log past its cap".to_owned());
        }
        // A write that stopped inside its body: a length word naming one byte more than
        // the room that was left, and only that room behind it — which takes the file
        // past the cap and leaves the last entry short of its own length.
        let room = MAX_FILE_BYTES - before;
        let claim = u32::try_from(room + 1).unwrap_or(u32::MAX);
        let mut torn = storage.read_audit().map_err(io_error)?;
        torn.extend_from_slice(&claim.to_be_bytes());
        torn.extend(std::iter::repeat_n(0u8, usize::try_from(room).unwrap_or(0)));
        storage.write_audit(&torn).map_err(io_error)?;
        if (storage.read_audit().map_err(io_error)?.len() as u64) <= MAX_FILE_BYTES {
            return Err("the torn write did not take the log past its cap".to_owned());
        }
        // Opening cuts the tear before judging the cap.
        let log = machine.audit()?;
        let entries = log.entries().map_err(|error| error.to_string())?;
        if entries.is_empty() {
            return Err("the repaired log holds no entry".to_owned());
        }
        let after = storage.read_audit().map_err(io_error)?.len() as u64;
        if after > MAX_FILE_BYTES {
            return Err(format!("the repaired log still holds {after} bytes"));
        }
        Ok(())
    })
}

/// An append cuts a torn tail another process left before writing past it: the log is
/// whole afterwards, and the entry before the tear is untouched.
pub(crate) fn an_append_cuts_a_torn_tail_left_by_another_process() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let egor = person("egor")?;
        machine
            .records()
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        let pair = pair(&peer, &label("admin")?);
        // The second handle is opened before the first writes: its own view of the
        // file is the header alone, which is what a process that opened the log and
        // then slept holds.
        let log = machine.audit()?;
        let second = machine.audit()?;
        mahbot_peers::internals::peer::rights::new(
            machine.records(),
            log.clone(),
            crate::messages::layer_moment(machine.clock.clone()),
        )
        .grant(
            &pair,
            Capability::WORK,
            Authority::Person(egor.clone()),
            None,
        )
        .map_err(|error| error.to_string())?;
        let storage = machine.storage();
        let whole = storage.read_audit().map_err(io_error)?;
        // A write that stopped after its length word and three bytes of the body.
        let mut torn = whole.clone();
        torn.extend_from_slice(&40u32.to_be_bytes());
        torn.extend_from_slice(&[0x01, 0x02, 0x03]);
        storage.write_audit(&torn).map_err(io_error)?;
        // The second handle appends: it finds the tail before writing past it.
        let at = NOW.plus(Duration::from_secs(1));
        let second_moment = crate::messages::layer_moment(machine.clock.clone());
        second_moment.shift(Duration::from_secs(1));
        mahbot_peers::internals::peer::rights::new(
            machine.records(),
            second.clone(),
            second_moment,
        )
        .grant(&pair, Capability::TAKE_FILES, Authority::Person(egor), None)
        .map_err(|error| error.to_string())?;
        let entries = second.entries().map_err(|error| error.to_string())?;
        if entries.len() != 2 {
            return Err(format!(
                "the log holds {} entries after the tear was cut, not the two real ones",
                entries.len()
            ));
        }
        if !entries.iter().any(|entry| entry.at == at) {
            return Err("the append after the tear is not in the log".to_owned());
        }
        // The entries before the tear are untouched, and the tear is gone: what follows
        // them is exactly the one frame this append wrote.
        let after = storage.read_audit().map_err(io_error)?;
        if !after.starts_with(&whole) {
            return Err("the entry before the tear was not left as it was".to_owned());
        }
        let appended = &after[whole.len()..];
        let framed = appended
            .split_first_chunk::<4>()
            .map(|(length, _)| u32::from_be_bytes(*length) as usize + 4);
        if framed != Some(appended.len()) {
            return Err(format!(
                "{} bytes follow the tear, not the one frame the append wrote",
                appended.len()
            ));
        }
        Ok(())
    })
}

/// A return on a machine that serves no "write to me" says so, leaves the default's one act owed,
/// and a return through a handle that serves finishes it.
///
/// Two handles over one record and one log: the unserved one answers [`DefaultAct::Unserved`] and
/// marks nothing, so the act is not spent; the serving one, asked afterwards, issues the default.
pub(crate) fn a_return_on_an_unserved_machine_owes_the_default() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        let unserved = mahbot_peers::internals::peer::rights::unserved(
            main.records(),
            main.audit()?,
            crate::messages::layer_moment(main.clock.clone()),
        );
        let returned = unserved
            .restore_trust(&pair, egor.clone())
            .map_err(|error| error.to_string())?;
        if returned.default != DefaultAct::Unserved {
            return Err(format!(
                "a return on a machine with no delivery sink answered `{:?}`",
                returned.default
            ));
        }
        if main
            .records()
            .get(&laptop.fingerprint())
            .ok_or("the paired machine has no record")?
            .default_spent(&pair)
            .is_some()
        {
            return Err(
                "a default this machine could not issue marked its one act spent".to_owned(),
            );
        }
        let serving = main.rights()?;
        let returned = serving
            .restore_trust(&pair, egor)
            .map_err(|error| error.to_string())?;
        let issued = default_right(&returned)?;
        if issued.issuer() != &Issuer::Default {
            return Err("the retry did not issue the default".to_owned());
        }
        Ok(())
    })
}

/// A return that has a default still owed issues it, and only a return whose default has
/// acted answers that it is over — the state a return that failed after clearing the
/// trust is in, which a case cannot build without injecting a write failure.
pub(crate) fn a_return_finishes_what_it_started() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        let rights = main.rights()?;
        // The state a return leaves when its default's write did not land: the trust is
        // back and the default has not acted for the pair. A pairing that never met an
        // acquaintance is the same state, so it is the one the case can build.
        let record = main
            .records()
            .get(&laptop.fingerprint())
            .ok_or("the paired machine has no record")?;
        if record.is_withdrawn() || record.default_spent(&pair).is_some() {
            return Err("the case did not start from a trust with its default owed".to_owned());
        }
        let returned = rights
            .restore_trust(&pair, egor.clone())
            .map_err(|error| error.to_string())?;
        let issued = default_right(&returned)?;
        if issued.capability() != Capability::WRITE || issued.issuer() != &Issuer::Default {
            return Err(format!(
                "the return issued `{}` by `{}`, not `write to me` by the default",
                issued.capability(),
                issued.issuer()
            ));
        }
        if returned.closed.is_some() {
            return Err("the return reported a lock this pair does not hold".to_owned());
        }
        // Now the act is over, and saying so is not the same as finishing it.
        match rights.restore_trust(&pair, egor) {
            Err(RightsError::NotWithdrawn { .. }) => {}
            other => {
                return Err(format!(
                    "a return that was over answered {other:?}, not that it is over"
                ));
            }
        }
        Ok(())
    })
}

/// A return from a withdrawal on a machine whose attempt lock is also closed says so,
/// rather than answering a right that cannot be used.
pub(crate) fn a_return_reports_a_still_closed_pair() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let guest = label("guest")?;
        let (main, laptop) = paired_to(&sim, &guest)?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        let store = main.records();
        for _ in 0..3 {
            store
                .record_failure(&laptop.fingerprint())
                .map_err(|error| error.to_string())?;
        }
        let rights = main.rights()?;
        mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &pair, NOW)
            .map_err(|error| error.to_string())?;
        rights
            .withdraw_trust(&laptop.fingerprint(), egor.clone())
            .map_err(|error| error.to_string())?;
        let at = NOW.plus(Duration::from_secs(1));
        let returned = rights
            .restore_trust(&pair, egor.clone())
            .map_err(|error| error.to_string())?;
        if default_right(&returned).is_err() {
            return Err("the return issued no default".to_owned());
        }
        let closed = returned
            .closed
            .ok_or("the return did not report the closed attempt lock")?;
        if closed.failures != 3 || closed.max_failures != 3 {
            return Err(format!(
                "the return reports {}/{} failures, not the closed pair's 3/3",
                closed.failures, closed.max_failures
            ));
        }
        // What the return said is what the decision does: the machine cannot write
        // until the second, separate act.
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WRITE),
                &NoFloor,
                at,
            )
            .map_err(|error| error.to_string())?,
        )?;
        if refusal != Refusal::Closed {
            return Err(format!("the still-closed pair answered {refusal}"));
        }
        rights
            .clear_attempt_lock(&laptop.fingerprint(), egor)
            .map_err(|error| error.to_string())?;
        if mahbot_peers::internals::peer::rights::decide(
            &rights,
            &question(&laptop, &guest, Capability::WRITE),
            &NoFloor,
            at,
        )
        .map_err(|error| error.to_string())?
        .allowed()
        .is_none()
        {
            return Err("the cleared pair still refuses the right it holds".to_owned());
        }
        Ok(())
    })
}

/// Clearing an attempt lock that holds nothing changes nothing and records nothing; an
/// unknown machine is still refused.
pub(crate) fn clearing_an_open_lock_records_nothing() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let stranger = sim.machine().map_err(io_error)?;
        let egor = person("egor")?;
        let rights = main.rights()?;
        rights
            .grant(
                &pair(&laptop, &label("admin")?),
                Capability::WORK,
                Authority::Person(egor.clone()),
                None,
            )
            .map_err(|error| error.to_string())?;
        let before = acts(&rights)?.len();
        rights
            .clear_attempt_lock(&laptop.fingerprint(), egor.clone())
            .map_err(|error| error.to_string())?;
        let after = acts(&rights)?;
        if after.len() != before {
            return Err(format!(
                "a clearing with nothing to clear recorded an act: {} entries, not {before}",
                after.len()
            ));
        }
        match rights.clear_attempt_lock(&stranger.fingerprint(), egor) {
            Err(RightsError::Refused(Refusal::NotPaired)) => {}
            other => {
                return Err(format!(
                    "a clearing for an unknown machine answered {other:?}, not that it is not paired"
                ));
            }
        }
        Ok(())
    })
}
