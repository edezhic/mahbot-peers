//! The connection level and the rights: the binding, the claim, the four capabilities, the
//! default, the host's floor, withdrawal, return and the audit.

use std::sync::Arc;
use std::time::Duration;

use mahbot_peers::identity::PeerId;
use mahbot_peers::internals::peer::audit::{
    MAX_ENTRY_BYTES, MAX_LOG_BYTES, PEER_BUDGET, PERSON_BUDGET,
};
use mahbot_peers::internals::peer::refusal_step;
use mahbot_peers::internals::peer::rights;
use mahbot_peers::internals::peer::{
    Act, AuditError, Capability, Claim, Decision, Entry, GrantKind, Issuer, Label, NoFloor, Pair,
    PersonName, Question, RecordError, RecordMalformed, Refusal, Rights, RightsError, Speaker,
    Standing, Step, Timestamp,
};
use mahbot_peers::peer::{
    DefaultAct, Floor, Folder, FolderError, FolderName, FolderPath, Restored,
};

use crate::clock::block_on;
use crate::folders::{BytesSource, MemoryFolder, digest_of};
use crate::machine::Machine;
use crate::messages::Collected;
use crate::pairing;
use crate::runner::Supplies;
use crate::sim::{Sim, poll_until, within};

use super::peer::NOW;
use super::support::{
    StrErr, binding, field, io_error, main_binding, pair, pair_both, record_pair,
};

/// The product's guest declaration changes no decision the crate makes, so the crate keeps the
/// name alone.
pub(super) fn label(text: &str) -> Result<Label, String> {
    Label::new(text).str_err()
}

pub(super) fn person(name: &str) -> Result<PersonName, String> {
    PersonName::new(name).str_err()
}

fn question(peer: &Machine, assistant: &Label, capability: Capability) -> Question {
    Question {
        speaker: Speaker::Authenticated(peer.fingerprint()),
        pair: pair(peer, assistant),
        capability,
    }
}

pub(super) fn refused(decision: Decision) -> Result<Refusal, String> {
    match decision {
        Decision::Refused { refusal } => Ok(refusal),
        Decision::Allowed { right } => Err(format!(
            "the decision allowed `{}` instead of refusing",
            right.capability()
        )),
    }
}

fn rights_on_file(
    rights: &Rights,
    pair: &Pair,
) -> Result<Vec<mahbot_peers::internals::peer::Right>, String> {
    rights.rights(pair).str_err()
}

fn default_right(returned: &Restored) -> Result<mahbot_peers::internals::peer::Right, String> {
    match &returned.default {
        DefaultAct::Held(right) => Ok(right.clone()),
        other => Err(format!(
            "the return did `{other:?}` instead of leaving the pair a right"
        )),
    }
}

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

pub(super) fn paired_to(sim: &Sim, assistant: &Label) -> Result<(Machine, Machine), String> {
    let (main, laptop) = paired_machines(sim)?;
    main.rights()?
        .bind(&laptop.fingerprint(), main_binding(assistant)?)
        .str_err()?;
    Ok((main, laptop))
}

pub(super) fn paired_machines(sim: &Sim) -> Result<(Machine, Machine), String> {
    let left = sim.machine().map_err(io_error)?;
    let right = sim.machine().map_err(io_error)?;
    pair_both(&left, &right)?;
    Ok((left, right))
}

pub(super) async fn wait_claim(
    sim: &Sim,
    store: &mahbot_peers::internals::peer::RecordStore,
    peer: &PeerId,
    named: Option<&Label>,
) -> Result<Claim, String> {
    poll_until(sim, Duration::from_secs(60), || {
        Ok(store
            .reread(peer)
            .ok()
            .flatten()
            .and_then(|record| record.claim())
            .filter(|claim| named.is_none_or(|named| claim.fact().assistant() == named)))
    })
    .await
}

fn acts(rights: &Rights) -> Result<Vec<Entry>, String> {
    rights::audit(rights).entries().str_err()
}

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

pub(crate) fn default_issues_write_to_me_and_nothing_else() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let rights = main.rights()?;
        let pair = pair(&laptop, &guest);
        let issued = mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &pair, NOW)
            .str_err()?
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
        // Every capability this build knows, not a list a fifth would slip past.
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

/// The byte a record carries is five for file ingress; four, six and nine are no capability at all.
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
        for unknown in [4u8, 6u8, 9u8] {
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

/// The default is issued when a pair comes into being and never re-created for that pair.
pub(crate) fn the_default_never_acts_again() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let rights = main.rights()?;
        let pair = pair(&laptop, &guest);
        rights
            .bind(&laptop.fingerprint(), main_binding(&guest)?)
            .str_err()?
            .ok_or("the default did not act for a new pair")?;
        if mahbot_peers::internals::peer::rights::on_acquaintance(
            &rights,
            &pair,
            NOW.plus(Duration::from_secs(1)),
        )
        .str_err()?
        .is_some()
        {
            return Err("the default acted a second time for the same pair".to_owned());
        }
        if rights_on_file(&rights, &pair)?.len() != 1 {
            return Err("the second acquaintance changed the rights on file".to_owned());
        }
        let at = NOW.plus(Duration::from_secs(2));
        let (later, later_moment) = main.rights_with_moment()?;
        later_moment.shift(Duration::from_secs(2));
        let egor = person("egor")?;
        let withdrawn = later
            .withdraw(&pair, Capability::WRITE, egor.clone())
            .str_err()?;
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
        .str_err()?
        .is_some()
        {
            return Err("the default re-created a right a person withdrew".to_owned());
        }
        let file = rights_on_file(&rights, &pair)?;
        if file.len() != 1 || file[0].withdrawn_at() != Some(at) {
            return Err("the withdrawn right did not stay on file as withdrawn".to_owned());
        }
        let other = label("other")?;
        let other_pair = Pair::new(laptop.fingerprint(), &other);
        rights
            .bind(&laptop.fingerprint(), main_binding(&other)?)
            .str_err()?
            .ok_or("the default did not act for a second new pair")?;
        rights
            .grant(
                &other_pair,
                Capability::WRITE,
                egor.clone(),
                Some(Duration::from_secs(10)),
            )
            .str_err()?;
        let after = NOW.plus(Duration::from_secs(11));
        if mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &other_pair, after)
            .str_err()?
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

pub(crate) fn a_right_withdrawn_refuses_the_next_question() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let guest = label("guest")?;
        let (main, laptop) = paired_to(&sim, &guest)?;
        let (rights, moment) = main.rights_with_moment()?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        rights
            .grant(&pair, Capability::WORK, egor.clone(), None)
            .str_err()?;
        let first = mahbot_peers::internals::peer::rights::decide(
            &rights,
            &question(&laptop, &guest, Capability::WORK),
            &NoFloor,
            NOW,
        )
        .str_err()?;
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
            .str_err()?;
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WORK),
                &NoFloor,
                at,
            )
            .str_err()?,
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
                egor.clone(),
                Some(Duration::from_secs(60)),
            )
            .str_err()?;
        let live = mahbot_peers::internals::peer::rights::decide(
            &rights,
            &question(&laptop, &guest, Capability::WORK),
            &NoFloor,
            NOW,
        )
        .str_err()?;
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
            .str_err()?,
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
        let again = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WORK),
                &NoFloor,
                after,
            )
            .str_err()?,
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
        .str_err()?;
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
            .grant(&pair, Capability::WORK, egor.clone(), None)
            .str_err()?;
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

        rights
            .grant(
                &pair,
                Capability::TAKE_FILES,
                egor,
                Some(Duration::from_secs(60)),
            )
            .str_err()?;
        let swept = mahbot_peers::internals::peer::rights::end_expired(
            &rights,
            later.plus(Duration::from_secs(120)),
        )
        .str_err()?;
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
        .str_err()?
            != 0
        {
            return Err("a second sweep recorded the same ending again".to_owned());
        }

        let oversized = person("egor")?;
        let before = acts(&rights)?.len();
        match rights.grant(
            &pair,
            Capability::WORK,
            oversized.clone(),
            Some(Duration::MAX),
        ) {
            Err(RightsError::TermTooLong { .. }) => {}
            other => {
                return Err(format!(
                    "an oversized term was answered {other:?}, not refused"
                ));
            }
        }
        if acts(&rights)?.len() != before {
            return Err("a refused oversized term wrote an audit row".to_owned());
        }
        let unchanged = only_right(&rights, &pair, Capability::WORK)?;
        if unchanged.expires_at().is_some()
            || mahbot_peers::internals::peer::rights::right_standing(&unchanged, NOW)
                != Standing::Live
        {
            return Err(format!(
                "a refused oversized term changed the right to {unchanged:?}"
            ));
        }

        let granted = rights
            .grant(
                &pair,
                Capability::WORK,
                oversized,
                Some(Duration::from_secs(61)),
            )
            .str_err()?;
        let end = granted
            .expires_at()
            .ok_or("the bounded grant wrote no expiry")?;
        let needle = end.unix_seconds().to_be_bytes();
        let mut bytes = main
            .storage()
            .read_record(&laptop.fingerprint())
            .str_err()?;
        let matches = bytes.windows(8).filter(|window| *window == needle).count();
        if matches != 1 {
            return Err(format!(
                "the record held {matches} copies of the right's expiry, not one"
            ));
        }
        let at = bytes
            .windows(8)
            .position(|window| window == needle)
            .ok_or("the right's expiry was not in its record")?;
        bytes[at..at + 8].copy_from_slice(&u64::MAX.to_be_bytes());
        main.storage()
            .write_record(&laptop.fingerprint(), &bytes)
            .str_err()?;
        let reopened = main.rights()?;
        let stored = only_right(&reopened, &pair, Capability::WORK)?;
        if stored.expires_at().is_some()
            || mahbot_peers::internals::peer::rights::right_standing(&stored, NOW) != Standing::Live
        {
            return Err(format!(
                "a stored out-of-range term read as {stored:?}, not a term that never ends"
            ));
        }
        if !reopened
            .live(&pair)
            .str_err()?
            .iter()
            .any(|right| right.capability() == Capability::WORK)
        {
            return Err("a stored out-of-range term did not read as live".to_owned());
        }
        let config = crate::runner::Runner::config(
            &sim,
            None,
            &main,
            main.root.path().to_owned(),
            crate::runner::Supplies::default(),
            None,
            None,
            mahbot_peers::peer::Limits::default(),
            mahbot_peers::peer::Transport::default(),
            sim.clock().runtime(),
        );
        if let Err(error) = mahbot_peers::peer::Machine::open(config) {
            return Err(format!(
                "a stored out-of-range term stopped the machine opening: {error}"
            ));
        }
        Ok(())
    })
}

pub(crate) fn the_hosts_floor_refuses_a_granted_right_and_the_grant_stays() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let guest = label("guest")?;
        let (main, laptop) = paired_to(&sim, &guest)?;
        let rights = main.rights()?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &pair, NOW).str_err()?;
        rights
            .grant(&pair, Capability::WORK, egor, None)
            .str_err()?;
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
            .str_err()?,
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
        let write = mahbot_peers::internals::peer::rights::decide(
            &rights,
            &question(&laptop, &guest, Capability::WRITE),
            &floor,
            NOW,
        )
        .str_err()?;
        if write.allowed().is_none() {
            return Err(format!(
                "the floor refused a right it does not name: {write:?}"
            ));
        }
        let no_right = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::PUT_FILES),
                &floor,
                NOW,
            )
            .str_err()?,
        )?;
        if no_right
            != (Refusal::NoRight {
                capability: Capability::PUT_FILES,
            })
        {
            return Err(format!(
                "a capability with no right refused as {no_right}, not for want of a right"
            ));
        }
        // The floor is asked which permission is at stake: it allows messages and refuses files.
        let scaffold = pairing::scaffold()?;
        let folder = MemoryFolder::new();
        let deliveries = Collected::new();
        let words = "this machine takes no files";
        let floor: Arc<dyn Floor> = Arc::new(|_: &Pair, capability: Capability| {
            (capability == Capability::PUT_FILES).then(|| words.to_owned())
        });
        let right_supplies = Supplies {
            floor,
            deliveries: Some(Arc::clone(&deliveries) as Arc<dyn mahbot_peers::peer::Deliveries>),
            folders: vec![(
                FolderName::new("shared").str_err()?,
                Arc::clone(&folder) as Arc<dyn Folder>,
            )],
            ..Supplies::default()
        };
        let (left_runner, right_runner) =
            pairing::paired(&scaffold, Supplies::default(), right_supplies).await?;
        let right_pair = Pair::new(
            scaffold.left.fingerprint(),
            &Label::new(pairing::RIGHT_ASSISTANT).str_err()?,
        );
        right_runner
            .machine
            .rights()
            .grant(&right_pair, Capability::PUT_FILES, person("egor")?, None)
            .str_err()?;
        left_runner
            .machine
            .send(&scaffold.right.fingerprint(), b"a word the floor allows")
            .str_err()?;
        poll_until(&scaffold.sim, Duration::from_secs(60), || {
            Ok((!deliveries.deliveries().is_empty()).then_some(()))
        })
        .await?;
        let folder_name = FolderName::new("shared").str_err()?;
        let file_name = FolderPath::new("a-file").str_err()?;
        let refused_write = within(
            &scaffold.sim,
            Duration::from_secs(60),
            left_runner.machine.write_file(
                &scaffold.right.fingerprint(),
                &folder_name,
                file_name,
                BytesSource::new(b"x".to_vec()),
                1,
                digest_of(b"x"),
            ),
        )
        .await?;
        if !matches!(
            refused_write,
            Err(FolderError::RefusedByPeer {
                step: Step::Floor,
                ..
            })
        ) {
            return Err(format!(
                "a folder write the floor refuses answered {refused_write:?}"
            ));
        }
        let entries = right_runner.machine.audit().entries().str_err()?;
        if !entries.iter().any(|entry| {
            matches!(
                &entry.act,
                Act::Refused {
                    capability,
                    refusal,
                    ..
                } if *capability == Capability::PUT_FILES && refusal_step(refusal) == Step::Floor
            )
        }) {
            return Err(
                "the floor's refusal of a folder write was not recorded naming the permission and the step"
                    .to_owned(),
            );
        }
        Ok(())
    })
}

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
            .str_err()?,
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
            .str_err()?;
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WORK),
                &NoFloor,
                NOW,
            )
            .str_err()?,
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
                .str_err()?,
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
                .str_err()?,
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

pub(crate) fn rights_survive_a_restart_of_both_machines() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let guest = label("guest")?;
        let (main, laptop) = paired_to(&sim, &guest)?;
        laptop
            .rights()?
            .bind(
                &main.fingerprint(),
                binding("laptop-account", "laptop-instance", &guest)?,
            )
            .str_err()?;
        let egor = person("egor")?;
        let pair_main = pair(&laptop, &guest);
        let pair_laptop = pair(&main, &guest);
        {
            let rights = main.rights()?;
            mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &pair_main, NOW)
                .str_err()?;
            rights
                .grant(&pair_main, Capability::WORK, egor.clone(), None)
                .str_err()?;
        }
        {
            let rights = laptop.rights()?;
            mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &pair_laptop, NOW)
                .str_err()?;
            rights
                .grant(&pair_laptop, Capability::WORK, egor, None)
                .str_err()?;
        }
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
        .str_err()?;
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
        .str_err()?;
        if laptop_answer.allowed().is_none() {
            return Err(format!(
                "the other reopened machine refused its own right: {laptop_answer:?}"
            ));
        }
        Ok(())
    })
}

pub(crate) fn withdrawing_trust_removes_the_rights() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let rights = main.rights()?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &pair, NOW).str_err()?;
        rights
            .grant(&pair, Capability::WORK, egor.clone(), None)
            .str_err()?;
        let removed = rights
            .withdraw_trust(&laptop.fingerprint(), egor.clone())
            .str_err()?;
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
            .str_err()?,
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
        if record.last_withdrawn_at() != Some(NOW) {
            return Err(format!(
                "the first withdrawal recorded {:?}, not {NOW}",
                record.last_withdrawn_at()
            ));
        }
        let before = main
            .storage()
            .read_record(&laptop.fingerprint())
            .map_err(io_error)?;
        let entries_before = entries.len();
        sim.clock().advance(Duration::from_secs(1)).await;
        let again = rights
            .withdraw_trust(&laptop.fingerprint(), egor)
            .str_err()?;
        if again != 0 {
            return Err(format!(
                "the repeated withdrawal removed {again} rights, not none"
            ));
        }
        let after = main
            .storage()
            .read_record(&laptop.fingerprint())
            .map_err(io_error)?;
        if after != before {
            return Err("the repeated withdrawal rewrote the record".to_owned());
        }
        let entries = acts(&rights)?;
        if entries.len() != entries_before {
            return Err(format!(
                "the repeated withdrawal wrote {} audit rows, not none",
                entries.len() - entries_before
            ));
        }
        let record = main
            .reopen_records()?
            .get(&laptop.fingerprint())
            .ok_or("the withdrawn machine's record vanished")?;
        if record.last_withdrawn_at() != Some(NOW) {
            return Err(format!(
                "the repeated withdrawal moved the last withdrawal to {:?}, not {NOW}",
                record.last_withdrawn_at()
            ));
        }
        Ok(())
    })
}

pub(crate) fn restoring_trust_reissues_only_the_default() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let (rights, moment) = main.rights_with_moment()?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &pair, NOW).str_err()?;
        rights
            .grant(&pair, Capability::WORK, egor.clone(), None)
            .str_err()?;
        rights
            .withdraw_trust(&laptop.fingerprint(), egor.clone())
            .str_err()?;
        let at = NOW.plus(Duration::from_secs(1));
        moment.shift(Duration::from_secs(1));
        let returned = rights.restore_trust(&pair, egor.clone()).str_err()?;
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
            .str_err()?,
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

pub(crate) fn a_withdrawal_removes_the_file_grant_and_a_return_does_not_reissue_it()
-> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let (rights, moment) = main.rights_with_moment()?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &pair, NOW).str_err()?;
        rights
            .grant(&pair, Capability::PUT_FILES, egor.clone(), None)
            .str_err()?;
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
            .str_err()?;
        if removed != 2 {
            return Err(format!(
                "the withdrawal removed {removed} rights, not the two on file"
            ));
        }
        let at = NOW.plus(Duration::from_secs(1));
        moment.shift(Duration::from_secs(1));
        let returned = rights.restore_trust(&pair, egor.clone()).str_err()?;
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

/// A half-written last entry is a torn tail, not corruption: opening cuts the file back to the
/// last whole entry.
pub(crate) fn the_audit_discards_a_torn_tail() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let guest = label("guest")?;
        record_pair(&machine.records(), &peer)?;
        mahbot_peers::internals::peer::rights::on_acquaintance(
            &machine.rights()?,
            &pair(&peer, &guest),
            NOW,
        )
        .str_err()?;
        let storage = machine.storage();
        let log = machine.audit()?;
        if log.entries().str_err()?.len() != 1 {
            return Err("the one act did not leave one entry".to_owned());
        }
        let whole = storage.read_audit().map_err(io_error)?;
        let mut torn = whole.clone();
        torn.extend_from_slice(&40u32.to_be_bytes());
        torn.extend_from_slice(&[0x01, 0x02, 0x03]);
        storage.write_audit(&torn).map_err(io_error)?;
        let reopened = machine.audit()?;
        let entries = reopened.entries().str_err()?;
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

#[cfg(unix)]
pub(crate) fn the_audit_is_private_to_the_account() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        machine.audit()?;
        let path = mahbot_peers::peer::paths::audit(machine.root.path());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .map_err(io_error)?;
        let log = machine.storage().audit().str_err()?;
        let damage = mahbot_peers::internals::peer::audit::damage(&log);
        let error = match damage.into_iter().next() {
            Some(error) => error,
            None => {
                return Err("a log another account can read was opened without a report".to_owned());
            }
        };
        match &error {
            AuditError::Insecure { path: named, .. } if named.as_path() == path.as_path() => {}
            other => {
                return Err(format!("the open reported `{other}`, not insecure"));
            }
        }
        if !error.to_string().contains(&path.display().to_string()) {
            return Err(format!("the report does not name the file: {error}"));
        }
        if !matches!(log.entries(), Err(AuditError::Insecure { .. })) {
            return Err("a log another account can read was read as entries".to_owned());
        }
        std::fs::remove_file(&path).map_err(io_error)?;
        std::fs::create_dir(&path).map_err(io_error)?;
        let directory_log = machine.storage().audit().str_err()?;
        let reports = mahbot_peers::internals::peer::audit::damage(&directory_log);
        let said = reports.first().map(ToString::to_string).unwrap_or_default();
        if !said.contains("is not a regular file") || !said.contains("deleting this file") {
            return Err(format!(
                "a directory at audit.log was reported as `{said}`, not as a non-regular file \
                 with its deletion repair"
            ));
        }
        let read = directory_log
            .entries()
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();
        if !read.contains("is not a regular file") || !read.contains("deleting this file") {
            return Err(format!(
                "reading a directory at audit.log answered `{read}`, not as a non-regular file \
                 with its deletion repair"
            ));
        }
        Ok(())
    })
}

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
            .str_err()?,
        )?);
        refusals.push(refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&stranger, &guest, Capability::WORK),
                &NoFloor,
                NOW,
            )
            .str_err()?,
        )?);
        refusals.push(refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::PUT_FILES),
                &NoFloor,
                NOW,
            )
            .str_err()?,
        )?);
        rights
            .grant(&pair, Capability::TAKE_FILES, egor.clone(), None)
            .str_err()?;
        rights
            .withdraw(&pair, Capability::TAKE_FILES, egor.clone())
            .str_err()?;
        refusals.push(refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::TAKE_FILES),
                &NoFloor,
                NOW.plus(Duration::from_secs(2)),
            )
            .str_err()?,
        )?);
        rights
            .grant(
                &pair,
                Capability::WORK,
                egor.clone(),
                Some(Duration::from_secs(10)),
            )
            .str_err()?;
        refusals.push(refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WORK),
                &NoFloor,
                NOW.plus(Duration::from_secs(14)),
            )
            .str_err()?,
        )?);
        rights
            .grant(&pair, Capability::WRITE, egor, None)
            .str_err()?;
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
            .str_err()?,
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

pub(crate) fn the_audit_records_every_act() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let (rights, moment) = main.rights_with_moment()?;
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
            .grant(&pair, Capability::WORK, egor.clone(), None)
            .str_err()?;
        mahbot_peers::internals::peer::rights::decide(
            &rights,
            &question(&laptop, &guest, Capability::PUT_FILES),
            &NoFloor,
            refused_at,
        )
        .str_err()?;
        moment.shift(Duration::from_secs(2));
        rights
            .grant(
                &pair,
                Capability::TAKE_FILES,
                egor.clone(),
                Some(Duration::from_secs(10)),
            )
            .str_err()?;
        mahbot_peers::internals::peer::rights::decide(
            &rights,
            &question(&laptop, &guest, Capability::TAKE_FILES),
            &NoFloor,
            ended_at,
        )
        .str_err()?;
        moment.shift(Duration::from_secs(12));
        rights
            .grant(&pair, Capability::PUT_FILES, egor.clone(), None)
            .str_err()?;
        moment.shift(Duration::from_secs(1));
        rights
            .withdraw(&pair, Capability::PUT_FILES, egor.clone())
            .str_err()?;
        moment.shift(Duration::from_secs(1));
        rights
            .withdraw_trust(&laptop.fingerprint(), egor.clone())
            .str_err()?;
        moment.shift(Duration::from_secs(1));
        rights.restore_trust(&pair, egor.clone()).str_err()?;
        let store = main.records();
        for _ in 0..3 {
            store.record_failure(&laptop.fingerprint()).str_err()?;
        }
        moment.shift(Duration::from_secs(1));
        rights
            .clear_attempt_lock(&laptop.fingerprint(), egor.clone())
            .str_err()?;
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
                        capability: Capability::PUT_FILES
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
                if *by == egor && *capability == Capability::PUT_FILES)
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

pub(crate) fn a_right_for_an_unknown_capability_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let main = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let guest = label("guest")?;
        let store = main.records();
        record_pair(&store, &peer)?;
        let pair = pair(&peer, &guest);
        let rights = main.rights()?;
        mahbot_peers::internals::peer::rights::on_acquaintance(&rights, &pair, NOW).str_err()?;
        let crafted = craft_unknown_capability(&main, &peer.fingerprint(), &guest)?;
        drop(rights);
        drop(store);

        let storage = main.storage();
        let path = mahbot_peers::peer::paths::record(main.root.path(), &peer.fingerprint());
        let planted = storage.read_record(&peer.fingerprint()).map_err(io_error)?;
        let store = main.root.records_typed().str_err()?;
        if store.get(&peer.fingerprint()).is_some() {
            return Err("the malformed record was loaded into the store".to_owned());
        }
        match store.reread(&peer.fingerprint()) {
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

/// A grant is written to the log before the record changes.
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
            .grant(&pair, Capability::WORK, egor.clone(), None)
            .str_err()?;
        main.storage()
            .set_records_dir_mode(0o555)
            .map_err(io_error)?;
        let refused = rights.grant(&pair, Capability::PUT_FILES, egor, None);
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
        let entries = acts(&rights)?;
        let last = entries.last().ok_or("the failed grant left no entry")?;
        match &last.act {
            Act::Granted {
                capability, kind, ..
            } if *capability == Capability::PUT_FILES && *kind == GrantKind::Created => {}
            other => {
                return Err(format!(
                    "the log's last entry is {other:?}, not the grant whose write failed"
                ));
            }
        }
        let file = rights_on_file(&rights, &pair)?;
        if file
            .iter()
            .any(|right| right.capability() == Capability::PUT_FILES)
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
        let refused = rights.grant(&pair, Capability::WORK, egor.clone(), None);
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
            .grant(&pair, Capability::WORK, egor, None)
            .str_err()?;
        if !rights_on_file(&rights, &pair)?
            .iter()
            .any(|right| right.capability() == Capability::WORK)
        {
            return Err("the same grant did not land once the lock was released".to_owned());
        }
        Ok(())
    })
}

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
            .str_err()?
            .ok_or("the first binding did not issue the default")?;
        rights
            .grant(&pair_alpha, Capability::WORK, egor, None)
            .str_err()?;
        let at = NOW.plus(Duration::from_secs(1));
        rights
            .bind(&laptop.fingerprint(), main_binding(&beta)?)
            .str_err()?
            .ok_or("the new binding did not issue the default")?;
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &alpha, Capability::WORK),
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
                ..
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
        .str_err()?;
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

#[cfg(unix)]
pub(crate) fn the_audit_rechecks_privacy_on_every_append() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let egor = person("egor")?;
        record_pair(&machine.records(), &peer)?;
        let log = machine.audit()?;
        let audit_path = mahbot_peers::peer::paths::audit(machine.root.path());
        let moment = crate::messages::layer_moment(machine.clock.clone());
        let rights = mahbot_peers::internals::peer::rights::new(
            machine.records(),
            log.clone(),
            Arc::clone(&moment) as Arc<dyn mahbot_peers::peer::Moment>,
        );
        let admin = label("admin")?;
        let pair = pair(&peer, &admin);
        let grant = |capability| rights.grant(&pair, capability, egor.clone(), None);
        grant(Capability::WORK).str_err()?;
        std::fs::set_permissions(&audit_path, std::fs::Permissions::from_mode(0o644))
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
            AuditError::Insecure { path: named, .. } if named.as_path() == audit_path.as_path() => {
            }
            other => {
                return Err(format!("the append refused as `{other}`, not as insecure"));
            }
        }
        if !error
            .to_string()
            .contains(&audit_path.display().to_string())
        {
            return Err(format!("the refusal does not name the file: {error}"));
        }
        std::fs::set_permissions(&audit_path, std::fs::Permissions::from_mode(0o600))
            .map_err(io_error)?;
        let at = NOW.plus(Duration::from_secs(2));
        moment.shift(Duration::from_secs(1));
        grant(Capability::TAKE_FILES).str_err()?;
        let entries = log.entries().str_err()?;
        if !entries.iter().any(|entry| entry.at == at) {
            return Err("the append after the mode was restored is not in the log".to_owned());
        }
        Ok(())
    })
}

/// A create cut inside the header leaves the header's own prefix; bytes that are not that prefix
/// are corruption.
pub(crate) fn the_audit_repairs_a_torn_header() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let egor = person("egor")?;
        let storage = machine.storage();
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
        record_pair(&machine.records(), &peer)?;
        let at = NOW;
        mahbot_peers::internals::peer::rights::new(
            machine.records(),
            reopened.clone(),
            crate::messages::layer_moment(machine.clock.clone()),
        )
        .grant(&pair(&peer, &label("admin")?), Capability::WORK, egor, None)
        .str_err()?;
        let entries = reopened.entries().str_err()?;
        if !entries.iter().any(|entry| entry.at == at) {
            return Err("the entry appended after the repair is not in the log".to_owned());
        }
        let placeholder_at = b"mahbot-peer-audit".len();
        if header.get(placeholder_at) != Some(&1) {
            return Err(format!(
                "the log's header wrote placeholder {:?}, not 1",
                header.get(placeholder_at)
            ));
        }
        let mut wrong = header.clone();
        if let Some(byte) = wrong.get_mut(placeholder_at) {
            *byte = byte.wrapping_add(1);
        } else {
            return Err("the log's header is shorter than its magic".to_owned());
        }
        storage.write_audit(&wrong).map_err(io_error)?;
        let wrong_log = storage.audit().str_err()?;
        let reports = mahbot_peers::internals::peer::audit::damage(&wrong_log);
        if !reports.is_empty() {
            return Err(format!(
                "a log with another placeholder byte was reported as `{reports:?}`, not undamaged"
            ));
        }
        if storage.read_audit().map_err(io_error)? != wrong {
            return Err("reading the log with another placeholder byte rewrote it".to_owned());
        }
        let mut short = b"mahbot-peer-audit".to_vec();
        short.push(wrong[placeholder_at]);
        storage.write_audit(&short).map_err(io_error)?;
        let short_log = storage.audit().str_err()?;
        let reports = mahbot_peers::internals::peer::audit::damage(&short_log);
        match reports.as_slice() {
            [error @ AuditError::Malformed { path, detail }] => {
                if path.file_name().and_then(|name| name.to_str()) != Some("audit.log") {
                    return Err(format!(
                        "a short header was refused without naming its path: {}",
                        path.display()
                    ));
                }
                if !detail.contains("shorter than the log's header and is not its start") {
                    return Err(format!(
                        "a short header was refused as `{detail}`, not as a header short of its \
                         start"
                    ));
                }
                if !error
                    .to_string()
                    .contains("the repair is deleting this file")
                {
                    return Err(format!(
                        "a short header was refused without its deletion repair: {error}"
                    ));
                }
            }
            other => {
                return Err(format!(
                    "a short header was reported as `{other:?}`, not as malformed"
                ));
            }
        }
        if storage.read_audit().map_err(io_error)? != short {
            return Err("the short header was rewritten".to_owned());
        }
        storage.write_audit(b"garbage").map_err(io_error)?;
        let garbage_log = storage.audit().str_err()?;
        let reports = mahbot_peers::internals::peer::audit::damage(&garbage_log);
        match reports.as_slice() {
            [error @ AuditError::Malformed { path, detail }] => {
                if path.file_name().and_then(|name| name.to_str()) != Some("audit.log") {
                    return Err(format!(
                        "a file that is not the log's header was refused without naming its path: {}",
                        path.display()
                    ));
                }
                if !detail.contains("shorter than the log's header")
                    || !error
                        .to_string()
                        .contains("the repair is deleting this file")
                {
                    return Err(format!(
                        "a file that is not the log's header was refused without its repair: \
                         {error}"
                    ));
                }
            }
            other => {
                return Err(format!(
                    "a file that is not the log's header was reported as `{other:?}`, not as \
                    malformed"
                ));
            }
        }
        let runner = crate::runner::Runner::bare(
            &sim,
            None,
            &machine,
            Some(binding("left-account", "left-instance", &label("left")?)?),
        )?;
        runner.run();
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        let trouble = runner
            .state()
            .trouble
            .ok_or("a damaged audit did not stop the machine from opening or was not reported")?;
        let said = trouble.to_string();
        if !said.contains("audit.log") || !said.contains("the repair is deleting this file") {
            return Err(format!(
                "a damaged audit was reported as `{said}`, not naming the file and its repair"
            ));
        }
        machine.storage().remove_audit().map_err(io_error)?;
        sim.clock().advance(Duration::from_secs(35)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        if let Some(trouble) = runner.state().trouble
            && trouble.to_string().contains("audit.log")
        {
            return Err(format!(
                "deleting the damaged audit left its report behind: {trouble}"
            ));
        }
        Ok(())
    })
}

pub(crate) fn an_audit_entry_this_build_does_not_write_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let storage = machine.storage();
        machine.audit()?;
        let header = storage.read_audit().map_err(io_error)?;
        let name = label("admin")?;
        let mut label_body = u16::try_from(name.as_str().len())
            .map_err(|_| "the label is too long to frame".to_owned())?
            .to_be_bytes()
            .to_vec();
        label_body.extend_from_slice(name.as_str().as_bytes());
        let mut after_label = label_body.clone();
        after_label.push(0); // one byte after the value
        let grant = |capability: u8, label: &[u8], twice: bool| -> Vec<u8> {
            let mut act = vec![1u8]; // a grant
            act.extend(field(0x01, peer.fingerprint().as_bytes()));
            act.extend(field(0x02, label));
            act.extend(field(0x03, &[capability]));
            act.extend(field(0x04, &[1u8])); // the default issuer
            if twice {
                act.extend(field(0x04, &[1u8]));
            }
            act.extend(field(0x0b, &[1u8])); // created
            act
        };
        for (what, act, named) in [
            (
                "a grant with bytes after its label's value",
                grant(1, &after_label, false),
                "has bytes after its label",
            ),
            (
                "a grant whose capability byte is 9",
                grant(9, &label_body, false),
                "is 9, which is not one this build knows",
            ),
            (
                "a grant carrying its issuer field twice",
                grant(1, &label_body, true),
                "appears twice",
            ),
        ] {
            let mut entry = field(0x01, &NOW.unix_seconds().to_be_bytes());
            entry.extend(field(0x02, &act));
            let mut file = header.clone();
            file.extend_from_slice(
                &u32::try_from(entry.len())
                    .map_err(|_| "the entry is too long to frame".to_owned())?
                    .to_be_bytes(),
            );
            file.extend_from_slice(&entry);
            storage.write_audit(&file).map_err(io_error)?;
            match storage.audit().and_then(|log| log.entries()) {
                Err(AuditError::Malformed { detail, .. }) => {
                    if !detail.contains(named) {
                        return Err(format!("{what} was refused as `{detail}`, not `{named}`"));
                    }
                }
                Ok(entries) => {
                    return Err(format!(
                        "{what} was read as {:?}, not refused",
                        entries.last().map(|entry| &entry.act)
                    ));
                }
                Err(other) => {
                    return Err(format!("{what} refused as `{other}`, not as malformed"));
                }
            }
        }
        Ok(())
    })
}

/// The log's fixed header: the magic, the placeholder byte, the generation, the two gave-way
/// counters, the two part budgets and the reserved bytes.
pub(super) const AUDIT_HEADER: usize = mahbot_peers::internals::peer::audit::HEADER_LEN;

/// The smallest part the header accepts: one whole entry and its length word.
pub(super) const LEAST_PART: u64 = MAX_ENTRY_BYTES as u64 + 4;

pub(super) const SMALL_LOG_BYTES: u64 = AUDIT_HEADER as u64 + 2 * LEAST_PART;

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

pub(super) fn empty_log() -> Vec<u8> {
    mahbot_peers::internals::peer::audit::empty(PERSON_BUDGET, PEER_BUDGET)
}

pub(super) fn small_log(machine: &Machine) -> Result<(), String> {
    match machine.storage().remove_audit() {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.to_string()),
    }
    mahbot_peers::internals::peer::audit::open_with(machine.root.path(), LEAST_PART, LEAST_PART)
        .map(|_| ())
        .str_err()
}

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
    .str_err()?
    {
        Decision::Refused { .. } => Ok(()),
        Decision::Allowed { right } => Err(format!(
            "the pair was allowed `{}`, so the refusal the log was to hold was never written",
            right.capability()
        )),
    }
}

pub(crate) fn a_full_log_makes_room_and_a_peer_keeps_to_its_own() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let other = sim.machine().map_err(io_error)?;
        record_pair(&main.records(), &other)?;
        let guest = label("guest")?;
        let pair = pair(&laptop, &guest);
        let others = super::support::pair(&other, &guest);
        let egor = person("egor")?;
        let at = NOW;
        small_log(&main)?;
        let (rights, moment) = main.rights_with_moment()?;
        rights
            .grant(&pair, Capability::WORK, egor.clone(), None)
            .str_err()?;
        refuse_one(&main, &other, &guest, Capability::WORK)?;
        refuse_one(&main, &laptop, &guest, Capability::PUT_FILES)?;
        let log = main.audit()?;
        let held = log.removed().str_err()?;
        if held != (mahbot_peers::internals::peer::audit::Removed::default()) {
            return Err(format!("a log that has given nothing away reads {held:?}"));
        }
        fill_log(&main, SMALL_LOG_BYTES)?;
        refuse_one(&main, &laptop, &guest, Capability::PUT_FILES)?;
        let removed = log.removed().str_err()?;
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
        let entries = log.entries().str_err()?;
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
        let granted_at = at.plus(Duration::from_secs(1));
        moment.shift(Duration::from_secs(1));
        rights
            .grant(&pair, Capability::TAKE_FILES, egor, None)
            .str_err()?;
        let after = log.removed().str_err()?;
        if after.person != 0 {
            return Err(format!(
                "a person's own act pushed {} of their acts out of the log",
                after.person
            ));
        }
        let entries = log.entries().str_err()?;
        if !entries
            .iter()
            .any(|entry| entry.at == granted_at && matches!(&entry.act, Act::Granted { .. }))
        {
            return Err("a person's grant with the peer-driven part full left no entry".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn a_log_over_its_cap_is_brought_back_under_it() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        small_log(&main)?;
        let (rights, moment) = main.rights_with_moment()?;
        rights
            .grant(&pair, Capability::WORK, egor.clone(), None)
            .str_err()?;
        refuse_one(&main, &laptop, &guest, Capability::PUT_FILES)?;
        let log = main.audit()?;
        fill_log(&main, SMALL_LOG_BYTES + LEAST_PART)?;
        let over = main.storage().read_audit().map_err(io_error)?.len() as u64;
        if over <= SMALL_LOG_BYTES {
            return Err(format!(
                "the fill left the log at {over} bytes, not over the {SMALL_LOG_BYTES} its header \
                 states"
            ));
        }
        let granted_at = NOW.plus(Duration::from_secs(1));
        moment.shift(Duration::from_secs(1));
        rights
            .grant(&pair, Capability::TAKE_FILES, egor, None)
            .str_err()?;
        let after = main.storage().read_audit().map_err(io_error)?.len() as u64;
        if after > SMALL_LOG_BYTES {
            return Err(format!(
                "the log is {after} bytes after an append, past the {SMALL_LOG_BYTES} its header \
                 states"
            ));
        }
        let removed = log.removed().str_err()?;
        if removed.peer == 0 {
            return Err("bringing the log back under its cap counted nothing given way".to_owned());
        }
        if removed.person != 0 {
            return Err(format!(
                "bringing the log back under its cap pushed {} of a person's acts out",
                removed.person
            ));
        }
        let entries = log.entries().str_err()?;
        if !entries
            .iter()
            .any(|entry| entry.at == granted_at && matches!(&entry.act, Act::Granted { .. }))
        {
            return Err("the person's act that made room left no entry".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn a_missing_log_reads_as_empty_and_is_recreated() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        let (rights, moment) = main.rights_with_moment()?;
        rights
            .grant(&pair, Capability::WORK, egor.clone(), None)
            .str_err()?;
        let log = main.audit()?;
        if log.entries().str_err()?.is_empty() {
            return Err("the log the grant was written to holds nothing".to_owned());
        }
        main.storage().remove_audit().map_err(io_error)?;
        if !log.entries().str_err()?.is_empty() {
            return Err("a log that is not there was read as holding entries".to_owned());
        }
        let removed = log.removed().str_err()?;
        if removed != mahbot_peers::internals::peer::audit::Removed::default() {
            return Err(format!(
                "a log that is not there reads {removed:?} given away"
            ));
        }
        let at = NOW.plus(Duration::from_secs(1));
        moment.shift(Duration::from_secs(1));
        rights
            .grant(&pair, Capability::TAKE_FILES, egor.clone(), None)
            .str_err()?;
        let entries = log.entries().str_err()?;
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
        let long = NOW.plus(Duration::from_secs(2));
        let floor = |_: &Pair, _: Capability| Some("x".repeat(600));
        refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, Capability::WORK),
                &floor,
                long,
            )
            .str_err()?,
        )?;
        main.storage().remove_audit().map_err(io_error)?;
        let (other, other_moment) = main.rights_with_moment()?;
        other_moment.shift(Duration::from_secs(3));
        for _ in 0..8u64 {
            other
                .grant(&pair, Capability::WORK, egor.clone(), None)
                .str_err()?;
            other_moment.shift(Duration::from_secs(1));
        }
        let last = NOW.plus(Duration::from_secs(20));
        moment.shift(Duration::from_secs(19));
        rights
            .grant(&pair, Capability::TAKE_FILES, egor, None)
            .str_err()?;
        let entries = log.entries().str_err()?;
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

pub(crate) fn a_torn_tail_past_the_cap_is_cut_before_the_cap_is_judged() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        record_pair(&machine.records(), &peer)?;
        let rights = machine.rights()?;
        rights
            .grant(
                &pair(&peer, &label("admin")?),
                Capability::WORK,
                person("egor")?,
                None,
            )
            .str_err()?;
        fill_log(&machine, MAX_LOG_BYTES)?;
        let storage = machine.storage();
        let before = storage.read_audit().map_err(io_error)?.len() as u64;
        if before > MAX_LOG_BYTES {
            return Err("the fill took the log past its cap".to_owned());
        }
        // A write that stopped inside its body: a length word naming one byte more than the room
        // that was left.
        let room = MAX_LOG_BYTES - before;
        let claim = u32::try_from(room + 1).unwrap_or(u32::MAX);
        let mut torn = storage.read_audit().map_err(io_error)?;
        torn.extend_from_slice(&claim.to_be_bytes());
        torn.extend(std::iter::repeat_n(0u8, usize::try_from(room).unwrap_or(0)));
        storage.write_audit(&torn).map_err(io_error)?;
        if (storage.read_audit().map_err(io_error)?.len() as u64) <= MAX_LOG_BYTES {
            return Err("the torn write did not take the log past its cap".to_owned());
        }
        let log = machine.audit()?;
        let entries = log.entries().str_err()?;
        if entries.is_empty() {
            return Err("the repaired log holds no entry".to_owned());
        }
        let after = storage.read_audit().map_err(io_error)?.len() as u64;
        if after > MAX_LOG_BYTES {
            return Err(format!("the repaired log still holds {after} bytes"));
        }
        Ok(())
    })
}

pub(crate) fn an_append_cuts_a_torn_tail_left_by_another_process() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let egor = person("egor")?;
        record_pair(&machine.records(), &peer)?;
        let pair = pair(&peer, &label("admin")?);
        let log = machine.audit()?;
        let second = machine.audit()?;
        mahbot_peers::internals::peer::rights::new(
            machine.records(),
            log.clone(),
            crate::messages::layer_moment(machine.clock.clone()),
        )
        .grant(&pair, Capability::WORK, egor.clone(), None)
        .str_err()?;
        let storage = machine.storage();
        let whole = storage.read_audit().map_err(io_error)?;
        let mut torn = whole.clone();
        torn.extend_from_slice(&40u32.to_be_bytes());
        torn.extend_from_slice(&[0x01, 0x02, 0x03]);
        storage.write_audit(&torn).map_err(io_error)?;
        let at = NOW.plus(Duration::from_secs(1));
        let second_moment = crate::messages::layer_moment(machine.clock.clone());
        second_moment.shift(Duration::from_secs(1));
        mahbot_peers::internals::peer::rights::new(
            machine.records(),
            second.clone(),
            second_moment,
        )
        .grant(&pair, Capability::TAKE_FILES, egor, None)
        .str_err()?;
        let entries = second.entries().str_err()?;
        if entries.len() != 2 {
            return Err(format!(
                "the log holds {} entries after the tear was cut, not the two real ones",
                entries.len()
            ));
        }
        if !entries.iter().any(|entry| entry.at == at) {
            return Err("the append after the tear is not in the log".to_owned());
        }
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
