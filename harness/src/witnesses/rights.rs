//! The connection level and the rights: the binding, the claim, the product's right names, the
//! host's floor, withdrawal and return.

use std::sync::Arc;
use std::time::Duration;

use mahbot_peers::identity::PeerId;
use mahbot_peers::internals::peer::{
    Claim, Decision, Label, NoFloor, Operation, Pair, PersonName, Question, RecordError, Refusal,
    Rights, RightsConfig, RightsConfigError, RightsError, Speaker, Standing, Step,
};
use mahbot_peers::internals::peer::{keys, refusal_step};
use mahbot_peers::peer::{
    ActionAnswer, ActionId, Floor, Folder, FolderError, FolderName, FolderPath,
    MAX_RIGHT_NAME_BYTES, MAX_RIGHTS, MachineError, Retry, RightName, RightNameError, StreamError,
    StreamHandler,
};

use crate::clock::block_on;
use crate::folders::{BytesSource, MemoryFolder, digest_of};
use crate::machine::Machine;
use crate::messages::Collected;
use crate::pairing;
use crate::runner::Supplies;
use crate::sim::{Sim, poll_until, within};

use super::peer::{NOW, Shown};
use super::support::{Captured, StrErr, binding, io_error, main_binding, named, pair, pair_both};

/// The product's guest declaration changes no decision the crate makes, so the crate keeps the
/// name alone.
pub(super) fn label(text: &str) -> Result<Label, String> {
    Label::new(text).str_err()
}

pub(super) fn person(name: &str) -> Result<PersonName, String> {
    PersonName::new(name).str_err()
}

fn question(peer: &Machine, label: &Label, right: RightName) -> Result<Question, String> {
    Ok(Question {
        speaker: Speaker::Authenticated(peer.fingerprint()),
        pair: pair(peer, label),
        operation: crate::rights::operation_for(&right)?,
    })
}

pub(super) fn refused(decision: Decision) -> Result<Refusal, String> {
    match decision {
        Decision::Refused { refusal } => Ok(refusal),
        Decision::Allowed { right } => Err(format!(
            "the decision allowed `{}` instead of refusing",
            right.name()
        )),
    }
}

fn rights_on_file(
    rights: &Rights,
    pair: &Pair,
) -> Result<Vec<mahbot_peers::internals::peer::Right>, String> {
    rights.rights(pair).str_err()
}

fn only_right(
    rights: &Rights,
    pair: &Pair,
    right: RightName,
) -> Result<mahbot_peers::internals::peer::Right, String> {
    rights_on_file(rights, pair)?
        .into_iter()
        .find(|stored| stored.name() == &right)
        .ok_or_else(|| format!("no `{right}` right is on file"))
}

pub(super) fn paired_to(sim: &Sim, label: &Label) -> Result<(Machine, Machine), String> {
    let (main, laptop) = paired_machines(sim)?;
    main.rights()?
        .bind(&laptop.fingerprint(), main_binding(label)?)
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
            .filter(|claim| named.is_none_or(|named| claim.fact().label() == named)))
    })
    .await
}

pub(crate) fn default_issues_write_to_me_and_nothing_else() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let rights = main.rights()?;
        let pair = pair(&laptop, &guest);
        // Pairing grants nothing.
        if !rights_on_file(&rights, &pair)?.is_empty() {
            return Err("pairing issued a right by itself".to_owned());
        }
        // Binding grants nothing.
        rights
            .bind(&laptop.fingerprint(), main_binding(&guest)?)
            .str_err()?;
        if !rights_on_file(&rights, &pair)?.is_empty() {
            return Err("binding issued a right by itself".to_owned());
        }
        // A claim grants nothing.
        let (claimer, bound) = paired_machines(&sim)?;
        bound
            .rights()?
            .bind(&claimer.fingerprint(), binding(&guest)?)
            .str_err()?;
        let fact = bound
            .reopen_records()?
            .reread(&claimer.fingerprint())
            .str_err()?
            .and_then(|record| record.binding().map(|binding| binding.fact().encode()))
            .ok_or("the bound machine holds no binding fact")?
            .str_err()?;
        claimer
            .records()
            .record_claim(&fact, &claimer.records().epoch(&bound.fingerprint()))
            .str_err()?;
        let claim_pair = super::support::pair(&bound, &guest);
        if !rights_on_file(&claimer.rights()?, &claim_pair)?.is_empty() {
            return Err("the claim issued a right by itself".to_owned());
        }
        // An explicit person grant creates exactly the named right, and nothing else.
        let egor = person("egor")?;
        let issued = rights
            .grant(&pair, crate::rights::write(), egor.clone(), None)
            .str_err()?;
        if issued.name() != &crate::rights::write() {
            return Err(format!(
                "the person's grant issued `{}`, not `write to me`",
                issued.name()
            ));
        }
        if issued.issuer() != &egor {
            return Err(format!(
                "the person's grant is issued by `{}`",
                issued.issuer()
            ));
        }
        let file = rights_on_file(&rights, &pair)?;
        if file.len() != 1 {
            return Err(format!(
                "the explicit grant left {} rights on file, not one",
                file.len()
            ));
        }
        if file[0].name() != &crate::rights::write() {
            return Err(format!(
                "the explicit grant's one right is `{}`, not `write to me`",
                file[0].name()
            ));
        }
        for other in [
            crate::rights::take_files(),
            crate::rights::work(),
            crate::rights::put_files(),
        ] {
            if file.iter().any(|right| right.name() == &other) {
                return Err(format!("the grant issued `{other}` as well"));
            }
        }
        // Withdrawing trust and restoring it grants nothing either.
        rights
            .withdraw_trust(&laptop.fingerprint(), egor.clone())
            .str_err()?;
        rights.restore_trust(&pair, egor).str_err()?;
        if !rights_on_file(&rights, &pair)?.is_empty() {
            return Err("restoring trust reissued a right by itself".to_owned());
        }
        Ok(())
    })
}

/// The two file rights are distinct names, each guarding its own folder operations, and a right
/// name is a bounded printable ASCII label.
pub(crate) fn the_two_file_permissions_are_distinct() -> Result<(), String> {
    block_on(async {
        if MAX_RIGHT_NAME_BYTES != 64 || MAX_RIGHTS != 64 {
            return Err(format!(
                "the right bounds are {MAX_RIGHT_NAME_BYTES} bytes and {MAX_RIGHTS} names, not 64 \
                 and 64"
            ));
        }
        match RightName::new("") {
            Err(RightNameError::Empty) => {}
            other => return Err(format!("an empty right name answered {other:?}")),
        }
        match RightName::new("   ") {
            Err(RightNameError::Empty) => {}
            other => return Err(format!("a blank right name answered {other:?}")),
        }
        let too_long = "a".repeat(MAX_RIGHT_NAME_BYTES + 1);
        match RightName::new(&too_long) {
            Err(RightNameError::TooLong { bytes }) if bytes == too_long.len() => {}
            other => return Err(format!("an oversized right name answered {other:?}")),
        }
        match RightName::new("a\nb") {
            Err(RightNameError::Character { character: '\n' }) => {}
            other => return Err(format!("a right name with a newline answered {other:?}")),
        }
        match RightName::new("caf\u{e9}") {
            Err(RightNameError::Character {
                character: '\u{e9}',
            }) => {}
            other => return Err(format!("a non-ASCII right name answered {other:?}")),
        }
        let exact = RightName::new(&"b".repeat(MAX_RIGHT_NAME_BYTES)).str_err()?;
        if exact.as_str().len() != MAX_RIGHT_NAME_BYTES {
            return Err("a name at the byte bound did not keep its bytes".to_owned());
        }
        let put = crate::rights::put_files();
        let take = crate::rights::take_files();
        if put == take {
            return Err("the two file rights have the same name".to_owned());
        }
        if put.to_string() != "put files on me" || take.to_string() != "take files from me" {
            return Err(format!("the file rights read as `{put}` and `{take}`"));
        }

        // The standard mapping guards taking with one name and putting with the other.
        let sim = Sim::new().map_err(io_error)?;
        let guest = label("guest")?;
        let (main, laptop) = paired_to(&sim, &guest)?;
        let rights = main.rights()?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        rights
            .grant(&pair, take.clone(), egor.clone(), None)
            .str_err()?;
        let taken = mahbot_peers::internals::peer::rights::decide(
            &rights,
            &question(&laptop, &guest, take.clone())?,
            &NoFloor,
            NOW,
        )
        .str_err()?;
        if taken.allowed().is_none() {
            return Err(format!(
                "a granted take right did not allow taking: {taken:?}"
            ));
        }
        let put_refused = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, put.clone())?,
                &NoFloor,
                NOW,
            )
            .str_err()?,
        )?;
        if put_refused != (Refusal::NoRight { right: put.clone() }) {
            return Err(format!(
                "a put operation under only the take right refused as {put_refused}"
            ));
        }
        rights.grant(&pair, put.clone(), egor, None).str_err()?;
        let put_allowed = mahbot_peers::internals::peer::rights::decide(
            &rights,
            &question(&laptop, &guest, put.clone())?,
            &NoFloor,
            NOW,
        )
        .str_err()?;
        if put_allowed.allowed().is_none() {
            return Err(format!(
                "a granted put right did not allow putting: {put_allowed:?}"
            ));
        }
        // A take operation still needs the take right, which is a distinct row.
        let take_row = only_right(&rights, &pair, take)?;
        if take_row.name() != &crate::rights::take_files() {
            return Err("the take right on file is another name".to_owned());
        }
        if only_right(&rights, &pair, put)?.name() != &crate::rights::put_files() {
            return Err("the put right on file is another name".to_owned());
        }

        // The configuration refuses a duplicate name, more than MAX_RIGHTS names, and an
        // operation mapped to a name it did not declare.
        let open_error = |config: RightsConfig| -> Result<MachineError, String> {
            let machine = sim.machine().map_err(io_error)?;
            let built = crate::runner::Runner::config(
                &sim,
                None,
                &machine,
                machine.storage_handle(),
                Supplies {
                    rights: Some(config),
                    ..Supplies::default()
                },
                None,
                None,
                mahbot_peers::peer::Limits::default(),
                mahbot_peers::peer::Transport::default(),
                sim.clock().runtime(),
            );
            match mahbot_peers::peer::Machine::open(built) {
                Err(error) => Ok(error),
                Ok(_) => Err("a machine opened with an invalid rights configuration".to_owned()),
            }
        };
        let duplicate = RightsConfig::new()
            .right(crate::rights::write())
            .right(crate::rights::write());
        match open_error(duplicate)? {
            MachineError::RightsConfig(RightsConfigError::DuplicateRight { right })
                if right == crate::rights::write() => {}
            other => return Err(format!("a duplicate right name answered {other:?}")),
        }
        let mut many = RightsConfig::new();
        for index in 0..=MAX_RIGHTS {
            many = many.right(RightName::new(&format!("right-{index}")).str_err()?);
        }
        match open_error(many)? {
            MachineError::RightsConfig(RightsConfigError::TooManyRights { limit })
                if limit == MAX_RIGHTS => {}
            other => return Err(format!("more than {MAX_RIGHTS} rights answered {other:?}")),
        }
        let undeclared =
            RightsConfig::new().operation(Operation::ReceiveMessage, crate::rights::write());
        match open_error(undeclared)? {
            MachineError::RightsConfig(RightsConfigError::UndeclaredRight { operation, right })
                if operation == Operation::ReceiveMessage && right == crate::rights::write() => {}
            other => return Err(format!("an undeclared mapping answered {other:?}")),
        }
        Ok(())
    })
}

/// Repeated pairing, binding, claim arrival and trust restore never add a right, and no
/// automatic path re-creates one after a withdrawal or a term expiry.
pub(crate) fn the_default_never_acts_again() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let rights = main.rights()?;
        let pair = pair(&laptop, &guest);
        rights
            .bind(&laptop.fingerprint(), main_binding(&guest)?)
            .str_err()?;
        if !rights_on_file(&rights, &pair)?.is_empty() {
            return Err("binding issued a right by itself".to_owned());
        }
        rights
            .bind(&laptop.fingerprint(), main_binding(&guest)?)
            .str_err()?;
        if !rights_on_file(&rights, &pair)?.is_empty() {
            return Err("a repeated binding issued a right".to_owned());
        }
        let at = NOW.plus(Duration::from_secs(2));
        let (later, later_moment) = main.rights_with_moment()?;
        later_moment.shift(Duration::from_secs(2));
        let egor = person("egor")?;
        later
            .grant(&pair, crate::rights::write(), egor.clone(), None)
            .str_err()?;
        let withdrawn = later
            .withdraw(&pair, crate::rights::write(), egor.clone())
            .str_err()?;
        if withdrawn.withdrawn_at() != Some(at) {
            return Err(format!(
                "the withdrawal is dated {:?}, not {at}",
                withdrawn.withdrawn_at()
            ));
        }
        later
            .bind(&laptop.fingerprint(), main_binding(&guest)?)
            .str_err()?;
        let file = rights_on_file(&later, &pair)?;
        if file.len() != 1 || file[0].withdrawn_at() != Some(at) {
            return Err("a repeated binding re-created a right a person withdrew".to_owned());
        }
        // Restoring trust re-creates nothing either.
        later
            .withdraw_trust(&laptop.fingerprint(), egor.clone())
            .str_err()?;
        later.restore_trust(&pair, egor.clone()).str_err()?;
        if !rights_on_file(&later, &pair)?.is_empty() {
            return Err("restoring trust re-created a right a person withdrew".to_owned());
        }
        // A term that passed is not re-created by another binding.
        let other = label("other")?;
        let other_pair = Pair::new(laptop.fingerprint(), &other);
        rights
            .bind(&laptop.fingerprint(), main_binding(&other)?)
            .str_err()?;
        if !rights_on_file(&rights, &other_pair)?.is_empty() {
            return Err("a new binding issued a right by itself".to_owned());
        }
        rights
            .grant(
                &other_pair,
                crate::rights::write(),
                egor.clone(),
                Some(Duration::from_secs(10)),
            )
            .str_err()?;
        let after = NOW.plus(Duration::from_secs(11));
        rights
            .bind(&laptop.fingerprint(), main_binding(&other)?)
            .str_err()?;
        let file = rights_on_file(&rights, &other_pair)?;
        if file.len() != 1
            || !matches!(
                mahbot_peers::internals::peer::rights::right_standing(&file[0], after),
                Standing::Ended(_)
            )
        {
            return Err(format!("the ended right is {file:?}, not one ended row"));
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
            .grant(&pair, crate::rights::work(), egor.clone(), None)
            .str_err()?;
        let first = mahbot_peers::internals::peer::rights::decide(
            &rights,
            &question(&laptop, &guest, crate::rights::work())?,
            &NoFloor,
            NOW,
        )
        .str_err()?;
        match first.allowed() {
            Some(right)
                if right.name() == &crate::rights::work()
                    && right.issuer() == &egor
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
            .withdraw(&pair, crate::rights::work(), egor.clone())
            .str_err()?;
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, crate::rights::work())?,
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
        let right = only_right(&rights, &pair, crate::rights::work())?;
        if right.withdrawn_at() != Some(at) {
            return Err(format!(
                "the right is withdrawn at {:?}, not {at}",
                right.withdrawn_at()
            ));
        }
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
                crate::rights::work(),
                egor.clone(),
                Some(Duration::from_secs(60)),
            )
            .str_err()?;
        let live = mahbot_peers::internals::peer::rights::decide(
            &rights,
            &question(&laptop, &guest, crate::rights::work())?,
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
                &question(&laptop, &guest, crate::rights::work())?,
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
                &question(&laptop, &guest, crate::rights::work())?,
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
        let right = only_right(&rights, &pair, crate::rights::work())?;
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
            .grant(&pair, crate::rights::work(), egor.clone(), None)
            .str_err()?;
        if mahbot_peers::internals::peer::rights::right_standing(&restored, later) != Standing::Live
        {
            return Err(format!(
                "the restored right stands {:?}",
                mahbot_peers::internals::peer::rights::right_standing(&restored, later)
            ));
        }
        rights
            .grant(
                &pair,
                crate::rights::take_files(),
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
        let row = only_right(&rights, &pair, crate::rights::take_files())?;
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
        match rights.grant(
            &pair,
            crate::rights::work(),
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
        let unchanged = only_right(&rights, &pair, crate::rights::work())?;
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
                crate::rights::work(),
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
        let stored = only_right(&reopened, &pair, crate::rights::work())?;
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
            .any(|right| right.name() == &crate::rights::work())
        {
            return Err("a stored out-of-range term did not read as live".to_owned());
        }
        let config = crate::runner::Runner::config(
            &sim,
            None,
            &main,
            main.storage_handle(),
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
        rights
            .grant(&pair, crate::rights::work(), egor.clone(), None)
            .str_err()?;
        rights
            .grant(&pair, crate::rights::write(), egor, None)
            .str_err()?;
        let floor = |_: &Pair, right: &RightName| {
            (right == &crate::rights::work()).then(|| "not on this host".to_owned())
        };
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, crate::rights::work())?,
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
        let right = only_right(&rights, &pair, crate::rights::work())?;
        if mahbot_peers::internals::peer::rights::right_standing(&right, NOW) != Standing::Live {
            return Err(format!(
                "the floor left the right {:?} instead of live",
                mahbot_peers::internals::peer::rights::right_standing(&right, NOW)
            ));
        }
        let write = mahbot_peers::internals::peer::rights::decide(
            &rights,
            &question(&laptop, &guest, crate::rights::write())?,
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
                &question(&laptop, &guest, crate::rights::put_files())?,
                &floor,
                NOW,
            )
            .str_err()?,
        )?;
        if no_right
            != (Refusal::NoRight {
                right: crate::rights::put_files(),
            })
        {
            return Err(format!(
                "an ungranted right refused as {no_right}, not as a missing right"
            ));
        }
        // The floor is asked which right is at stake: it allows messages and refuses files.
        let scaffold = pairing::scaffold()?;
        let folder = MemoryFolder::new();
        let deliveries = Collected::new();
        let words = "this machine takes no files";
        let floor: Arc<dyn Floor> = Arc::new(|_: &Pair, right: &RightName| {
            (right == &crate::rights::put_files()).then(|| words.to_owned())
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
            &Label::new(pairing::RIGHT_LABEL).str_err()?,
        );
        let egor = person("egor")?;
        right_runner
            .machine
            .rights()
            .grant(&right_pair, crate::rights::write(), egor.clone(), None)
            .str_err()?;
        right_runner
            .machine
            .rights()
            .grant(&right_pair, crate::rights::put_files(), egor, None)
            .str_err()?;
        left_runner
            .machine
            .send(
                &scaffold.right.fingerprint(),
                crate::messages::reference("a word the floor allows"),
            )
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
                &question(&stranger, &guest, crate::rights::work())?,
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
                &question(&laptop, &guest, crate::rights::work())?,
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
            operation: Operation::RunAction,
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
            operation: Operation::RunAction,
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
            .bind(&main.fingerprint(), binding(&guest)?)
            .str_err()?;
        let egor = person("egor")?;
        let pair_main = pair(&laptop, &guest);
        let pair_laptop = pair(&main, &guest);
        {
            let rights = main.rights()?;
            rights
                .grant(&pair_main, crate::rights::work(), egor.clone(), None)
                .str_err()?;
        }
        {
            let rights = laptop.rights()?;
            rights
                .grant(&pair_laptop, crate::rights::work(), egor, None)
                .str_err()?;
        }
        let reopened_main = mahbot_peers::internals::peer::rights::new(
            main.reopen_records()?,
            crate::rights::standard(),
            crate::messages::layer_moment(main.clock.clone()),
        );
        let reopened_laptop = mahbot_peers::internals::peer::rights::new(
            laptop.reopen_records()?,
            crate::rights::standard(),
            crate::messages::layer_moment(laptop.clock.clone()),
        );
        let after = NOW.plus(Duration::from_secs(1));
        let main_answer = mahbot_peers::internals::peer::rights::decide(
            &reopened_main,
            &question(&laptop, &guest, crate::rights::work())?,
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
            &question(&main, &guest, crate::rights::work())?,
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
        rights
            .grant(&pair, crate::rights::work(), egor.clone(), None)
            .str_err()?;
        rights
            .grant(&pair, crate::rights::write(), egor.clone(), None)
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
                &question(&laptop, &guest, crate::rights::work())?,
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
        let guest = label("guest")?;
        let (main, laptop) = paired_to(&sim, &guest)?;
        let (rights, moment) = main.rights_with_moment()?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        rights
            .grant(&pair, crate::rights::work(), egor.clone(), None)
            .str_err()?;
        rights
            .withdraw_trust(&laptop.fingerprint(), egor.clone())
            .str_err()?;
        let at = NOW.plus(Duration::from_secs(1));
        moment.shift(Duration::from_secs(1));
        rights.restore_trust(&pair, egor.clone()).str_err()?;
        let file = rights_on_file(&rights, &pair)?;
        if !file.is_empty() {
            return Err(format!("the return left {} rights, not none", file.len()));
        }
        for right in [crate::rights::work(), crate::rights::write()] {
            let refusal = refused(
                mahbot_peers::internals::peer::rights::decide(
                    &rights,
                    &question(&laptop, &guest, right.clone())?,
                    &NoFloor,
                    at,
                )
                .str_err()?,
            )?;
            if refusal
                != (Refusal::NoRight {
                    right: right.clone(),
                })
            {
                return Err(format!(
                    "the restored machine's `{right}` refused as {refusal}, not for want of a right"
                ));
            }
        }
        match rights.restore_trust(&pair, egor) {
            Err(RightsError::NotWithdrawn { peer }) if peer == laptop.fingerprint() => {}
            other => {
                return Err(format!(
                    "a second return answered `{other:?}`, not that the trust was not withdrawn"
                ));
            }
        }
        Ok(())
    })
}

pub(crate) fn a_withdrawal_removes_the_file_grant_and_a_return_does_not_reissue_it()
-> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let guest = label("guest")?;
        let (main, laptop) = paired_to(&sim, &guest)?;
        let (rights, moment) = main.rights_with_moment()?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        rights
            .grant(&pair, crate::rights::put_files(), egor.clone(), None)
            .str_err()?;
        let granted = rights_on_file(&rights, &pair)?;
        if granted.len() != 1 || granted[0].name() != &crate::rights::put_files() {
            return Err(format!(
                "the pair holds {granted:?} after the file grant, not one file right"
            ));
        }
        let removed = rights
            .withdraw_trust(&laptop.fingerprint(), egor.clone())
            .str_err()?;
        if removed != 1 {
            return Err(format!(
                "the withdrawal removed {removed} rights, not the one on file"
            ));
        }
        moment.shift(Duration::from_secs(1));
        let at = NOW.plus(Duration::from_secs(1));
        rights.restore_trust(&pair, egor.clone()).str_err()?;
        let file = rights_on_file(&rights, &pair)?;
        if !file.is_empty() {
            return Err(format!("the return left {} rights, not none", file.len()));
        }
        for right in [crate::rights::put_files(), crate::rights::write()] {
            let refusal = refused(
                mahbot_peers::internals::peer::rights::decide(
                    &rights,
                    &question(&laptop, &guest, right.clone())?,
                    &NoFloor,
                    at,
                )
                .str_err()?,
            )?;
            if refusal
                != (Refusal::NoRight {
                    right: right.clone(),
                })
            {
                return Err(format!(
                    "the returned pair's `{right}` refused as {refusal}, not for want of a right"
                ));
            }
        }
        match rights.restore_trust(&pair, egor.clone()) {
            Err(RightsError::NotWithdrawn { peer }) if peer == laptop.fingerprint() => {}
            other => {
                return Err(format!(
                    "a second return answered `{other:?}`, not that the trust was not withdrawn"
                ));
            }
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
                    operation: Operation::RunAction,
                },
                &NoFloor,
                NOW,
            )
            .str_err()?,
        )?);
        refusals.push(refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&stranger, &guest, crate::rights::work())?,
                &NoFloor,
                NOW,
            )
            .str_err()?,
        )?);
        refusals.push(refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, crate::rights::put_files())?,
                &NoFloor,
                NOW,
            )
            .str_err()?,
        )?);
        rights
            .grant(&pair, crate::rights::take_files(), egor.clone(), None)
            .str_err()?;
        rights
            .withdraw(&pair, crate::rights::take_files(), egor.clone())
            .str_err()?;
        refusals.push(refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, crate::rights::take_files())?,
                &NoFloor,
                NOW.plus(Duration::from_secs(2)),
            )
            .str_err()?,
        )?);
        rights
            .grant(
                &pair,
                crate::rights::work(),
                egor.clone(),
                Some(Duration::from_secs(10)),
            )
            .str_err()?;
        refusals.push(refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, crate::rights::work())?,
                &NoFloor,
                NOW.plus(Duration::from_secs(14)),
            )
            .str_err()?,
        )?);
        rights
            .grant(&pair, crate::rights::write(), egor, None)
            .str_err()?;
        let floor = |_: &Pair, right: &RightName| {
            (right == &crate::rights::write()).then(|| "no writing today".to_owned())
        };
        refusals.push(refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &guest, crate::rights::write())?,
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

pub(crate) fn a_right_for_an_unknown_capability_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let guest = label("guest")?;
        let (main, laptop) = paired_to(&sim, &guest)?;
        let pair = pair(&laptop, &guest);
        let rights = main.rights()?;
        let egor = person("egor")?;
        let unknown = RightName::new("retired right").str_err()?;
        match rights.grant(&pair, unknown.clone(), egor.clone(), None) {
            Err(RightsError::UnknownRight { right }) if right == unknown => {}
            other => {
                return Err(format!(
                    "a grant of an undeclared right answered {other:?}, not an unknown right"
                ));
            }
        }
        match rights.withdraw(&pair, unknown.clone(), egor.clone()) {
            Err(RightsError::UnknownRight { right }) if right == unknown => {}
            other => {
                return Err(format!(
                    "a withdrawal of an undeclared right answered {other:?}, not an unknown right"
                ));
            }
        }

        // A stored right whose name the standard configuration no longer declares is shown on
        // file, is not live, and unlocks nothing: it is excluded from live and the projection.
        let planting = crate::rights::standard()
            .right(unknown.clone())
            .operation(Operation::ReceiveMessage, unknown.clone());
        let planter = main.rights_with_config(planting.clone())?;
        planter
            .grant(&pair, unknown.clone(), egor.clone(), None)
            .str_err()?;
        let file = rights_on_file(&rights, &pair)?;
        if file.len() != 1 || file[0].name() != &unknown {
            return Err(format!(
                "the stored undeclared right is {file:?}, not the one planted row"
            ));
        }
        if !rights.live(&pair).str_err()?.is_empty() {
            return Err("an undeclared stored right read as live".to_owned());
        }

        // The projection the granting machine sends excludes the undeclared stored right, and a
        // declared right no supplied operation needs: the left machine declares `write` but has
        // no deliveries, so receiving a message is unsupplied there.
        let scaffold = pairing::scaffold()?;
        let (left_runner, right_runner) = pairing::runners(
            &scaffold,
            Supplies {
                deliveries: None,
                ..Supplies::default()
            },
            Supplies::default(),
            Some(binding(&Label::new(pairing::LEFT_LABEL).str_err()?)?),
            Some(binding(&Label::new(pairing::RIGHT_LABEL).str_err()?)?),
        )?;
        pairing::registered(&scaffold.sim, &left_runner, &right_runner).await?;
        pairing::ceremony(
            &scaffold.sim,
            &left_runner,
            &right_runner,
            Shown::accepting(),
            Shown::accepting(),
        )
        .await?;
        let left_pair = Pair::new(
            scaffold.right.fingerprint(),
            &Label::new(pairing::LEFT_LABEL).str_err()?,
        );
        let planter = scaffold.left.rights_with_config(planting)?;
        planter
            .grant(&left_pair, unknown.clone(), egor.clone(), None)
            .str_err()?;
        scaffold
            .left
            .rights()?
            .grant(&left_pair, crate::rights::write(), egor.clone(), None)
            .str_err()?;
        left_runner.run_peer(&scaffold.right)?;
        right_runner.run_peer(&scaffold.left)?;
        pairing::connected(
            &scaffold.sim,
            &left_runner,
            &right_runner,
            &scaffold.left,
            &scaffold.right,
        )
        .await?;
        let right_state = right_runner
            .peer_state(&scaffold.left)
            .ok_or("the right runner keeps no state for the left")?;
        if right_state
            .held_rights
            .iter()
            .any(|row| row.right == unknown)
        {
            return Err("the projection carried an undeclared stored right".to_owned());
        }
        if right_state
            .held_rights
            .iter()
            .any(|row| row.right == crate::rights::write())
        {
            return Err(
                "the projection carried a declared right no supplied operation needs".to_owned(),
            );
        }

        // A stream request naming a right the receiver did not declare is refused as an unknown
        // right naming it.
        let streamed = RightName::new("stream right").str_err()?;
        let sender_rights = crate::rights::standard()
            .right(streamed.clone())
            .operation(Operation::OpenStream, streamed.clone());
        let streams = Arc::new(crate::streams::Accepted::new());
        let receiver_supplies = Supplies {
            streams: Some(Arc::clone(&streams) as Arc<dyn StreamHandler>),
            ..Supplies::default()
        };
        let scaffold = pairing::scaffold()?;
        let (left_runner, _right_runner) = pairing::paired(
            &scaffold,
            Supplies {
                rights: Some(sender_rights),
                ..Supplies::default()
            },
            receiver_supplies,
        )
        .await?;
        let captured = Captured::default();
        let _guard = tracing::subscriber::set_default(captured.clone());
        let opened = within(
            &scaffold.sim,
            Duration::from_secs(60),
            left_runner.machine.stream(&scaffold.right.fingerprint()),
        )
        .await?;
        if !matches!(
            opened,
            Err(StreamError::RefusedByPeer {
                step: Step::Floor,
                ..
            })
        ) {
            return Err(format!(
                "a stream under an undeclared right answered {opened:?}"
            ));
        }
        let events = captured.events();
        let expected = format!("this machine's product declared no right named `{streamed}`");
        let refusals = named(&events, "refused");
        if !refusals.iter().any(|fields| {
            fields.contains(&format!("right={streamed}")) && fields.contains(&expected)
        }) {
            return Err(format!(
                "the receiver's refusal did not name the undeclared stream right: {refusals:?}"
            ));
        }

        // An operation the product supplies but did not map is refused as unmapped, never left
        // open: an executor is present, yet no right is mapped to running an action.
        let scaffold = pairing::scaffold()?;
        let (left_runner, _right_runner) = pairing::paired(
            &scaffold,
            Supplies::default(),
            Supplies {
                rights: Some(RightsConfig::new().right(crate::rights::work())),
                ..Supplies::default()
            },
        )
        .await?;
        let answer = within(
            &scaffold.sim,
            Duration::from_secs(60),
            left_runner.machine.request(
                &scaffold.right.fingerprint(),
                ActionId::from_bytes([0x77; 16]),
                b"body",
            ),
        )
        .await?;
        match answer {
            Ok(ActionAnswer::Refused {
                step: Step::Floor,
                retry: Retry::Never,
            }) => {}
            other => {
                return Err(format!(
                    "an action on a supplied but unmapped operation answered {other:?}"
                ));
            }
        }
        Ok(())
    })
}

pub(crate) fn a_person_write_that_cannot_land_writes_nothing() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let guest = label("guest")?;
        let rights = main.rights()?;
        let pair = pair(&laptop, &guest);
        let egor = person("egor")?;
        main.storage().fail_writes(keys::peer_prefix());
        let refused = rights.grant(&pair, crate::rights::work(), egor.clone(), None);
        main.storage().allow_all();
        match refused {
            Err(RightsError::Record(error @ RecordError::Store { .. })) => {
                if error.retry() != Retry::Now {
                    return Err("a grant under a failing store was not retryable now".to_owned());
                }
                if error.person_can_help() {
                    return Err("a grant under a failing store said a person can help".to_owned());
                }
                match Refusal::from(error) {
                    Refusal::Momentary {
                        retry: Retry::Now, ..
                    } => {}
                    other => {
                        return Err(format!(
                            "a grant under a failing store converted to {other:?}"
                        ));
                    }
                }
            }
            other => {
                return Err(format!(
                    "a grant under a failing store answered {other:?}, not a store failure"
                ));
            }
        }
        if rights_on_file(&rights, &pair)?
            .iter()
            .any(|right| right.name() == &crate::rights::work())
        {
            return Err("a grant over a failing store left the right on file".to_owned());
        }
        rights
            .grant(&pair, crate::rights::work(), egor, None)
            .str_err()?;
        if !rights_on_file(&rights, &pair)?
            .iter()
            .any(|right| right.name() == &crate::rights::work())
        {
            return Err("the same grant did not land once the store worked again".to_owned());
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
            .str_err()?;
        rights
            .grant(&pair_alpha, crate::rights::work(), egor, None)
            .str_err()?;
        let at = NOW.plus(Duration::from_secs(1));
        rights
            .bind(&laptop.fingerprint(), main_binding(&beta)?)
            .str_err()?;
        let pair_beta = pair(&laptop, &beta);
        if !rights_on_file(&rights, &pair_beta)?.is_empty() {
            return Err("the new binding issued a right by itself".to_owned());
        }
        let refusal = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &alpha, crate::rights::work())?,
                &NoFloor,
                at,
            )
            .str_err()?,
        )?;
        if refusal
            != (Refusal::NoRight {
                right: crate::rights::work(),
            })
        {
            return Err(format!(
                "the pair the machine left refused as {refusal}, not for want of a right"
            ));
        }
        let refused_write = refused(
            mahbot_peers::internals::peer::rights::decide(
                &rights,
                &question(&laptop, &beta, crate::rights::write())?,
                &NoFloor,
                at,
            )
            .str_err()?,
        )?;
        if refused_write
            != (Refusal::NoRight {
                right: crate::rights::write(),
            })
        {
            return Err(format!(
                "the new pair's message operation refused as {refused_write}, not for want of a \
                 right"
            ));
        }
        let work = only_right(&rights, &pair_alpha, crate::rights::work())?;
        if mahbot_peers::internals::peer::rights::right_standing(&work, at) != Standing::Live {
            return Err(format!(
                "the old pair's `work on me` is {:?}, not live",
                mahbot_peers::internals::peer::rights::right_standing(&work, at)
            ));
        }
        Ok(())
    })
}
