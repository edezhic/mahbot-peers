//! The two-way checks: the inventory check and the invariant check must each catch a broken entry
//! as well as pass a good one, and the runner must answer for what a case did rather than for what
//! the table says.

use std::fmt;
use std::time::Duration;

use crate::invariants::{
    Invariant, Source, Violation as InvariantViolation, check as check_invariants, forbidden,
};
use crate::inventory::{
    Capability, Run, Violation as InventoryViolation, Witness, check as check_inventory,
    run as run_cases,
};
use crate::report::Report;

use super::support::source;

fn ok_case() -> Result<(), String> {
    Ok(())
}

fn failing_case() -> Result<(), String> {
    Err("the claim does not hold".to_owned())
}

fn panicking_case() -> Result<(), String> {
    panic!("this case cannot answer");
}

/// A case that waits on something no clock will wake.
fn never_answers() -> Result<(), String> {
    crate::clock::block_on(std::future::pending::<()>());
    Ok(())
}

/// One table entry for a case of the check's own, so the shape of a `Witness` is written once.
fn witness_of(capabilities: &'static [&'static str], case: fn() -> Result<(), String>) -> Witness {
    Witness {
        id: "test.case",
        capabilities,
        run: Run::Standard,
        case,
    }
}

fn must_report<V>(report: &Report<V>, expected: &V) -> Result<(), String>
where
    V: PartialEq + fmt::Display,
{
    if report.violations.contains(expected) {
        Ok(())
    } else {
        Err(format!("expected {expected}, got: {}", report.describe()))
    }
}

fn must_report_where<V>(
    report: &Report<V>,
    what: &str,
    predicate: impl Fn(&V) -> bool,
) -> Result<(), String>
where
    V: fmt::Display,
{
    if report.violations.iter().any(predicate) {
        Ok(())
    } else {
        Err(format!("expected {what}, got: {}", report.describe()))
    }
}

/// The procedure rules, run over every recorded procedure whatever this host can
/// produce: a capability that carries one on this host is judged even when this host
/// witnesses the state it describes, so a stale procedure cannot hide behind a passing
/// case. Each entry carries its own text, so there is no id to type twice.
///
/// The names a procedure may not spell are read from the crate's own sources, so the scan is
/// proved able to fail here: a text naming a closed method, a closed type and a closed module
/// must be reported, and the same names in prose must not be.
pub(crate) fn procedures_are_runnable() -> Result<(), String> {
    let recorded: Vec<(&'static str, &'static str)> = crate::inventory::capabilities()
        .into_iter()
        .filter_map(|entry| entry.procedure.map(|how| (entry.id, how)))
        .collect();
    // A record nobody can read is as bad as none: the floor keeps a shrinking identity
    // set from looking like a pass. The two procedures outside that module are judged
    // too but do not count towards the six.
    let identity = recorded
        .iter()
        .filter(|(id, _)| id.starts_with("library.identity."))
        .count();
    if identity < 6 {
        return Err(format!(
            "{identity} identity procedures are recorded, not the six the module has"
        ));
    }
    for (id, how) in &recorded {
        let violations = crate::inventory::procedure_violations(id, how);
        if !violations.is_empty() {
            return Err(format!(
                "the procedure for {id} breaks {} rule(s): {}",
                violations.len(),
                violations
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ")
            ));
        }
    }
    // The derived name scan, against a text that spells what a consumer cannot call. The names
    // are the shapes the scan has to tell apart: a `pub(crate)` method on a public type, a
    // method on a type of a closed module, and a closed module's own path.
    let closed = "`Messages::open`, `Beacon::new`, `Rights::new`, `Presence::build`, \
                  `Connections::disconnect`, `peer::connect`, `PeerId`, `Identity`, \
                  `internals::peer::Connections`, `internals::peer::RecordStore`, `beacon::Beacon`";
    let reported =
        crate::inventory::private_names_in(closed).ok_or("the procedure scan cannot read src/")?;
    for name in [
        "Messages::open",
        "Beacon::new",
        "Rights::new",
        "Presence::build",
        "Connections::disconnect",
        "peer::connect",
        "PeerId",
        "Identity",
        "internals::peer::Connections",
        "internals::peer::RecordStore",
        "beacon::Beacon",
    ] {
        if !reported.iter().any(|held| held == name) {
            return Err(format!(
                "the procedure scan does not report `{name}`; it reported {reported:?}"
            ));
        }
    }
    // A name the published crate does expose is not reported: the scan answers to the crate's
    // own sources rather than to a list of words that look internal.
    let open = "`Rights::grant`, `Machine::peer`, `Refusal::person_can_help`, `chmod 600 it`";
    let reported =
        crate::inventory::private_names_in(open).ok_or("the procedure scan cannot read src/")?;
    if !reported.is_empty() {
        return Err(format!(
            "the procedure scan reports the published names {reported:?}"
        ));
    }
    Ok(())
}

pub(crate) fn inventory_check_is_two_way() -> Result<(), String> {
    let claim = Capability::witnessed("test.claim", "a claim");
    let entry = |case: fn() -> Result<(), String>| witness_of(&["test.claim"], case);

    let sound = check_inventory(&[claim], &[entry(ok_case)]);
    if !sound.is_ok() || sound.scanned() != 1 || sound.checked() != 1 {
        return Err(format!(
            "a sound inventory did not pass: {}",
            sound.describe()
        ));
    }
    let empty = check_inventory(&[], &[]);
    must_report(&empty, &InventoryViolation::NoCapabilities)?;
    let impossible = check_inventory(
        &[Capability::unproducible(
            "test.impossible",
            "a claim",
            "no case can exist here",
            "a host that can runs the procedure",
        )],
        &[witness_of(&["test.impossible"], ok_case)],
    );
    must_report(
        &impossible,
        &InventoryViolation::WitnessForUnproducible {
            witness: "test.case",
            capability: "test.impossible",
        },
    )?;
    must_report(
        &check_inventory(&[claim], &[]),
        &InventoryViolation::Unwitnessed {
            capability: "test.claim",
        },
    )?;
    must_report(
        &check_inventory(&[], &[witness_of(&["test.gone"], ok_case)]),
        &InventoryViolation::OrphanWitness {
            witness: "test.case",
            capability: "test.gone",
        },
    )?;
    must_report_where(
        &check_inventory(
            &[Capability::unproducible(
                "test.blank",
                "a claim",
                "   ",
                "a procedure",
            )],
            &[],
        ),
        "an unproducible entry with no reason",
        |violation| matches!(violation, InventoryViolation::NoReason { .. }),
    )?;
    must_report_where(
        &check_inventory(
            &[Capability::unproducible(
                "test.blank",
                "a claim",
                "a reason",
                "   ",
            )],
            &[],
        ),
        "an unproducible entry with no procedure",
        |violation| matches!(violation, InventoryViolation::NoProcedure { .. }),
    )?;
    must_report_where(
        &check_inventory(
            &[Capability::unproducible(
                "test.placeholder",
                "a claim",
                "a reason",
                "run `chmod 644 <root>/identity.key`",
            )],
            &[],
        ),
        "an unproducible entry with a placeholder",
        |violation| {
            matches!(
                violation,
                InventoryViolation::Placeholder {
                    placeholder: "<root>",
                    ..
                }
            )
        },
    )?;
    must_report_where(
        &check_inventory(
            &[Capability::unproducible(
                "test.live",
                "a claim",
                "a reason",
                "run `chmod 644 identity.key` in the product's own root",
            )],
            &[],
        ),
        "an unproducible entry that changes a live key file",
        |violation| matches!(violation, InventoryViolation::NotOnScratchRoot { .. }),
    )?;
    must_report_where(
        &check_inventory(
            &[Capability::unproducible(
                "test.stale",
                "a claim",
                "a reason",
                "it offers the repair `chmod 600 it`",
            )],
            &[],
        ),
        "an unproducible entry quoting a pathless repair",
        |violation| matches!(violation, InventoryViolation::PathlessCommand { .. }),
    )?;
    let duplicated = check_inventory(&[claim, claim], &[entry(ok_case), entry(ok_case)]);
    must_report(
        &duplicated,
        &InventoryViolation::DuplicateCapability("test.claim"),
    )?;
    must_report(
        &duplicated,
        &InventoryViolation::DuplicateWitness("test.case"),
    )
}

/// The runner answers for what a case did, not for what the table says: a case that holds passes,
/// one that returns a reason fails, one that panics is reported with its message, one that waits
/// on something no clock will wake is abandoned at the bound it was given and named, and each case
/// is asked once, in table order. The bound is what the suite's own run relies on, so it is proved
/// here rather than trusted. The entry that never answers is abandoned with its thread and whatever
/// that thread holds; this case and `a_run_stops_asking_after_the_limit` are the only ones the
/// standard run abandons, so a passing run leaves a worker's worth of parked threads behind, which
/// is the price of proving the bound and the only price either case pays.
pub(crate) fn the_runner_answers_for_what_a_case_did() -> Result<(), String> {
    let entry = |case: fn() -> Result<(), String>| witness_of(&["test.claim"], case);
    // Only the case that never answers pays a bound, so a generous one costs nothing; five seconds
    // is far past anything a case that answers needs and keeps a broken runner from spending a
    // minute on each entry before it says so.
    let patient = Duration::from_secs(5);
    let quick = Duration::from_millis(50);

    let sound = run_cases(&[entry(ok_case)], patient, None);
    if !sound.is_ok() || sound.scanned() != 1 {
        return Err(format!(
            "a case that holds did not pass: {}",
            sound.describe()
        ));
    }
    must_report_where(
        &run_cases(&[entry(failing_case)], patient, None),
        "a failing case",
        |violation| matches!(violation, InventoryViolation::Failed { witness, .. } if *witness == "test.case"),
    )?;
    must_report_where(
        &run_cases(&[entry(panicking_case)], patient, None),
        "a case that panicked",
        |violation| matches!(violation, InventoryViolation::Panicked { witness, detail, .. } if *witness == "test.case" && detail == "this case cannot answer"),
    )?;
    must_report(
        &run_cases(&[entry(never_answers)], quick, None),
        &InventoryViolation::TimedOut {
            witness: "test.case",
            capability: "test.claim",
            bound: quick,
        },
    )?;

    // Each entry is asked once, and the report keeps the table's order: a failing, a panicking
    // and a failing entry answer in that order, once each.
    let thrice = run_cases(
        &[
            entry(failing_case),
            entry(panicking_case),
            entry(failing_case),
        ],
        patient,
        None,
    );
    let mut answered = Vec::new();
    for violation in &thrice.violations {
        answered.push(match violation {
            InventoryViolation::Failed { .. } => "failed",
            InventoryViolation::Panicked { .. } => "panicked",
            other => return Err(format!("an entry answered {other}, which is not a failure")),
        });
    }
    if answered != ["failed", "panicked", "failed"] {
        return Err(format!(
            "three entries answered {answered:?}, not once each in table order: {}",
            thrice.describe()
        ));
    }
    Ok(())
}

/// A case that costs more than the budget the run was given is named once, whatever the number of
/// claims it speaks for, and a run given no budget names none. A budget of zero is under every
/// case's cost.
pub(crate) fn a_case_that_costs_too_much_is_named() -> Result<(), String> {
    let entry = witness_of(&["test.claim", "test.claim_two"], ok_case);
    let patient = Duration::from_secs(5);
    // A budget of zero is under every case's cost.
    let over = run_cases(&[entry], patient, Some(Duration::ZERO));
    must_report_where(
        &over,
        "a case past the budget",
        |violation| matches!(violation, InventoryViolation::Slow { witness, budget, .. } if *witness == "test.case" && *budget == Duration::ZERO),
    )?;
    // Two claims and one cost: the report names the case once.
    let named = over
        .violations
        .iter()
        .filter(|violation| matches!(violation, InventoryViolation::Slow { .. }))
        .count();
    if named != 1 {
        return Err(format!(
            "one over-budget case was named {named} times: {}",
            over.describe()
        ));
    }
    let unbudgeted = run_cases(&[entry], patient, None);
    if !unbudgeted.is_ok() {
        return Err(format!(
            "a run with no budget named a case for its cost: {}",
            unbudgeted.describe()
        ));
    }
    Ok(())
}

/// A suite that has come apart is not worth finishing: once a run has abandoned the limit's worth
/// of cases it stops asking, so the cases it never asked are not reported as passed and a failing
/// run costs one bound rather than one per stuck case. The cases it abandons keep their threads and
/// whatever those threads hold until the process ends — the price of proving the bound, paid only by
/// a run that is already failing.
pub(crate) fn a_run_stops_asking_after_the_limit() -> Result<(), String> {
    // Two claims each, so the report's case count and its violation count cannot be confused.
    const CLAIMS: [&str; 2] = ["test.claim", "test.claim_two"];
    let stuck = witness_of(&CLAIMS, never_answers);
    // One more entry than the run has threads, so the limit rather than the table running out is
    // what keeps the last one from being asked. That holds while the limit is no more than the
    // run's width, which one always is.
    let many = vec![stuck; crate::inventory::workers() + 1];
    // Short enough to cost a moment: these cases never answer, so the bound is all they pay.
    let report = run_cases(&many, Duration::from_millis(50), None);
    let abandoned = report
        .violations
        .iter()
        .filter(|violation| matches!(violation, InventoryViolation::TimedOut { .. }))
        .count();
    if abandoned == CLAIMS.len() * many.len() {
        return Err(format!(
            "the run asked all {} cases after they kept waiting: {}",
            many.len(),
            report.describe()
        ));
    }
    if abandoned < CLAIMS.len() * crate::inventory::ABANDONED_LIMIT {
        return Err(format!(
            "the run stopped after {} abandoned cases, before the limit: {}",
            abandoned / CLAIMS.len(),
            report.describe()
        ));
    }
    // What the report counts is what the run asked, not what it was handed.
    if report.scanned() != abandoned / CLAIMS.len() {
        return Err(format!(
            "the report counts {} witnesses for {} asked: {}",
            report.scanned(),
            abandoned / CLAIMS.len(),
            report.describe()
        ));
    }
    Ok(())
}

fn needle_invariant() -> Invariant {
    Invariant {
        id: "test.needle",
        claim: "a source containing the needle is reported",
        scope: &[],
        control: "let forbidden_needle = 1;",
        check: |source| forbidden(source, &["forbidden_needle"]),
    }
}

/// The process-global-state scanner must catch every way a `static` can be
/// written and leave look-alikes alone: the claim it enforces is only as wide as
/// its needles.
pub(crate) fn global_state_forms_are_caught() -> Result<(), String> {
    let invariant = crate::invariants::find("workspace.no_process_global_state")
        .ok_or_else(|| "the process-global-state invariant is not in the table".to_owned())?;
    for form in crate::invariants::STATIC_FORMS {
        if (invariant.check)(&source("test.rs", form)).is_empty() {
            return Err(format!("the scanner missed `{form}`"));
        }
    }
    for clean in crate::invariants::STATIC_LOOKALIKES {
        if !(invariant.check)(&source("test.rs", clean)).is_empty() {
            return Err(format!("the scanner flagged the clean line `{clean}`"));
        }
    }
    Ok(())
}

/// The ambient-configuration scanner must catch every way the process's own
/// environment can be read, and leave look-alikes alone: the claim it enforces is
/// only as wide as its needles.
pub(crate) fn ambient_forms_are_caught() -> Result<(), String> {
    let invariant = crate::invariants::find("workspace.no_ambient_configuration")
        .ok_or_else(|| "the ambient-configuration invariant is not in the table".to_owned())?;
    for form in crate::invariants::AMBIENT_FORMS {
        if (invariant.check)(&source("test.rs", form)).is_empty() {
            return Err(format!("the scanner missed `{form}`"));
        }
    }
    for clean in crate::invariants::AMBIENT_LOOKALIKES {
        if !(invariant.check)(&source("test.rs", clean)).is_empty() {
            return Err(format!("the scanner flagged the clean line `{clean}`"));
        }
    }
    Ok(())
}

/// The three transfer invariants must be able to fail as well as pass.
///
/// Each is checked three ways: its own positive control is flagged, snippets of the code the
/// layer really holds are not, and every source under its scope — the transfer module and its
/// submodules, which the summary scan reads too — is clean. A checker that had gone blind fails
/// here instead of passing over nothing. The name's opacity is a second claim inside the first
/// invariant, so an interpretation of the text is checked against the module that owns a name
/// and against the frame codec, which parses frames and not names; the third is the sink's
/// promise, checked against the sink itself.
pub(crate) fn the_transfer_invariants_are_two_way() -> Result<(), String> {
    let sources = crate::invariants::workspace_sources();
    for (id, clean) in [
        (
            "transfers.name_decides_nothing",
            "let right = rights.may_take_file(&peer, &*floor, now)?;",
        ),
        // A name carried, and two names compared: the whole of what the layer may do with one.
        (
            "transfers.name_decides_nothing",
            "let key = (peer, offer.name.clone());",
        ),
        (
            "transfers.name_decides_nothing",
            "if authorised.name == offer.name {",
        ),
        (
            "transfers.name_is_not_a_path",
            "let name = offer.name.as_str();",
        ),
        (
            "transfers.one_name_to_a_path",
            "let name = offer.name.as_str();",
        ),
    ] {
        let invariant = crate::invariants::find(id)
            .ok_or_else(|| format!("{id} is not in the invariant table"))?;
        if (invariant.check)(&source("test.rs", invariant.control)).is_empty() {
            return Err(format!("{id} does not flag its own control"));
        }
        if !(invariant.check)(&source("test.rs", clean)).is_empty() {
            return Err(format!("{id} flags the clean line `{clean}`"));
        }
        let covered: Vec<&Source> = sources
            .iter()
            .filter(|each| invariant.covers(&each.path))
            .collect();
        if covered.is_empty() {
            return Err(format!("{id} covers no source in this workspace"));
        }
        for each in covered {
            if let Some(finding) = (invariant.check)(each).first() {
                return Err(format!("{id} does not hold in {}: {finding}", each.path));
            }
        }
    }
    // The one file allowed to name a path must prove the name first: a sink that built a path
    // without the proof is flagged, one built through the rule's one path builder is clean, a
    // second path beside it is flagged, and a proof named only in a comment is flagged too,
    // because prose is not proof.
    let sink = crate::invariants::find("transfers.one_name_to_a_path")
        .ok_or_else(|| "transfers.one_name_to_a_path is not in the invariant table".to_owned())?;
    for (what, text, flagged) in [
        (
            "a path with no proof",
            "let path = self.dir.join(name.as_str());",
            true,
        ),
        (
            "the rule's one path builder",
            "fn path_of(&self, name: Bare<'_>) -> PathBuf {\n    self.dir.join(name.as_str())\n}\n\
             fn bare(name: &TransferName) -> Option<Bare<'_>> {\n    Some(Bare(name))\n}",
            false,
        ),
        (
            "a second path beside the builder",
            "fn path_of(&self, name: Bare<'_>) -> PathBuf { self.dir.join(name.as_str()) }\n\
             fn bare(name: &TransferName) -> Option<Bare<'_>> { Some(Bare(name)) }\n\
             let other = self.dir.join(other_name.as_str());",
            true,
        ),
        (
            "a proof named only in a comment",
            "// fn path_of(&self, name: Bare<'_>) { self.dir.join(name.as_str()) }\n\
             let path = self.dir.join(name.as_str());",
            true,
        ),
    ] {
        let sink_source = source(crate::invariants::TRANSFER_SINK_FILE, text);
        if (!(sink.check)(&sink_source).is_empty()) != flagged {
            return Err(format!(
                "transfers.one_name_to_a_path disagrees about {what}"
            ));
        }
    }
    // A name is opaque in the module that owns it: an interpretation of the text — a split, a
    // trim, a prefix or suffix match, a parse, a case fold — is flagged there, and the same
    // line elsewhere in the layer is not, because the frame codec parses frames and the sink
    // proves a name is one path component.
    let opaque = crate::invariants::find("transfers.name_decides_nothing")
        .ok_or_else(|| "transfers.name_decides_nothing is not in the invariant table".to_owned())?;
    for control in [
        r#"let stem = name.as_str().split('.').next();"#,
        r#"let trimmed = name.as_str().trim();"#,
        r#"if name.as_str().starts_with("report") {"#,
        r#"let offset: u64 = name.as_str().parse()?;"#,
    ] {
        if (opaque.check)(&source(crate::invariants::TRANSFER_MODULE, control)).is_empty() {
            return Err(format!(
                "transfers.name_decides_nothing does not flag `{control}` in the module that \
                 owns a name"
            ));
        }
        for elsewhere in [
            "src/peer/transfer/wire.rs",
            crate::invariants::TRANSFER_SINK_FILE,
        ] {
            if !(opaque.check)(&source(elsewhere, control)).is_empty() {
                return Err(format!(
                    "transfers.name_decides_nothing flags `{control}` in {elsewhere}, which \
                     does not own a name"
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn invariant_check_is_two_way() -> Result<(), String> {
    let invariant = needle_invariant();
    let clean = check_invariants(&[invariant], &[source("test.rs", "let clean = 1;")]);
    if !clean.is_ok() || clean.scanned() != 1 || clean.checked() != 1 {
        return Err(format!("a clean scan did not pass: {}", clean.describe()));
    }
    must_report(
        &check_invariants(
            &[invariant, invariant],
            &[source("test.rs", "let clean = 1;")],
        ),
        &InvariantViolation::Duplicate("test.needle"),
    )?;
    let empty = check_invariants(&[invariant], &[]);
    if empty.violations != vec![InvariantViolation::ScannedNothing] {
        return Err(format!(
            "an empty scan reported more or less than its own emptiness: {}",
            empty.describe()
        ));
    }
    let blind = Invariant {
        id: "test.blind",
        claim: "a check that cannot fail",
        scope: &[],
        control: "nothing to see here",
        check: |source| forbidden(source, &["forbidden_needle"]),
    };
    must_report(
        &check_invariants(&[blind], &[source("test.rs", "let clean = 1;")]),
        &InvariantViolation::ControlNotCaught {
            invariant: "test.blind",
        },
    )?;
    must_report_where(
        &check_invariants(
            &[invariant],
            &[source("test.rs", "let forbidden_needle = 1;")],
        ),
        "a violated invariant",
        |violation| matches!(violation, InvariantViolation::Found { invariant, .. } if *invariant == "test.needle"),
    )?;
    must_report(
        &check_invariants(&[], &[source("test.rs", "let clean = 1;")]),
        &InvariantViolation::NoInvariants,
    )?;
    let out_of_scope = Invariant {
        scope: &["only/this.rs"],
        ..needle_invariant()
    };
    must_report(
        &check_invariants(&[out_of_scope], &[source("test.rs", "let clean = 1;")]),
        &InvariantViolation::ScopeNotFound {
            invariant: "test.needle",
        },
    )
}

/// The source check behind the runtime case: the action layer names no capability and asks no
/// question of its own, so no path leads from a body to a right. The summary scan runs the
/// invariant over the whole tree and proves its one control is caught; this case adds the forms
/// that control does not exercise, so a checker that only catches its own control fails here.
pub(crate) fn an_action_body_cannot_reach_a_capability_by_source() -> Result<(), String> {
    use crate::invariants::find;
    let invariant = find("actions.no_capability_from_a_body")
        .ok_or_else(|| "actions.no_capability_from_a_body is not in the table".to_owned())?;
    // The scope must keep scanning the layer's submodules: `ScopeNotFound` only fires when a
    // scope entry matches no file, so narrowing the directory to one file would silently stop
    // the scan.
    for path in ["src/peer/actions/wire.rs", "src/peer/actions/store.rs"] {
        if !invariant.covers(path) {
            return Err(format!("the claim no longer covers {path}"));
        }
    }
    let at = |text: &str| source("src/peer/actions.rs", text);
    for form in [
        "let question = Question { .. };",
        "rights.grant(&pair, capability, &authority, None, now)?;",
        "rights.decide(&question, &*floor, now)?;",
    ] {
        if (invariant.check)(&at(form)).is_empty() {
            return Err(format!("the claim no longer flags `{form}`"));
        }
    }
    if !(invariant.check)(&at(
        "let right = rights.may_run_action(&peer, &*floor, now)?;",
    ))
    .is_empty()
    {
        return Err("the claim flags the layer's own decision".to_owned());
    }
    Ok(())
}

/// The pair's connection has two stream acceptors and no third, and each of the two has one
/// `accept_bi` call site. The summary scan proves the property over the whole tree; this case
/// proves both checks are awake — an acceptor in a third file and a second call site in an
/// acceptor file are each flagged — and that the two allowed files are excused by the documented
/// table rather than by a path comparison inside the check.
pub(crate) fn the_pair_has_one_stream_acceptor() -> Result<(), String> {
    use crate::invariants::{ACCEPTOR_FILES, exempt, find};
    let third = find("peer.one_stream_acceptor")
        .ok_or_else(|| "peer.one_stream_acceptor is not in the table".to_owned())?;
    let per_file = find("peer.one_acceptor_per_file")
        .ok_or_else(|| "peer.one_acceptor_per_file is not in the table".to_owned())?;
    // The two acceptor files are excused by the documented table, not by a path comparison
    // inside the check.
    for path in ACCEPTOR_FILES {
        if !exempt("peer.one_stream_acceptor", path) {
            return Err(format!(
                "{path} accepts a stream but has no documented exemption"
            ));
        }
    }
    // The two services' files must stay in scope: `ScopeNotFound` only fires when a scope entry
    // matches no file, so a narrowed scope would stop the scan without failing.
    for path in ["src/peer/messages.rs", "src/peer/actions.rs"] {
        if !third.covers(path) {
            return Err(format!("the claim no longer covers {path}"));
        }
    }
    let accepted = "let (send, recv) = connection.accept_bi().await?;";
    // A third file's acceptor is a finding; the two allowed files answer through the documented
    // exemption instead, which is why the scan passes with them in it.
    if (third.check)(&source("src/peer/messages.rs", accepted)).is_empty() {
        return Err("the claim does not flag an acceptor outside the two allowed files".to_owned());
    }
    for path in ACCEPTOR_FILES {
        if !(per_file.check)(&source(path, accepted)).is_empty() {
            return Err(format!("the claim flags the single acceptor in {path}"));
        }
        let twice = format!("{accepted}\n{accepted}");
        if (per_file.check)(&source(path, &twice)).is_empty() {
            return Err(format!("a second acceptor in {path} is not flagged"));
        }
        // Two calls on one line are two call sites, not one.
        let together = "let first = connection.accept_bi(); let second = connection.accept_bi();";
        if (per_file.check)(&source(path, together)).is_empty() {
            return Err(format!(
                "two acceptors on one line in {path} are not flagged"
            ));
        }
    }
    Ok(())
}
