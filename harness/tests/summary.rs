//! The summary checks: cross-cutting claims, made once over the whole workspace.
//!
//! These are the tests that must not pass vacuously: the inventory check pairs every capability
//! with a case in both directions, and the invariant check refuses an empty scan and an invariant
//! whose own control it fails to catch.

use mahbot_peers_harness::invariants::{
    ACCEPTOR_FILES, BINDING_FILE, CLIENT_FILE, ENTRY_FILE, EXEMPT, INBOX_FILE, INVARIANTS,
    SHIPPED_SCOPE, Source, UNIX_ACCESS_FILE, UNSHIPPED_SCOPE, check as check_invariants, find,
    workspace_sources,
};
use mahbot_peers_harness::inventory::{
    CASE_BOUND, CASE_BUDGET, Violation, attribute_at, capabilities, cfg_gates_internals, check,
    run, seam_file_violations,
};
use mahbot_peers_harness::witnesses;

/// A budget guard, not a target: a case that pushes past this figure is a deliberate decision.
const STANDARD_CEILING: usize = 391;

const SLOW_CEILING: usize = 53;

/// An entry with no case and a case with no entry are each a failure, wherever the case runs.
#[test]
fn every_capability_has_a_witness_and_every_witness_a_capability() {
    let report = check(&capabilities(), &witnesses::witnesses());
    assert!(report.is_ok(), "{}", report.describe());
}

#[test]
fn every_standard_case_passes() {
    let report = run(&witnesses::standard(), CASE_BOUND, Some(CASE_BUDGET));
    assert!(report.is_ok(), "{}", report.describe());
}

/// The slow run: not in `cargo test`, and with no budget for a slow case.
#[test]
#[ignore = "the slow run: started on purpose, not part of `cargo test`"]
fn every_slow_case_passes() {
    let report = run(&witnesses::slow(), CASE_BOUND, None);
    assert!(report.is_ok(), "{}", report.describe());
}

/// Each bound catches a different drift: the ratio fails when cases leave the standard run, the
/// standard ceiling when cases accumulate there, the slow ceiling when the slow run becomes a
/// parking place. Each ceiling is set at or just above the count, so growth past one is a
/// deliberate edit.
#[test]
fn the_split_is_the_one_argued_here() {
    let standard = witnesses::standard().len();
    let slow = witnesses::slow().len();
    assert!(
        standard * 4 >= (standard + slow) * 3,
        "the standard run holds {standard} of {} cases: a case leaves it only by an argued change, since every case it loses is a verdict `cargo test` no longer gives",
        standard + slow
    );
    assert!(
        standard <= STANDARD_CEILING,
        "the standard run holds {standard} cases, past the {STANDARD_CEILING} this split was argued at: growth past this is a decision about the run's cost, not a side effect of adding a case"
    );
    assert!(
        slow <= SLOW_CEILING,
        "the slow run holds {slow} cases, past the {SLOW_CEILING} this split was argued at: it is for the cases whose cost is the work they do, not the ones the standard run would rather not pay for"
    );
}

#[test]
fn invariants_hold_over_every_source() {
    let sources = workspace_sources();
    assert!(
        sources.len() >= 40,
        "the scan covered {} files; an empty scan must not look like a pass",
        sources.len()
    );
    let report = check_invariants(INVARIANTS, &sources);
    assert!(report.is_ok(), "{}", report.describe());
}

#[test]
fn every_exemption_is_exactly_the_invariants_the_file_trips() {
    let mut exempted: Vec<(&str, usize)> = EXEMPT
        .iter()
        .map(|exemption| (exemption.path, exemption.exempt_from.len()))
        .collect();
    exempted.sort_unstable();
    let mut expected = vec![
        (ENTRY_FILE, 3),
        (CLIENT_FILE, 3),
        (BINDING_FILE, 1),
        (INBOX_FILE, 1),
        (UNIX_ACCESS_FILE, 1),
    ];
    expected.sort_unstable();
    assert_eq!(
        exempted, expected,
        "the exemption table is not the one this test pins; argue for every change here"
    );

    let sources = workspace_sources();
    for exemption in EXEMPT {
        assert!(
            !exemption.reason.trim().is_empty(),
            "an exemption without a reason is not documented"
        );
        let source = sources
            .iter()
            .find(|source| source.path == exemption.path)
            .unwrap_or_else(|| panic!("{} is exempt but not in the scan", exemption.path));
        for id in exemption.exempt_from {
            let invariant = find(id).expect("an exemption names a listed invariant");
            assert!(
                invariant.covers(&source.path),
                "{id} does not cover {}, so exempting it excuses nothing",
                exemption.path
            );
            assert!(
                !(invariant.check)(source).is_empty(),
                "{id} no longer trips {}; drop the exemption",
                exemption.path
            );
        }
    }
}

#[test]
fn the_acceptor_lists_name_the_same_files() {
    let mut excused: Vec<&str> = EXEMPT
        .iter()
        .filter(|exemption| exemption.exempt_from.contains(&"peer.one_stream_acceptor"))
        .map(|exemption| exemption.path)
        .collect();
    excused.sort_unstable();
    let mut acceptors = ACCEPTOR_FILES.to_vec();
    acceptors.sort_unstable();
    assert_eq!(
        excused, acceptors,
        "the files excused from peer.one_stream_acceptor and ACCEPTOR_FILES must be the same files"
    );
}

#[test]
fn the_persistent_state_invariant_covers_every_beacon_library_source() {
    let invariant = find("beacon.no_persistent_state")
        .expect("the beacon's no-state-on-disk invariant is listed");
    let sources = workspace_sources();
    let library_sources: Vec<&Source> = sources
        .iter()
        .filter(|source| {
            source.path.starts_with("src/beacon") || source.path.starts_with("beacon/")
        })
        .collect();
    assert!(
        !library_sources.is_empty(),
        "the beacon's library sources are not in the scan"
    );
    for source in library_sources {
        assert!(
            invariant.covers(&source.path),
            "{} is outside the no-state-on-disk invariant; add it to the scope",
            source.path
        );
    }
    assert!(
        !invariant.covers(ENTRY_FILE),
        "the entry point became part of the beacon's no-state claim; the claim is about the library"
    );
}

#[test]
fn the_entry_point_is_scanned_by_the_key_name_invariant() {
    assert!(
        find("identity.key_file_name_is_one_place")
            .expect("the key file's name is an invariant")
            .covers(ENTRY_FILE),
        "the entry point's key handling is not scanned at all"
    );
}

/// Every scanned source must be in one list or the other, so adding a crate is a deliberate act.
#[test]
fn every_scanned_source_is_shipped_code_or_the_test_rig() {
    for source in workspace_sources() {
        let listed = SHIPPED_SCOPE
            .iter()
            .chain(UNSHIPPED_SCOPE)
            .any(|scope| source.path.starts_with(scope));
        assert!(
            listed,
            "{} is scanned but in neither scope: add its crate to SHIPPED_SCOPE if it ships, or its tree to UNSHIPPED_SCOPE if it is test rig or dev tooling",
            source.path
        );
    }
}

#[test]
fn the_beacon_entry_crate_holds_only_the_entry_point() {
    let sources = workspace_sources();
    let entry_crate: Vec<&str> = sources
        .iter()
        .filter(|source| source.path.starts_with("beacon-server/"))
        .map(|source| source.path.as_str())
        .collect();
    assert_eq!(
        entry_crate,
        [ENTRY_FILE],
        "a second source in the entry-point crate must be added to the beacon's no-state claim or exempted here"
    );
}

/// The check reads the file as code, so a comment or string that spells the path is not a reach.
#[test]
fn the_seam_file_reaches_no_mechanism() {
    let real = include_str!("../src/witnesses/seam.rs");
    let clean = seam_file_violations(real);
    assert!(
        clean.is_empty(),
        "the real seam file must be clean: {clean:?}"
    );

    let doctored = format!("{real}\nuse mahbot_peers::internals::peer::RecordStore;\n");
    let report = seam_file_violations(&doctored);
    assert_eq!(
        report.len(),
        1,
        "the doctored file must be refused exactly once: {report:?}"
    );
    match &report[0] {
        Violation::SeamFileReachesInternals => {}
        other => panic!("the refusal must be the seam-file rule: {other:?}"),
    }

    let prose = format!(
        "{real}\n// use mahbot_peers::internals::peer::RecordStore;\n\
         const _: &str = \"mahbot_peers::internals::peer::RecordStore\";\n"
    );
    let unreached = seam_file_violations(&prose);
    assert!(
        unreached.is_empty(),
        "a comment or string that mentions the path is not a reach: {unreached:?}"
    );
}

/// A rule bound to one platform is gated with that platform and the feature, so a consumer build
/// compiles only its own rules. An attribute naming any other feature is a second mechanism.
#[test]
fn the_rig_mechanism_is_one() {
    let manifest = include_str!("../../Cargo.toml");
    assert!(
        manifest.contains("default = []"),
        "the manifest has no empty default feature list"
    );
    assert!(
        manifest.contains("internals = []"),
        "the manifest does not declare the `internals` feature"
    );
    let mechanism = include_str!("../../src/internals.rs");
    assert!(
        mechanism.contains("pub mod peer"),
        "the mechanism is not one module re-exporting the closed surface"
    );
    type Items = Vec<(String, String, String)>;
    fn gated(sources: &[Source]) -> (Items, Items) {
        let mut mechanism = Items::new();
        let mut platform = Items::new();
        for source in sources {
            let lines: Vec<&str> = source.text.lines().collect();
            let mut index = 0;
            while index < lines.len() {
                if !lines[index].trim().starts_with("#[") {
                    index += 1;
                    continue;
                }
                let (attribute, next) = attribute_at(&lines, index);
                let item = lines[next..].iter().map(|line| line.trim()).find(|line| {
                    !line.is_empty() && !line.starts_with("//") && !line.starts_with("#[")
                });
                if cfg_gates_internals(&attribute)
                    && let Some(item) = item
                {
                    let found = (source.path.clone(), attribute, item.to_owned());
                    if PLATFORM_GATES.contains(&found.1.as_str()) {
                        platform.push(found);
                    } else {
                        mechanism.push(found);
                    }
                }
                index = next;
            }
        }
        mechanism.sort();
        platform.sort();
        (mechanism, platform)
    }

    /// The three spellings a platform gate takes; any other `internals` attribute is a second.
    const PLATFORM_GATES: [&str; 3] = [
        "#[cfg(any(unix, feature = \"internals\"))]",
        "#[cfg(any(target_os = \"macos\", feature = \"internals\"))]",
        "#[cfg(any(windows, feature = \"internals\"))]",
    ];

    let sources = workspace_sources();
    let mut internals = vec![
        (
            "src/lib.rs".to_owned(),
            "#[cfg(feature = \"internals\")]".to_owned(),
            "pub mod internals;".to_owned(),
        ),
        (
            "src/identity.rs".to_owned(),
            "#[cfg(feature = \"internals\")]".to_owned(),
            "pub use key::{Identity, PeerId, PublicKey};".to_owned(),
        ),
        (
            "src/identity.rs".to_owned(),
            "#[cfg(not(feature = \"internals\"))]".to_owned(),
            "pub(crate) use key::{Identity, PeerId, PublicKey};".to_owned(),
        ),
    ];
    internals.sort();
    let (mechanism, platform) = gated(&sources);
    assert_eq!(
        mechanism, internals,
        "a second way into the internals is gated by a feature"
    );
    assert!(
        !platform.is_empty(),
        "the platform gates were not found, so the pin proves nothing"
    );
    const ACCESS_FILES: [&str; 3] = [
        "src/identity/access/mod.rs",
        "src/identity/access/windows.rs",
        "src/identity/keyfile.rs",
    ];
    for (path, _, item) in &platform {
        assert!(
            ACCESS_FILES.contains(&path.as_str()),
            "a platform gate narrows the mechanism outside the access-deciding files: \
             {path} gates `{item}`"
        );
    }
    for file in ACCESS_FILES {
        assert!(
            platform.iter().any(|(path, _, _)| path == file),
            "{file} has no platform gate, so the narrowing is not the one this check pins"
        );
    }
}

#[test]
fn the_capability_inventory_holds_its_floor() {
    let capabilities = capabilities();
    assert!(
        capabilities.len() >= 373,
        "the inventory shrank to {} capabilities",
        capabilities.len()
    );
}
