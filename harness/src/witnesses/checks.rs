//! Two source checks that read the library's own code.

use super::support::source;

/// This case adds the forms the invariant's positive control does not exercise, so a checker that
/// only catches its own control fails here.
pub(crate) fn an_action_body_cannot_reach_a_capability_by_source() -> Result<(), String> {
    use crate::invariants::find;
    let invariant = find("actions.no_capability_from_a_body")
        .ok_or_else(|| "actions.no_capability_from_a_body is not in the table".to_owned())?;
    for path in ["src/peer/actions/wire.rs", "src/peer/actions/store.rs"] {
        if !invariant.covers(path) {
            return Err(format!("the claim no longer covers {path}"));
        }
    }
    let at = |text: &str| source("src/peer/actions.rs", text);
    for form in [
        "let question = Question { .. };",
        "rights.grant(&pair, right, person, None)?;",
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

pub(crate) fn the_pair_has_one_stream_acceptor() -> Result<(), String> {
    use crate::invariants::{ACCEPTOR_FILES, exempt, find};
    let third = find("peer.one_stream_acceptor")
        .ok_or_else(|| "peer.one_stream_acceptor is not in the table".to_owned())?;
    let per_file = find("peer.one_acceptor_per_file")
        .ok_or_else(|| "peer.one_acceptor_per_file is not in the table".to_owned())?;
    for path in ACCEPTOR_FILES {
        if !exempt("peer.one_stream_acceptor", path) {
            return Err(format!(
                "{path} accepts a stream but has no documented exemption"
            ));
        }
    }
    for path in ["src/peer/messages.rs", "src/peer/actions.rs"] {
        if !third.covers(path) {
            return Err(format!("the claim no longer covers {path}"));
        }
    }
    let accepted = "let (send, recv) = connection.accept_bi().await?;";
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
        let together = "let first = connection.accept_bi(); let second = connection.accept_bi();";
        if (per_file.check)(&source(path, together)).is_empty() {
            return Err(format!(
                "two acceptors on one line in {path} are not flagged"
            ));
        }
    }
    Ok(())
}

/// The harness storage worker's untimed wait is allowed only in its exact file, and every
/// forbidden timed wait, clock and channel receive is still flagged there and Condvar elsewhere.
pub(crate) fn the_storage_worker_waits_without_a_clock() -> Result<(), String> {
    use crate::invariants::{HARNESS_WORKER_FILE, ROOT_LOCK_FILE, find};
    let invariant = find("workspace.single_source_of_time")
        .ok_or_else(|| "workspace.single_source_of_time is not in the table".to_owned())?;
    if !invariant.covers(HARNESS_WORKER_FILE) {
        return Err(format!(
            "the time claim no longer covers {HARNESS_WORKER_FILE}"
        ));
    }
    let allowed = concat!(
        "let ready = Cond",
        "var::new();\nlet state = ready.wait(state);\n"
    );
    if !(invariant.check)(&source(HARNESS_WORKER_FILE, allowed)).is_empty() {
        return Err(format!(
            "the time claim flags the worker's untimed wait in {HARNESS_WORKER_FILE}"
        ));
    }
    if !(invariant.check)(&source(ROOT_LOCK_FILE, allowed)).is_empty() {
        return Err("the time claim flags the file-backed root lock's untimed wait".to_owned());
    }
    if (invariant.check)(&source("harness/src/memory.rs", allowed)).is_empty() {
        return Err(
            "the time claim allows a condition variable outside the two untimed-wait files"
                .to_owned(),
        );
    }
    for forbidden in [
        concat!("let _ = ready.wait_", "timeout(state, bound);"),
        concat!("let _ = ready.wait_", "until(state, deadline);"),
        concat!("std::thread::par", "k_timeout(bound);"),
        concat!("std::thread::par", "k();"),
        concat!("std::thread::sle", "ep(bound);"),
        concat!("let now = Instant::n", "ow();"),
        concat!("let now = SystemTime::n", "ow();"),
        concat!("let _ = tokio::", "time::sleep(bound);"),
        concat!("let answer = channel.rec", "v_timeout(bound);"),
        concat!("let answer = channel.rec", "v();"),
        concat!("let answer = Receiver::rec", "v();"),
    ] {
        if (invariant.check)(&source(HARNESS_WORKER_FILE, forbidden)).is_empty() {
            return Err(format!(
                "the time claim no longer flags `{forbidden}` in {HARNESS_WORKER_FILE}"
            ));
        }
    }
    Ok(())
}
