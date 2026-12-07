//! Machine cases: disjoint roots and identities, isolation, disposal and no
//! shared state.

use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use mahbot_peers::internals::peer::KEEPER_SETTLE;
use mahbot_peers::peer::Transport;
use mahbot_peers::peer::TransportError;
use mahbot_peers::peer::{Executor, Limits, LimitsError, Machine as Seam, MachineError};

use crate::actions::Executions;
use crate::clock::block_on;
use crate::invariants as table;
use crate::machine::{GONE_ROOT, IsolationRefused};
use crate::runner::{Runner as RigRunner, Supplies};
use crate::sim::Sim;

use super::support::io_error;

/// What a refused machine must not leave: no key, no log, no records and no store.
const DURABLE_STATE: &[&str] = &[
    "identity.key",
    "audit.log",
    "audit.lock",
    "peers",
    "messages",
    "actions",
];

/// Assert `root` holds nothing, naming the durable state if any of it is there.
fn holds_nothing(root: &Path, what: &str) -> Result<(), String> {
    for name in DURABLE_STATE {
        if root.join(name).exists() {
            return Err(format!("{what} left `{name}` under its root"));
        }
    }
    let left = fs::read_dir(root)
        .map_err(io_error)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(io_error)?;
    if !left.is_empty() {
        return Err(format!("{what} left {left:?} under its root"));
    }
    Ok(())
}

/// A machine refused for its limits or its transport is refused before anything is created, so
/// the root holds no key, no log, no records and no store.
///
/// The configuration refusals are the whole of what a machine checks before it writes: a failure
/// limit that closes every pair from its first read, an attempt lifetime under the second a
/// comparison needs, an idle timeout QUIC cannot express, one the keeper cannot settle inside,
/// and a keep-alive that is not shorter than the idle timeout. Each is the typed error naming the
/// fact, and each leaves the root as it was.
pub(crate) fn a_refused_machine_leaves_nothing_behind() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let handle = sim.machine().map_err(io_error)?;
        let executor = Executions::new(sim.clock().runtime());
        let root = sim.place("refused");
        fs::create_dir(&root).map_err(io_error)?;
        let open = |limits: Limits, transport: Transport| {
            let (config, _) = RigRunner::config(
                &sim,
                None,
                &handle,
                root.clone(),
                Supplies::default(),
                Some(executor.clone() as Arc<dyn Executor>),
                None,
                limits,
                transport,
                sim.clock().runtime(),
            );
            Seam::open(config)
        };
        // A limit of no tolerated failure closes every pair from its first read.
        match open(Limits::default().with_max_failures(0), Transport::default()) {
            Err(MachineError::Limits(LimitsError::NoFailures)) => {}
            Ok(_) => {
                return Err("a machine whose failure limit is zero opened".to_owned());
            }
            Err(error) => {
                return Err(format!(
                    "a machine whose failure limit is zero was answered {error}"
                ));
            }
        }
        holds_nothing(&root, "a machine refused for its failure limit")?;
        // An attempt lifetime under one second expires before a person can compare.
        match open(
            Limits::default().with_attempt_lifetime(Duration::from_millis(999)),
            Transport::default(),
        ) {
            Err(MachineError::Limits(LimitsError::AttemptLifetime { attempt_lifetime }))
                if attempt_lifetime < Duration::from_secs(1) => {}
            Ok(_) => {
                return Err("a machine whose attempt lifetime is under a second opened".to_owned());
            }
            Err(error) => {
                return Err(format!(
                    "a machine whose attempt lifetime is under a second was answered {error}"
                ));
            }
        }
        holds_nothing(&root, "a machine refused for its attempt lifetime")?;
        // An idle timeout that does not fit a QUIC variable integer is one the endpoint cannot
        // build.
        match open(
            Limits::default(),
            Transport::default()
                .with_idle_timeout(Duration::MAX)
                .with_keep_alive(None),
        ) {
            Err(MachineError::Transport(TransportError::IdleTimeout)) => {}
            Ok(_) => {
                return Err("a machine whose idle timeout QUIC cannot express opened".to_owned());
            }
            Err(error) => {
                return Err(format!(
                    "a machine whose idle timeout QUIC cannot express was answered {error}"
                ));
            }
        }
        holds_nothing(&root, "a machine refused for its transport")?;
        // An idle timeout the keeper cannot settle a fresh connection inside is refused by the
        // same check the manager makes, before the key exists.
        match open(
            Limits::default(),
            Transport::default()
                .with_idle_timeout(KEEPER_SETTLE)
                .with_keep_alive(None),
        ) {
            Err(MachineError::Transport(TransportError::IdleTimeoutTooShort { idle_timeout }))
                if idle_timeout == KEEPER_SETTLE => {}
            Ok(_) => {
                return Err("a machine whose idle timeout is the keeper's window opened".to_owned());
            }
            Err(error) => {
                return Err(format!(
                    "a machine whose idle timeout is the keeper's window was answered {error}"
                ));
            }
        }
        holds_nothing(&root, "a machine refused for its idle timeout")?;
        // A keep-alive that is not shorter than the idle timeout could never fire.
        let idle = KEEPER_SETTLE + Duration::from_secs(1);
        match open(
            Limits::default(),
            Transport::default()
                .with_idle_timeout(idle)
                .with_keep_alive(Some(idle)),
        ) {
            Err(MachineError::Transport(TransportError::KeepAliveNotBelowIdle {
                keep_alive,
                idle_timeout,
            })) if keep_alive == idle && idle_timeout == idle => {}
            Ok(_) => {
                return Err("a machine whose keep-alive never fires opened".to_owned());
            }
            Err(error) => {
                return Err(format!(
                    "a machine whose keep-alive never fires was answered {error}"
                ));
            }
        }
        holds_nothing(&root, "a machine refused for its keep-alive")?;
        // The root is intact, so a machine over it opens: the refusals cost nothing.
        let (config, _) = RigRunner::config(
            &sim,
            None,
            &handle,
            root.clone(),
            Supplies::default(),
            Some(executor as Arc<dyn Executor>),
            None,
            Limits::default(),
            Transport::default(),
            sim.clock().runtime(),
        );
        Seam::open(config)
            .map_err(|error| format!("the root was not intact after the refusals: {error}"))?;
        Ok(())
    })
}

pub(crate) fn machines_are_distinct() -> Result<(), String> {
    let sim = Sim::new().map_err(io_error)?;
    let first = sim.machine().map_err(io_error)?;
    let second = sim.machine().map_err(io_error)?;
    if first.root_id() == second.root_id() {
        return Err("two machines share a root".to_owned());
    }
    if first.fingerprint() == second.fingerprint() {
        return Err("two machines share an identity".to_owned());
    }
    if first.fingerprint() == second.fingerprint() {
        return Err("two machines share a fingerprint".to_owned());
    }
    if first.addr() == second.addr() {
        return Err("two machines share an address".to_owned());
    }
    Ok(())
}

pub(crate) fn foreign_root_is_refused() -> Result<(), String> {
    let sim = Sim::new().map_err(io_error)?;
    let first = sim.machine().map_err(io_error)?;
    let second = sim.machine().map_err(io_error)?;
    first
        .storage()
        .write("note.txt", b"from the first")
        .map_err(io_error)?;
    // A file in one root is simply absent from the other: the roots are
    // disjoint, not merely separately addressed.
    match second.storage().read("note.txt") {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        other => {
            return Err(format!(
                "the other machine's root already holds a file of that name: {other:?}"
            ));
        }
    }
    second
        .storage()
        .write("note.txt", b"from the second")
        .map_err(io_error)?;
    if first.storage().read("note.txt").map_err(io_error)? != b"from the first" {
        return Err("a machine saw another machine's write".to_owned());
    }
    match second.storage().open(first.root_id()) {
        Err(IsolationRefused { asked, own })
            if asked == first.root_id() && own == second.root_id() =>
        {
            Ok(())
        }
        Ok(_) => Err("a storage capability opened another machine's root".to_owned()),
        Err(other) => Err(format!("the refusal named the wrong pair: {other}")),
    }?;
    if second.storage().open(second.root_id()).is_err() {
        return Err("a storage capability refused its own root".to_owned());
    }
    for name in [
        "../escape",
        "/etc/passwd",
        "a/../../escape",
        "./note.txt",
        "",
    ] {
        match first.storage().read(name) {
            Err(error) if error.kind() == io::ErrorKind::InvalidInput => {}
            other => {
                return Err(format!(
                    "`{name}` was not refused as a name that leaves the root: {other:?}"
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn machines_are_disposed_independently() -> Result<(), String> {
    let sim = Sim::new().map_err(io_error)?;
    let first = sim.machine().map_err(io_error)?;
    let second = sim.machine().map_err(io_error)?;
    first
        .storage()
        .write("keep.txt", b"first")
        .map_err(io_error)?;
    second
        .storage()
        .write("keep.txt", b"second")
        .map_err(io_error)?;
    if sim.live_roots() != 2 {
        return Err(format!(
            "two machines left {} roots behind",
            sim.live_roots()
        ));
    }
    drop(first);
    if sim.live_roots() != 1 {
        return Err(format!(
            "dropping one machine left {} roots, not one",
            sim.live_roots()
        ));
    }
    if second.storage().read("keep.txt").map_err(io_error)? != b"second" {
        return Err("the surviving machine lost its data".to_owned());
    }
    drop(second);
    if sim.live_roots() != 0 {
        return Err(format!(
            "the simulation still holds {} roots",
            sim.live_roots()
        ));
    }
    Ok(())
}

pub(crate) fn machine_handle_names_no_path() -> Result<(), String> {
    let invariant = table::find("harness.handle_names_no_path")
        .ok_or_else(|| "the handle invariant is not in the table".to_owned())?;
    let handle = table::workspace_sources()
        .into_iter()
        .find(|source| source.path == table::MACHINE_FILE)
        .ok_or_else(|| format!("{} was not scanned", table::MACHINE_FILE))?;
    match (invariant.check)(&handle).first() {
        None => Ok(()),
        Some(finding) => Err(format!("the machine handle names a path at {finding}")),
    }
}

pub(crate) fn simulations_share_no_state() -> Result<(), String> {
    let one = Sim::new().map_err(io_error)?;
    let other = Sim::new().map_err(io_error)?;
    let first = one.machine().map_err(io_error)?;
    let second = other.machine().map_err(io_error)?;
    // Same name, different simulations: neither may see the other's bytes.
    first
        .storage()
        .write("state.txt", b"one")
        .map_err(io_error)?;
    second
        .storage()
        .write("state.txt", b"two")
        .map_err(io_error)?;
    if first.storage().read("state.txt").map_err(io_error)? != b"one" {
        return Err("two simulations share a storage root".to_owned());
    }
    one.link().send(first.addr(), second.addr(), vec![7]);
    if !other.link().trace().is_empty() {
        return Err("a datagram crossed between simulations".to_owned());
    }
    let untouched = other.clock().elapsed();
    block_on(one.clock().advance(Duration::from_secs(1)));
    if other.clock().elapsed() != untouched {
        return Err("advancing one clock moved another".to_owned());
    }
    if one.live_roots() != 1 || other.live_roots() != 1 {
        return Err("the simulations do not own one root each".to_owned());
    }
    Ok(())
}

pub(crate) fn dead_root_is_refused() -> Result<(), String> {
    let sim = Sim::new().map_err(io_error)?;
    let machine = sim.machine().map_err(io_error)?;
    machine
        .storage()
        .write("keep.txt", b"still here")
        .map_err(io_error)?;
    // The simulation owns the temporary parent; its removal takes every machine
    // root with it, and a handle to a gone root must not quietly recreate one or
    // answer "no such file" for a root that vanished. The refusal carries its own
    // message, so a read that merely found no file cannot be mistaken for it.
    drop(sim);
    let refuse = |operation: &str, result: io::Result<()>| -> Result<(), String> {
        match result {
            Err(error) if error.to_string() == GONE_ROOT => Ok(()),
            other => Err(format!(
                "a machine whose root is gone did not refuse a {operation}: {other:?}"
            )),
        }
    };
    refuse("write", machine.storage().write("keep.txt", b"gone"))?;
    refuse("read", machine.storage().read("keep.txt").map(|_| ()))
}
