//! Storage-contract witnesses: a machine driven over a non-file `Storage`, the file-backed
//! store's root refusal and contract, its startup sweep and findings, injected store failures and
//! store-error classification, damage reported on the machine's trouble surface, the identity
//! record's never-minted/never-replaced rule, and the record-value bound.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::internals::keyfile::{self, KeyFileError};
use mahbot_peers::internals::peer::keys;
use mahbot_peers::internals::peer::{MAX_RECORD_BYTES, staging_scope};
use mahbot_peers::peer::{
    ActionAnswer, ActionError, ActionId, Binding, Confirmation, Deliveries, FileStorage,
    FileStorageError, Limits, MAX_ACTION_BODY_BYTES, MAX_BODY_BYTES, MAX_DOCUMENT_BYTES,
    MAX_RECORD_VALUE_BYTES, Machine as Seam, MachineError, MessageError, Opening, Outcome, Pair,
    PersonName, Refusal, Registration, Retry, Storage, StorageError, StorageFinding, Transport,
};

use crate::actions::Executions;
use crate::beacon::TestBeacon;
use crate::clock::block_on;
use crate::machine::Machine;
use crate::memory::{Faults, MemoryStorage, faulted};
use crate::messages::{Collected, NOW, reference};
use crate::pairing::{self, LEFT_LABEL, RIGHT_LABEL, Scaffold, binding};
use crate::runner::{Runner, SEAM_BUDGET, Supplies};
use crate::sim::{Sim, poll_until, within};
use crate::threaded::ThreadedStorage;
use crate::witnesses::support::{StrErr, io_error, record_pair_both, temp_root, world};

/// The harness machine template carrying the socket and transport is not the identity's source:
/// the storage passed here is.
fn open_over(
    sim: &Sim,
    template: &Machine,
    storage: Arc<dyn Storage>,
    beacon: Option<&TestBeacon>,
    supplies: Supplies,
    executor: Option<Arc<dyn mahbot_peers::peer::Executor>>,
    binding: Option<Binding>,
) -> Result<Arc<Seam>, MachineError> {
    let config = Runner::config(
        sim,
        beacon,
        template,
        storage,
        supplies,
        executor,
        binding,
        Limits::default(),
        Transport::default(),
        sim.clock().runtime(),
    );
    Seam::open(config)
}

fn open_plain(
    sim: &Sim,
    template: &Machine,
    storage: Arc<dyn Storage>,
) -> Result<Arc<Seam>, String> {
    open_over(
        sim,
        template,
        storage,
        None,
        Supplies::default(),
        None,
        None,
    )
    .str_err()
}

fn person(name: &str) -> Result<PersonName, String> {
    PersonName::new(name).str_err()
}

fn label(name: &str) -> Result<mahbot_peers::peer::Label, String> {
    mahbot_peers::peer::Label::new(name).str_err()
}

fn memory_of(machine: &Machine) -> Result<Arc<MemoryStorage>, String> {
    machine
        .root
        .memory_storage()
        .ok_or_else(|| "the machine was not built over memory storage".to_owned())
}

fn threaded_of(machine: &Machine) -> Result<Arc<ThreadedStorage>, String> {
    machine
        .root
        .threaded_storage()
        .ok_or_else(|| "the machine was not built over threaded memory storage".to_owned())
}

/// Record the pair and open the left machine over a faulted view of its memory; the caller keeps
/// both templates alive for the case.
fn faulted_seam(
    sim: &Sim,
    left: &Machine,
    right: &Machine,
    faults: &Arc<Faults>,
) -> Result<(Arc<Seam>, Fingerprint), String> {
    record_pair_both(left, right)?;
    let memory = memory_of(left)?;
    let seam = open_plain(sim, left, faulted(memory, Arc::clone(faults)))?;
    Ok((seam, right.fingerprint()))
}

fn tree_snapshot(root: &Path) -> Result<BTreeSet<String>, String> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeSet<String>) -> Result<(), String> {
        let mut entries = Vec::new();
        for entry in fs::read_dir(dir).str_err()? {
            entries.push(entry.str_err()?);
        }
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let path = entry.path();
            let name = path
                .strip_prefix(base)
                .str_err()?
                .to_string_lossy()
                .into_owned();
            let metadata = fs::symlink_metadata(&path).str_err()?;
            if metadata.is_dir() {
                out.insert(format!("dir:{name}"));
                walk(base, &path, out)?;
            } else {
                let bytes = fs::read(&path).str_err()?;
                out.insert(format!(
                    "file:{name}:{}:{}",
                    bytes.len(),
                    String::from_utf8_lossy(&bytes)
                ));
            }
        }
        Ok(())
    }
    let mut out = BTreeSet::new();
    walk(root, root, &mut out)?;
    Ok(out)
}

/// One store condition's retry, person-can-help and detail, in the shape the witnesses compare.
fn classification(retry: Retry, person_can_help: bool, detail: &str) -> (Retry, bool, String) {
    (retry, person_can_help, detail.to_owned())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).str_err()
}

fn make_private_dir(path: &Path) -> Result<(), String> {
    fs::create_dir(path).str_err()?;
    #[cfg(unix)]
    set_mode(path, 0o700)?;
    Ok(())
}

/// Two Seam machines registered with one beacon and joined through the ceremony, with both
/// memories wrapped so a case can inject store failures at any point. Both templates supply the
/// sockets; the wrapped memories supply the durable records.
struct SeamPair {
    sim: Sim,
    _beacon: TestBeacon,
    left: Arc<Seam>,
    right: Arc<Seam>,
    right_memory: Arc<MemoryStorage>,
    right_faults: Arc<Faults>,
    deliveries: Arc<Collected>,
    executions: Arc<Executions>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for SeamPair {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl SeamPair {
    async fn start() -> Result<Self, String> {
        let (sim, beacon) = world()?;
        let left_template = sim.memory_machine().map_err(io_error)?;
        let right_template = sim.memory_machine().map_err(io_error)?;
        let right_memory = memory_of(&right_template)?;
        let right_faults = Arc::new(Faults::default());
        let executions = Executions::new(sim.clock().runtime());
        let deliveries = Collected::new();
        let left_storage: Arc<dyn Storage> = left_template.storage_handle();
        let right_storage = faulted(right_memory.clone(), Arc::clone(&right_faults));
        let left = open_over(
            &sim,
            &left_template,
            left_storage,
            Some(&beacon),
            Supplies::default(),
            Some(Arc::clone(&executions) as Arc<dyn mahbot_peers::peer::Executor>),
            Some(binding(LEFT_LABEL)?),
        )
        .str_err()?;
        let right_supplies = Supplies {
            deliveries: Some(Arc::clone(&deliveries) as Arc<dyn Deliveries>),
            ..Supplies::default()
        };
        let right = open_over(
            &sim,
            &right_template,
            right_storage,
            Some(&beacon),
            right_supplies,
            Some(Arc::clone(&executions) as Arc<dyn mahbot_peers::peer::Executor>),
            Some(binding(RIGHT_LABEL)?),
        )
        .str_err()?;
        let mut tasks = vec![
            tokio::spawn(Arc::clone(&left).run()),
            tokio::spawn(Arc::clone(&right).run()),
        ];
        poll_until(&sim, SEAM_BUDGET, || {
            let ready = left.state().registration == Some(Registration::Registered)
                && right.state().registration == Some(Registration::Registered);
            Ok(ready.then_some(()))
        })
        .await?;
        let invitation = within(&sim, SEAM_BUDGET, right.invitation())
            .await?
            .str_err()?;
        let (left_outcome, right_outcome) = within(&sim, SEAM_BUDGET, async {
            tokio::join!(
                left.pair(Opening::Initiate(invitation.clone()), |_: Confirmation| {
                    true
                }),
                right.pair(Opening::Respond(invitation), |_: Confirmation| true),
            )
        })
        .await?;
        match left_outcome {
            Ok(Outcome::Paired { .. }) => {}
            other => return Err(format!("the initiator did not pair: {other:?}")),
        }
        match right_outcome {
            Ok(Outcome::Paired { .. }) => {}
            other => return Err(format!("the responder did not pair: {other:?}")),
        }
        let left_peer = left.peer(&right.identity()).str_err()?;
        tasks.push(tokio::spawn(async move {
            let _ = left_peer.run().await;
        }));
        let right_peer = right.peer(&left.identity()).str_err()?;
        tasks.push(tokio::spawn(async move {
            let _ = right_peer.run().await;
        }));
        poll_until(&sim, SEAM_BUDGET, || {
            let left_ready = left
                .peer(&right.identity())
                .ok()
                .and_then(|peer| peer.state())
                .is_some_and(|state| state.route.is_some());
            let right_ready = right
                .peer(&left.identity())
                .ok()
                .and_then(|peer| peer.state())
                .is_some_and(|state| state.route.is_some());
            Ok((left_ready && right_ready).then_some(()))
        })
        .await?;
        Ok(Self {
            sim,
            _beacon: beacon,
            left,
            right,
            right_memory,
            right_faults,
            deliveries,
            executions,
            tasks,
        })
    }
}

/// The headline seam witness: a non-file `Storage` drives two machines end to end, and every
/// record they keep lives in that storage rather than under either root.
pub(crate) fn a_machine_runs_end_to_end_over_memory_storage() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.memory_machine().map_err(io_error)?;
        let right = sim.memory_machine().map_err(io_error)?;
        let executions = Executions::new(sim.clock().runtime());
        let deliveries = Collected::new();
        let scaffold = Scaffold {
            sim,
            beacon,
            left,
            right,
            executions,
        };
        let right_supplies = Supplies {
            deliveries: Some(Arc::clone(&deliveries) as Arc<dyn Deliveries>),
            ..Supplies::default()
        };
        let (left_runner, right_runner) = pairing::runners(
            &scaffold,
            Supplies::default(),
            right_supplies,
            Some(binding(LEFT_LABEL)?),
            Some(binding(RIGHT_LABEL)?),
        )?;
        left_runner.run();
        right_runner.run();
        pairing::registered(&scaffold.sim, &left_runner, &right_runner).await?;
        pairing::joined(&scaffold, &left_runner, &right_runner).await?;

        let left_pair = Pair::new(scaffold.right.fingerprint(), &label(LEFT_LABEL)?);
        let right_pair = Pair::new(scaffold.left.fingerprint(), &label(RIGHT_LABEL)?);
        left_runner
            .machine
            .rights()
            .grant(&left_pair, crate::rights::write(), person("egor")?, None)
            .map(drop)
            .str_err()?;
        right_runner
            .machine
            .rights()
            .grant(&right_pair, crate::rights::write(), person("egor")?, None)
            .map(drop)
            .str_err()?;

        let body = "the memory storage carries this";
        let envelope = left_runner
            .machine
            .send(&scaffold.right.fingerprint(), reference(body))
            .str_err()?;
        poll_until(&scaffold.sim, SEAM_BUDGET, || {
            let held = deliveries.deliveries();
            if held.is_empty() {
                return Ok(None);
            }
            if held.len() != 1 {
                return Err(format!(
                    "the receiving sink holds {} messages, not one",
                    held.len()
                ));
            }
            if held[0].sender != scaffold.left.fingerprint() {
                return Err("the delivered message names another author".to_owned());
            }
            if held[0].text.clone() != body {
                return Err("the delivered body is not the one composed".to_owned());
            }
            Ok(Some(()))
        })
        .await?;
        poll_until(&scaffold.sim, SEAM_BUDGET, || {
            let pending = left_runner
                .machine
                .messages()
                .pending(&scaffold.right.fingerprint())
                .str_err()?;
            // The receiver took it, so the sender's queue empties once its offer settles.
            Ok(pending.is_empty().then_some(()))
        })
        .await?;

        let left_memory = memory_of(&scaffold.left)?;
        let right_memory = memory_of(&scaffold.right)?;
        let id = envelope.id();
        let taken_key =
            keys::message_taken(&scaffold.left.fingerprint(), keys::bucket(id.as_bytes()));
        let left_keys = left_memory.keys();
        let right_keys = right_memory.keys();
        for expected in [
            keys::IDENTITY.to_owned(),
            keys::peer(&scaffold.right.fingerprint()),
            keys::message_meta(&scaffold.right.fingerprint()),
        ] {
            if !left_keys.contains(&expected) {
                return Err(format!(
                    "the sending machine's memory storage holds no `{expected}` record; it has \
                     {left_keys:?}"
                ));
            }
        }
        for expected in [
            keys::IDENTITY.to_owned(),
            keys::peer(&scaffold.left.fingerprint()),
            keys::message_meta(&scaffold.left.fingerprint()),
            taken_key.clone(),
        ] {
            if !right_keys.contains(&expected) {
                return Err(format!(
                    "the receiving machine's memory storage holds no `{expected}` record; it has \
                     {right_keys:?}"
                ));
            }
        }
        for key in left_keys.iter().chain(right_keys.iter()) {
            if !keys::recognised(key) {
                return Err(format!(
                    "the memory storage holds an unknown record `{key}`"
                ));
            }
        }
        if envelope.count() != 1 {
            return Err(format!(
                "the first message carried count {}, not one",
                envelope.count()
            ));
        }

        // The records are durable in the storage, not merely in the running machine's memory:
        // an identity decoded from the stored bytes names the same machine, a reopened record
        // store still reads the pair and its right, and neither root carries a record file.
        let identity_bytes = left_memory
            .get(keys::IDENTITY)
            .ok_or("the memory storage holds no identity record")?;
        let decoded = keyfile::decode(&identity_bytes).str_err()?;
        if decoded.fingerprint() != scaffold.left.fingerprint() {
            return Err("the stored identity record names another machine".to_owned());
        }
        let reopened = scaffold.left.reopen_records()?;
        let record = reopened
            .reread(&scaffold.right.fingerprint())
            .str_err()?
            .ok_or("the reopened store lost the peer record")?;
        if !record.is_paired() || record.rights().is_empty() {
            return Err(
                "the reopened peer record is not a pair with its grant in memory storage"
                    .to_owned(),
            );
        }
        let reopened_right = scaffold.right.reopen_records()?;
        let right_record = reopened_right
            .reread(&scaffold.left.fingerprint())
            .str_err()?
            .ok_or("the other reopened store lost its peer record")?;
        if !right_record.is_paired() || right_record.rights().is_empty() {
            return Err(
                "the receiver's reopened peer record is not a pair with its grant in memory \
                 storage"
                    .to_owned(),
            );
        }
        for root in [&scaffold.left, &scaffold.right] {
            let mut entries = fs::read_dir(root.root.path()).str_err()?;
            if entries.next().is_some() {
                return Err(format!(
                    "a memory-storage machine's root {:?} carries files",
                    root.root.path()
                ));
            }
        }
        // The machine takes its storage's exclusive section around every read-decide-write
        // operation and calls the storage while it is held; every section is released again.
        for (side, memory) in [("sending", &left_memory), ("receiving", &right_memory)] {
            if memory.exclusive_calls() == 0 || memory.guarded_ops() == 0 {
                return Err(format!(
                    "the {side} machine never took its storage's exclusive section ({} calls, {} \
                     operations inside)",
                    memory.exclusive_calls(),
                    memory.guarded_ops()
                ));
            }
            if memory.active_guards() != 0 {
                return Err(format!(
                    "the {side} machine left {} storage sections held",
                    memory.active_guards()
                ));
            }
        }
        Ok(())
    })
}

/// The same end-to-end seam over memory whose every storage call is served by one dedicated OS
/// thread, with the worker's counters, inner exclusive sections and deterministic stop proven.
pub(crate) fn a_machine_runs_over_a_dedicated_storage_thread() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.threaded_memory_machine().map_err(io_error)?;
        let right = sim.threaded_memory_machine().map_err(io_error)?;
        let left_memory = memory_of(&left)?;
        let right_memory = memory_of(&right)?;
        let left_threaded = threaded_of(&left)?;
        let right_threaded = threaded_of(&right)?;
        let case_thread = std::thread::current().id();
        for (side, threaded) in [("sending", &left_threaded), ("receiving", &right_threaded)] {
            if threaded.worker_thread_id() == case_thread {
                return Err(format!(
                    "the {side} storage worker is the case's own thread"
                ));
            }
            if threaded.started() == 0 {
                return Err(format!(
                    "the {side} storage worker served no call while the machine opened"
                ));
            }
        }
        if left_threaded.worker_thread_id() == right_threaded.worker_thread_id() {
            return Err("two threaded storages shared one worker thread".to_owned());
        }

        let executions = Executions::new(sim.clock().runtime());
        let deliveries = Collected::new();
        let scaffold = Scaffold {
            sim,
            beacon,
            left,
            right,
            executions,
        };
        let right_supplies = Supplies {
            deliveries: Some(Arc::clone(&deliveries) as Arc<dyn Deliveries>),
            ..Supplies::default()
        };
        let (left_runner, right_runner) = pairing::runners(
            &scaffold,
            Supplies::default(),
            right_supplies,
            Some(binding(LEFT_LABEL)?),
            Some(binding(RIGHT_LABEL)?),
        )?;
        left_runner.run();
        right_runner.run();
        pairing::registered(&scaffold.sim, &left_runner, &right_runner).await?;
        pairing::joined(&scaffold, &left_runner, &right_runner).await?;

        let left_pair = Pair::new(scaffold.right.fingerprint(), &label(LEFT_LABEL)?);
        let right_pair = Pair::new(scaffold.left.fingerprint(), &label(RIGHT_LABEL)?);
        left_runner
            .machine
            .rights()
            .grant(&left_pair, crate::rights::write(), person("egor")?, None)
            .map(drop)
            .str_err()?;
        right_runner
            .machine
            .rights()
            .grant(&right_pair, crate::rights::write(), person("egor")?, None)
            .map(drop)
            .str_err()?;

        let body = "the dedicated worker thread carries this";
        let envelope = left_runner
            .machine
            .send(&scaffold.right.fingerprint(), reference(body))
            .str_err()?;
        poll_until(&scaffold.sim, SEAM_BUDGET, || {
            let held = deliveries.deliveries();
            if held.is_empty() {
                return Ok(None);
            }
            if held.len() != 1 {
                return Err(format!(
                    "the receiving sink holds {} messages, not one",
                    held.len()
                ));
            }
            if held[0].sender != scaffold.left.fingerprint() {
                return Err("the delivered message names another author".to_owned());
            }
            if held[0].text.clone() != body {
                return Err("the delivered body is not the one composed".to_owned());
            }
            Ok(Some(()))
        })
        .await?;
        poll_until(&scaffold.sim, SEAM_BUDGET, || {
            let pending = left_runner
                .machine
                .messages()
                .pending(&scaffold.right.fingerprint())
                .str_err()?;
            Ok(pending.is_empty().then_some(()))
        })
        .await?;

        let right_id = scaffold.right.fingerprint();
        let left_before = (left_threaded.started(), left_threaded.completed());
        let right_before = (right_threaded.started(), right_threaded.completed());
        let left_state = left_runner.machine.state();
        let right_state = right_runner.machine.state();
        let left_peer = left_runner.machine.peer(&right_id).str_err()?;
        let peer_state = left_peer
            .state()
            .ok_or("the left machine's peer state vanished")?;
        let left_after = (left_threaded.started(), left_threaded.completed());
        let right_after = (right_threaded.started(), right_threaded.completed());
        if left_after.0 <= left_before.0 || right_after.0 <= right_before.0 {
            return Err(
                "reading the state projections did not reach the dedicated storage workers"
                    .to_owned(),
            );
        }
        if !left_state.peers.iter().any(|entry| entry.peer == right_id) {
            return Err("MachineState did not list the paired peer through the worker".to_owned());
        }
        if !right_state
            .peers
            .iter()
            .any(|entry| entry.peer == scaffold.left.fingerprint())
        {
            return Err(
                "the receiving MachineState did not list the paired peer through the worker"
                    .to_owned(),
            );
        }
        if peer_state.peer != right_id {
            return Err("PeerState names another peer".to_owned());
        }
        if peer_state.trouble.is_some() {
            return Err(format!(
                "a clean peer reported trouble: {:?}",
                peer_state.trouble
            ));
        }

        let id = envelope.id();
        let taken_key =
            keys::message_taken(&scaffold.left.fingerprint(), keys::bucket(id.as_bytes()));
        let left_keys = left_memory.keys();
        let right_keys = right_memory.keys();
        for expected in [
            keys::IDENTITY.to_owned(),
            keys::peer(&scaffold.right.fingerprint()),
            keys::message_meta(&scaffold.right.fingerprint()),
        ] {
            if !left_keys.contains(&expected) {
                return Err(format!(
                    "the sending machine's threaded memory storage holds no `{expected}` record; \
                     it has {left_keys:?}"
                ));
            }
        }
        for expected in [
            keys::IDENTITY.to_owned(),
            keys::peer(&scaffold.left.fingerprint()),
            keys::message_meta(&scaffold.left.fingerprint()),
            taken_key.clone(),
        ] {
            if !right_keys.contains(&expected) {
                return Err(format!(
                    "the receiving machine's threaded memory storage holds no `{expected}` \
                     record; it has {right_keys:?}"
                ));
            }
        }
        for key in left_keys.iter().chain(right_keys.iter()) {
            if !keys::recognised(key) {
                return Err(format!(
                    "the threaded memory storage holds an unknown record `{key}`"
                ));
            }
        }

        let identity_bytes = left_memory
            .get(keys::IDENTITY)
            .ok_or("the threaded memory storage holds no identity record")?;
        let decoded = keyfile::decode(&identity_bytes).str_err()?;
        if decoded.fingerprint() != scaffold.left.fingerprint() {
            return Err("the stored identity record names another machine".to_owned());
        }
        let reopened = scaffold.left.reopen_records()?;
        let record = reopened
            .reread(&scaffold.right.fingerprint())
            .str_err()?
            .ok_or("the reopened store lost the peer record")?;
        if !record.is_paired() || record.rights().is_empty() {
            return Err(
                "the reopened peer record is not a pair with its grant in threaded memory storage"
                    .to_owned(),
            );
        }
        let reopened_right = scaffold.right.reopen_records()?;
        let right_record = reopened_right
            .reread(&scaffold.left.fingerprint())
            .str_err()?
            .ok_or("the other reopened store lost its peer record")?;
        if !right_record.is_paired() || right_record.rights().is_empty() {
            return Err(
                "the receiver's reopened peer record is not a pair with its grant in threaded \
                 memory storage"
                    .to_owned(),
            );
        }
        for root in [&scaffold.left, &scaffold.right] {
            let mut entries = fs::read_dir(root.root.path()).str_err()?;
            if entries.next().is_some() {
                return Err(format!(
                    "a threaded-memory machine's root {:?} carries files",
                    root.root.path()
                ));
            }
        }

        for (side, memory, threaded) in [
            ("sending", &left_memory, &left_threaded),
            ("receiving", &right_memory, &right_threaded),
        ] {
            if threaded.started() == 0 || threaded.started() != threaded.completed() {
                return Err(format!(
                    "the {side} worker's calls do not balance ({} started, {} completed)",
                    threaded.started(),
                    threaded.completed()
                ));
            }
            if memory.exclusive_calls() == 0 || memory.guarded_ops() == 0 {
                return Err(format!(
                    "the {side} machine never took its storage's exclusive section ({} calls, {} \
                     operations inside)",
                    memory.exclusive_calls(),
                    memory.guarded_ops()
                ));
            }
            if memory.active_guards() != 0 {
                return Err(format!(
                    "the {side} machine left {} storage sections held",
                    memory.active_guards()
                ));
            }
        }

        for (side, threaded) in [("sending", &left_threaded), ("receiving", &right_threaded)] {
            threaded
                .stop()
                .map_err(|error| format!("stopping the {side} storage worker: {error}"))?;
            if !threaded.is_stopped() {
                return Err(format!(
                    "stopping the {side} storage worker left it running"
                ));
            }
            let before = threaded.started();
            match threaded.read(keys::IDENTITY) {
                Err(error) if error.retry() == Retry::Now && !error.person_can_help() => {}
                other => {
                    return Err(format!(
                        "a call to the stopped {side} storage worker answered {other:?}"
                    ));
                }
            }
            if threaded.started() != before {
                return Err(format!(
                    "a call after stopping the {side} storage worker was counted as started"
                ));
            }
        }
        Ok(())
    })
}

/// A root left by the old journal layout is refused as a whole, naming every item it holds, and
/// neither `records/` nor anything else is created or changed.
pub(crate) fn a_file_store_refuses_an_old_layout_root_and_names_it() -> Result<(), String> {
    let root = temp_root()?;
    let peer = "1".repeat(64);
    fs::write(root.path().join("identity.key"), b"an old identity key").str_err()?;
    for (dir, name, bytes) in [
        (
            "peers",
            format!("{peer}.record"),
            b"an old peer record".as_slice(),
        ),
        (
            "messages",
            format!("{peer}.messages"),
            b"an old message queue".as_slice(),
        ),
        (
            "actions",
            format!("{peer}.actions"),
            b"an old action memory".as_slice(),
        ),
    ] {
        let dir_path = root.path().join(dir);
        make_private_dir(&dir_path)?;
        fs::write(dir_path.join(name), bytes).str_err()?;
    }
    fs::write(root.path().join("audit.log"), b"an audit entry").str_err()?;
    let before = tree_snapshot(root.path())?;
    let refusal = match FileStorage::open(root.path()) {
        Ok(_) => {
            return Err("a root left by the old layout opened as a fresh store".to_owned());
        }
        Err(error) => error,
    };
    let resolved = fs::canonicalize(root.path()).str_err()?;
    match &refusal {
        FileStorageError::OldLayout { root: named, found } => {
            if *named != resolved {
                return Err(format!(
                    "the refusal names root {named:?}, not the resolved {resolved:?}"
                ));
            }
            for needle in ["identity.key", "peers", "messages", "actions"] {
                if !found.iter().any(|item| item.contains(needle)) {
                    return Err(format!(
                        "the old-layout refusal does not name `{needle}`: {found:?}"
                    ));
                }
            }
            if refusal.retry() != Retry::Never || !refusal.person_can_help() {
                return Err(
                    "an old-layout refusal is a person's repair with no automatic retry".to_owned(),
                );
            }
        }
        other => {
            return Err(format!(
                "the old-layout root failed as {other:?}, not OldLayout"
            ));
        }
    }
    if root.path().join("records").exists() {
        return Err("the refused old-layout root gained a `records/` directory".to_owned());
    }
    let after = tree_snapshot(root.path())?;
    if before != after {
        return Err("the old-layout root was modified by the refused open".to_owned());
    }

    // A zero-byte old record file is still old state: it is not a fresh root.
    let empty = temp_root()?;
    let old_peers = empty.path().join("peers");
    make_private_dir(&old_peers)?;
    fs::write(old_peers.join(format!("{peer}.record")), b"").str_err()?;
    match FileStorage::open(empty.path()) {
        Err(FileStorageError::OldLayout { found, .. })
            if found.iter().any(|item| item.contains("peers")) => {}
        Err(other) => {
            return Err(format!(
                "a zero-byte old-layout record failed as {other:?}, not OldLayout"
            ));
        }
        Ok(_) => {
            return Err("a zero-byte old-layout record opened as a fresh store".to_owned());
        }
    }
    Ok(())
}

/// Empty old directories, old lock markers, an old temporary and an audit log are inert: a fresh
/// store opens over them and reaches records.
pub(crate) fn a_file_store_opens_over_inert_old_leftovers() -> Result<(), String> {
    let root = temp_root()?;
    for dir in ["peers", "messages", "actions"] {
        let dir_path = root.path().join(dir);
        make_private_dir(&dir_path)?;
        let lock = dir_path.join("lock");
        fs::write(&lock, b"").str_err()?;
        #[cfg(unix)]
        set_mode(&lock, 0o600)?;
    }
    let root_lock = root.path().join("lock");
    fs::write(&root_lock, b"").str_err()?;
    #[cfg(unix)]
    set_mode(&root_lock, 0o600)?;
    let old_temp = root.path().join(".identity.key.abc123");
    fs::write(&old_temp, b"an old temporary").str_err()?;
    let audit = root.path().join("audit.log");
    fs::write(&audit, b"an audit entry").str_err()?;
    let before = tree_snapshot(root.path())?;

    let storage = FileStorage::open(root.path()).str_err()?;
    if FileStorage::records_dir(root.path()).exists() {
        return Err("a fresh store over inert leftovers created `records/`".to_owned());
    }
    if !storage.list("").str_err()?.is_empty() {
        return Err("a fresh store over inert leftovers reported records".to_owned());
    }
    storage.write("fresh/record", b"bytes").str_err()?;
    if !FileStorage::records_dir(root.path()).is_dir() {
        return Err("the first record did not create `records/`".to_owned());
    }
    if storage.read("fresh/record").str_err()?.as_deref() != Some(b"bytes".as_slice()) {
        return Err("a fresh store over inert leftovers does not store records".to_owned());
    }
    storage.delete("fresh/record").str_err()?;
    let after = tree_snapshot(root.path())?;
    for inert in [&old_temp, &audit] {
        let relative = inert
            .strip_prefix(root.path())
            .str_err()?
            .to_string_lossy()
            .into_owned();
        let marker = format!("file:{relative}:");
        if !after.iter().any(|entry| entry.starts_with(&marker)) {
            return Err(format!(
                "the inert leftover `{relative}` was removed or changed"
            ));
        }
    }
    if !before
        .iter()
        .any(|entry| entry.starts_with("file:audit.log:") && entry.contains("an audit entry"))
    {
        return Err("the audit log was not the one planted".to_owned());
    }
    Ok(())
}

/// The file-backed store keeps the `Storage` trait's semantics, its path helpers create nothing,
/// a loose record file is refused, hiding the records directory fails operations instead of
/// answering absent, and the old inert file is untouched.
pub(crate) fn the_file_storage_keeps_contract_semantics() -> Result<(), String> {
    let helpers = temp_root()?;
    let missing = helpers.path().join("never-created");
    let key = "alpha/one";
    let record_file = FileStorage::record_file(helpers.path(), key);
    let records_dir = FileStorage::records_dir(helpers.path());
    let lock_file = FileStorage::lock_file(helpers.path());
    let identity_file = FileStorage::identity_file(helpers.path());
    for path in [&record_file, &records_dir, &lock_file, &identity_file] {
        if !path.starts_with(helpers.path()) {
            return Err(format!("{path:?} is not under the root"));
        }
    }
    if FileStorage::record_key(&record_file).as_deref() != Some(key) {
        return Err("record_file and record_key do not round-trip the key".to_owned());
    }
    if identity_file != FileStorage::record_file(helpers.path(), keys::IDENTITY) {
        return Err("identity_file is not the identity record's file".to_owned());
    }
    if FileStorage::record_key(&records_dir).is_some()
        || FileStorage::record_key(&lock_file).is_some()
        || FileStorage::record_key(&helpers.path().join("audit.log")).is_some()
    {
        return Err("record_key accepted a path that is not a record file".to_owned());
    }
    let _ = (
        FileStorage::records_dir(&missing),
        FileStorage::record_file(&missing, key),
        FileStorage::lock_file(&missing),
        FileStorage::identity_file(&missing),
    );
    if missing.exists() || fs::read_dir(helpers.path()).str_err()?.next().is_some() {
        return Err("the path helpers created a directory or file".to_owned());
    }

    // A refused opening lock leaves no records directory behind.
    #[cfg(unix)]
    {
        let bad = temp_root()?;
        let lock = FileStorage::lock_file(bad.path());
        fs::write(&lock, b"").str_err()?;
        set_mode(&lock, 0o644)?;
        match FileStorage::open(bad.path()) {
            Err(FileStorageError::Insecure { .. }) => {}
            Err(error) => {
                return Err(format!("a loose root lock was refused as {error:?}"));
            }
            Ok(_) => return Err("a loose root lock was accepted".to_owned()),
        }
        if FileStorage::records_dir(bad.path()).exists() {
            return Err("a refused open created the records directory".to_owned());
        }
    }

    // Opening a fresh root creates nothing until the first record is written, so a machine
    // refused later (for its attachments directory, say) leaves no directory or lock behind.
    let untouched = temp_root()?;
    let opened = FileStorage::open(untouched.path()).str_err()?;
    let _ = mahbot_peers::peer::StorageGuard::none();
    if !opened.findings().is_empty() {
        return Err("a fresh root reported findings before anything was written".to_owned());
    }
    if fs::read_dir(untouched.path()).str_err()?.next().is_some() {
        return Err("opening a fresh root created a directory or lock before any write".to_owned());
    }
    let section = opened.exclusive().str_err()?;
    drop(section);
    drop(opened);

    let root = temp_root()?;
    let audit = root.path().join("audit.log");
    fs::write(&audit, b"an old audit entry").str_err()?;
    let storage = FileStorage::open(root.path()).str_err()?;
    storage.write("alpha/one", b"first").str_err()?;
    if storage.read("alpha/one").str_err()?.as_deref() != Some(b"first".as_slice()) {
        return Err("read did not answer the value just written".to_owned());
    }
    storage.write("alpha/one", b"second").str_err()?;
    if storage.read("alpha/one").str_err()?.as_deref() != Some(b"second".as_slice()) {
        return Err("overwrite returned the earlier value".to_owned());
    }
    storage.write("beta/two", b"two").str_err()?;
    storage.write("alpha/three", b"three").str_err()?;

    let alpha = storage.list("alpha/").str_err()?;
    let alpha_set: BTreeSet<String> = alpha.iter().cloned().collect();
    let expected: BTreeSet<String> = ["alpha/one".to_owned(), "alpha/three".to_owned()]
        .into_iter()
        .collect();
    if alpha.len() != alpha_set.len() || alpha_set != expected {
        return Err(format!("list(\"alpha/\") answered {alpha:?}"));
    }
    let all = storage.list("").str_err()?;
    let all_set: BTreeSet<String> = all.iter().cloned().collect();
    let expected_all: BTreeSet<String> = [
        "alpha/one".to_owned(),
        "alpha/three".to_owned(),
        "beta/two".to_owned(),
    ]
    .into_iter()
    .collect();
    if all.len() != all_set.len() || all_set != expected_all {
        return Err(format!("list(\"\") answered {all:?}"));
    }

    storage.delete("alpha/one").str_err()?;
    if storage.read("alpha/one").str_err()?.is_some() {
        return Err("delete did not remove the record".to_owned());
    }
    storage.delete("alpha/one").str_err()?;
    storage.delete("never-there").str_err()?;

    for bad in ["".to_owned(), "bad key".to_owned(), "x".repeat(121)] {
        if storage.write(&bad, b"x").is_ok()
            || storage.read(&bad).is_ok()
            || storage.delete(&bad).is_ok()
        {
            return Err(format!("the invalid key `{bad}` was accepted"));
        }
    }

    let over = vec![0u8; MAX_RECORD_VALUE_BYTES + 1];
    match storage.write("too/big", &over) {
        Err(error) if error.retry() == Retry::Now && !error.person_can_help() => {}
        other => return Err(format!("an over-bound value was answered {other:?}")),
    }
    if storage
        .list("too/")
        .str_err()?
        .iter()
        .any(|key| key == "too/big")
    {
        return Err("an over-bound write left a record".to_owned());
    }

    #[cfg(unix)]
    {
        let loose = FileStorage::record_file(root.path(), "loose/record");
        storage.write("loose/record", b"loose").str_err()?;
        set_mode(&loose, 0o644)?;
        let loose_answer = storage.read("loose/record");
        set_mode(&loose, 0o600)?;
        match loose_answer {
            Err(_) => {}
            Ok(_) => return Err("a record file with group/other mode was read".to_owned()),
        }

        storage.write("hidden/key", b"hidden").str_err()?;
        let records_dir = FileStorage::records_dir(root.path());
        set_mode(&records_dir, 0o000)?;
        let hidden_read = storage.read("hidden/key").map(|_| ());
        let hidden_absent = storage.read("hidden/absent").map(|_| ());
        let hidden_list = storage.list("").map(|_| ());
        let hidden_list_detail = storage
            .list("")
            .err()
            .map(|error| error.detail().to_owned());
        let hidden_write = storage.write("hidden/new", b"new");
        let hidden_delete = storage.delete("hidden/key");
        let dir_findings = storage.findings();
        set_mode(&records_dir, 0o700)?;
        let unreadable = dir_findings
            .iter()
            .filter(|finding| finding.to_string().contains("could not be read"))
            .count();
        if unreadable != 1 {
            return Err(format!(
                "an unreadable records directory was reported {unreadable} times, not once: \
             {dir_findings:?}"
            ));
        }
        let unreadable_finding = dir_findings
            .iter()
            .find(|finding| finding.to_string().contains("could not be read"));
        if hidden_list_detail.as_deref() != unreadable_finding.map(|finding| finding.detail()) {
            return Err(format!(
                "the unreadable records directory reads `{hidden_list_detail:?}` from list and \
             {dir_findings:?} from findings"
            ));
        }
        let unreadable_class = unreadable_finding.map(|finding| {
            classification(finding.retry(), finding.person_can_help(), finding.detail())
        });
        for (what, answer) in [
            ("read", hidden_read),
            ("read-absent", hidden_absent),
            ("list", hidden_list),
            ("write", hidden_write),
            ("delete", hidden_delete),
        ] {
            match answer {
                Err(error)
                    if Some(classification(
                        error.retry(),
                        error.person_can_help(),
                        error.detail(),
                    )) == unreadable_class => {}
                Ok(()) => return Err(format!("hiding the records directory let {what} succeed")),
                Err(other) => {
                    return Err(format!(
                        "hiding the records directory answered {what} as `{}`/`{:?}`/{} not {unreadable_class:?}",
                        other.detail(),
                        other.retry(),
                        other.person_can_help()
                    ));
                }
            }
        }
        if storage.read("hidden/key").str_err()?.as_deref() != Some(b"hidden".as_slice()) {
            return Err(
                "the hidden record did not come back once the directory was restored".to_owned(),
            );
        }
    }
    if fs::read(&audit).str_err()? != b"an old audit entry" {
        return Err("the old inert file was changed".to_owned());
    }

    // A records directory that vanished reads the same from list, read, write, delete and findings.
    let vanished = temp_root()?;
    let vanished_storage = FileStorage::open(vanished.path()).str_err()?;
    vanished_storage.write("gone/key", b"value").str_err()?;
    fs::remove_dir_all(FileStorage::records_dir(vanished.path())).str_err()?;
    let gone_list = vanished_storage.list("").err();
    let gone_findings = vanished_storage.findings();
    let gone_finding = gone_findings
        .iter()
        .find(|finding| finding.to_string().contains("is gone"));
    let gone_class = gone_finding.map(|finding| {
        classification(finding.retry(), finding.person_can_help(), finding.detail())
    });
    let list_class = gone_list
        .as_ref()
        .map(|error| classification(error.retry(), error.person_can_help(), error.detail()));
    if gone_class.is_none() || list_class != gone_class {
        return Err(format!(
            "a vanished records directory reads `{list_class:?}` from list and {gone_class:?} \
             from findings"
        ));
    }
    for (what, answer) in [
        ("read", vanished_storage.read("gone/key").map(|_| ())),
        ("write", vanished_storage.write("gone/other", b"value")),
        ("delete", vanished_storage.delete("gone/key")),
    ] {
        match answer {
            Err(error)
                if Some(classification(
                    error.retry(),
                    error.person_can_help(),
                    error.detail(),
                )) == gone_class => {}
            Ok(()) => return Err(format!("a vanished records directory let {what} succeed")),
            Err(other) => {
                return Err(format!(
                    "a vanished records directory answered {what} as `{}`/`{:?}`/{} not {gone_class:?}",
                    other.detail(),
                    other.retry(),
                    other.person_can_help()
                ));
            }
        }
    }

    // A records path that is present but not a directory is refused at open, before any lock.
    let bad = temp_root()?;
    let bad_records = FileStorage::records_dir(bad.path());
    fs::write(&bad_records, b"not a directory").str_err()?;
    match FileStorage::open(bad.path()) {
        Err(FileStorageError::Insecure { path, .. }) if path.ends_with("records") => {}
        Err(error) => return Err(format!("a file at `records` was refused as {error:?}")),
        Ok(_) => return Err("a file at the records path was accepted as a store".to_owned()),
    }
    if FileStorage::lock_file(bad.path()).exists() {
        return Err("refusing a non-directory records path created the lock file".to_owned());
    }
    #[cfg(unix)]
    {
        let linked = temp_root()?;
        let target = temp_root()?;
        let link = FileStorage::records_dir(linked.path());
        std::os::unix::fs::symlink(target.path(), &link).str_err()?;
        match FileStorage::open(linked.path()) {
            Err(FileStorageError::Insecure { path, .. }) if path.ends_with("records") => {}
            Err(error) => {
                return Err(format!(
                    "a linked records directory was refused as {error:?}"
                ));
            }
            Ok(_) => return Err("a linked records directory was accepted".to_owned()),
        }
    }

    // A directory or link named like a record is not listed as one.
    let ghosts = temp_root()?;
    let storage = FileStorage::open(ghosts.path()).str_err()?;
    storage.write("real/one", b"value").str_err()?;
    let dir_named_record = FileStorage::record_file(ghosts.path(), "fake/dir");
    fs::create_dir(&dir_named_record).str_err()?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        FileStorage::record_file(ghosts.path(), "real/one"),
        FileStorage::record_file(ghosts.path(), "fake/link"),
    )
    .str_err()?;
    let listed = storage.list("fake/").str_err()?;
    if !listed.is_empty() {
        return Err(format!(
            "non-regular entries named like records were listed: {listed:?}"
        ));
    }
    let all = storage.list("").str_err()?;
    if all != ["real/one".to_owned()] {
        return Err(format!(
            "non-regular entries leaked into the listing: {all:?}"
        ));
    }
    Ok(())
}

/// The opening sweep removes this root's temporaries in both the records directory and a shared
/// configured temporary directory, leaves another root's, and an unsweepable leftover is reported
/// through `storage.findings()` and the machine's trouble surface.
pub(crate) fn the_file_storage_sweeps_its_own_temporaries_and_reports_findings()
-> Result<(), String> {
    let root1 = temp_root()?;
    let root2 = temp_root()?;
    let shared = temp_root()?;
    let records1 = FileStorage::records_dir(root1.path());
    make_private_dir(&records1)?;
    let sibling_temp = records1.join(".record.abc123");
    fs::write(&sibling_temp, b"leftover sibling").str_err()?;
    let resolved1 = fs::canonicalize(root1.path()).str_err()?;
    let resolved2 = fs::canonicalize(root2.path()).str_err()?;
    let scope1 = staging_scope(&resolved1);
    let scope2 = staging_scope(&resolved2);
    if scope1 == scope2 {
        return Err("two distinct roots derived one staging scope".to_owned());
    }
    let own_scoped = shared.path().join(format!(".record.{scope1}.abc123"));
    let other_scoped = shared.path().join(format!(".record.{scope2}.def456"));
    let plain_in_temp = shared.path().join(".record.plain1");
    fs::write(&own_scoped, b"this root's temporary").str_err()?;
    fs::write(&other_scoped, b"another root's temporary").str_err()?;
    fs::write(&plain_in_temp, b"unscoped temporary").str_err()?;

    let first = FileStorage::open_with_temp_dir(root1.path(), shared.path()).str_err()?;
    if sibling_temp.exists() {
        return Err("the sweep left a sibling temporary in the records directory".to_owned());
    }
    if own_scoped.exists() {
        return Err("the sweep left this root's scoped temporary".to_owned());
    }
    if !other_scoped.exists() {
        return Err("the sweep removed another root's scoped temporary".to_owned());
    }
    if !plain_in_temp.exists() {
        return Err("the sweep removed an unscoped temporary in the shared directory".to_owned());
    }
    if !first.findings().is_empty() {
        return Err(format!(
            "a clean sweep reported findings: {:?}",
            first.findings()
        ));
    }

    let second = FileStorage::open_with_temp_dir(root2.path(), shared.path()).str_err()?;
    if other_scoped.exists() {
        return Err("the second root's sweep left its own scoped temporary".to_owned());
    }
    if !plain_in_temp.exists() {
        return Err("the second sweep removed the shared unscoped temporary".to_owned());
    }
    if !second.findings().is_empty() {
        return Err("the second clean sweep reported findings".to_owned());
    }

    #[cfg(unix)]
    {
        let root3 = temp_root()?;
        let records3 = FileStorage::records_dir(root3.path());
        make_private_dir(&records3)?;
        let stuck = records3.join(".record.bad123");
        fs::write(&stuck, b"cannot be swept").str_err()?;
        set_mode(&records3, 0o500)?;
        let storage = match FileStorage::open(root3.path()) {
            Ok(storage) => storage,
            Err(error) => {
                let _ = set_mode(&records3, 0o700);
                return Err(format!(
                    "a root with an unsweepable leftover did not open: {error}"
                ));
            }
        };
        set_mode(&records3, 0o700)?;
        let findings = storage.findings();
        if findings.is_empty() {
            return Err("an unsweepable leftover was not reported by findings".to_owned());
        }
        if !findings
            .iter()
            .any(|finding| finding.to_string().contains(".record.bad123"))
        {
            return Err(format!(
                "the finding does not name the leftover: {findings:?}"
            ));
        }
        let sim = Sim::new().map_err(io_error)?;
        let template = sim.memory_machine().map_err(io_error)?;
        let storage = Arc::new(storage);
        let handle: Arc<dyn Storage> = storage.clone();
        let machine = block_on(async { open_plain(&sim, &template, handle) })?;
        let trouble = machine
            .state()
            .trouble
            .ok_or("the unsweepable leftover did not reach MachineState.trouble")?;
        if !trouble.to_string().contains(".record.bad123") {
            return Err(format!(
                "the machine trouble does not name the unsweepable leftover: {trouble}"
            ));
        }
        fs::remove_file(&stuck).map_err(io_error)?;
        if !storage.findings().is_empty() {
            return Err(format!(
                "deleting the leftover left findings: {:?}",
                storage.findings()
            ));
        }
        if let Some(trouble) = machine.state().trouble {
            return Err(format!(
                "deleting the leftover left the machine trouble: {trouble}"
            ));
        }
    }
    // A non-temporary `.record.*` file and a link at a record path are both findings, and the
    // link carries its repair command.
    #[cfg(unix)]
    {
        let odd = temp_root()?;
        let records = FileStorage::records_dir(odd.path());
        make_private_dir(&records)?;
        let dot = records.join(".record.bad");
        fs::write(&dot, b"not a temporary").str_err()?;
        let link = records.join(format!("{}.record", "6b"));
        std::os::unix::fs::symlink(odd.path().join("nowhere"), &link).str_err()?;
        let storage = FileStorage::open(odd.path()).str_err()?;
        let found = storage.findings();
        if !found
            .iter()
            .any(|finding| finding.to_string().contains(".record.bad"))
        {
            return Err(format!(
                "a `.record.*` file with a non-temporary suffix was not reported: {found:?}"
            ));
        }
        if !found.iter().any(|finding| {
            let text = finding.to_string();
            text.contains(&link.display().to_string()) && text.contains("rm -rf --")
        }) {
            return Err(format!(
                "a link at a record path was not reported with its repair command: {found:?}"
            ));
        }
        if !found
            .windows(2)
            .all(|pair| pair[0].detail() <= pair[1].detail())
        {
            return Err(format!(
                "the findings are not in a deterministic order: {found:?}"
            ));
        }
    }
    Ok(())
}

/// Store failures at identity load or identity mint are reported as the identity's store fault,
/// retryable now and not a person's repair, and no identity is minted over them.
pub(crate) fn storage_failures_on_identity_are_reported_and_retryable() -> Result<(), String> {
    let sim = Sim::new().map_err(io_error)?;
    let template = sim.memory_machine().map_err(io_error)?;

    // A failed identity read refuses the open before anything is minted or written.
    let memory = Arc::new(MemoryStorage::new());
    let failing = Arc::new(Faults::default());
    failing.fail_reads(keys::IDENTITY);
    let storage = faulted(memory.clone(), Arc::clone(&failing));
    let error = match open_over(
        &sim,
        &template,
        storage,
        None,
        Supplies::default(),
        None,
        None,
    ) {
        Ok(_) => return Err("a machine opened whose identity record could not be read".to_owned()),
        Err(error) => error,
    };
    match &error {
        MachineError::Identity(KeyFileError::Store { key, source }) => {
            if key != keys::IDENTITY {
                return Err(format!("the identity read failure names key `{key}`"));
            }
            if source.retry() != Retry::Now || source.person_can_help() {
                return Err(
                    "the identity read store error is not retryable/non-personal".to_owned(),
                );
            }
        }
        other => return Err(format!("the identity read failure surfaced as {other:?}")),
    }
    if error.retry() != Retry::Now || error.person_can_help() {
        return Err("the refused open is not retryable/non-personal".to_owned());
    }
    if !memory.keys().is_empty() {
        return Err(format!(
            "a failed identity read minted or wrote records: {:?}",
            memory.keys()
        ));
    }

    // A failed identity write after minting is a store error too, and leaves nothing behind.
    let memory = Arc::new(MemoryStorage::new());
    let failing = Arc::new(Faults::default());
    failing.fail_writes(keys::IDENTITY);
    let storage = faulted(memory.clone(), Arc::clone(&failing));
    let error = match open_over(
        &sim,
        &template,
        storage,
        None,
        Supplies::default(),
        None,
        None,
    ) {
        Ok(_) => {
            return Err("a machine opened whose identity record could not be written".to_owned());
        }
        Err(error) => error,
    };
    match &error {
        MachineError::Identity(KeyFileError::Store { key, source }) => {
            if key != keys::IDENTITY || source.retry() != Retry::Now || source.person_can_help() {
                return Err(
                    "the identity write store error is not the retryable store fault".to_owned(),
                );
            }
        }
        other => return Err(format!("the identity write failure surfaced as {other:?}")),
    }
    if error.retry() != Retry::Now || error.person_can_help() {
        return Err("the refused identity write is not retryable/non-personal".to_owned());
    }
    if !memory.keys().is_empty() {
        return Err(format!(
            "a failed identity write left records behind: {:?}",
            memory.keys()
        ));
    }

    // A failed list at the identity check is also a store fault.
    let memory = Arc::new(MemoryStorage::new());
    let failing = Arc::new(Faults::default());
    failing.fail_lists("");
    let storage = faulted(memory.clone(), Arc::clone(&failing));
    let error = match open_over(
        &sim,
        &template,
        storage,
        None,
        Supplies::default(),
        None,
        None,
    ) {
        Ok(_) => return Err("a machine opened whose state listing failed".to_owned()),
        Err(error) => error,
    };
    match &error {
        MachineError::Identity(KeyFileError::Listing { source }) => {
            if source.retry() != Retry::Now || source.person_can_help() {
                return Err(
                    "the identity list store error is not retryable/non-personal".to_owned(),
                );
            }
        }
        other => return Err(format!("the identity list failure surfaced as {other:?}")),
    }
    Ok(())
}

/// Every store failure met by a peer record, message enqueue, action memory or taken recording
/// is answered as a retryable store fault and never treated as success: a message enqueue leaves
/// no queued record, an action memory failure prevents the executor from running, and a taken
/// write failure after delivery leaves the sender's message queued for another try.
pub(crate) fn storage_failures_on_records_messages_and_actions_never_pose_as_success()
-> Result<(), String> {
    block_on(async {
        // Peer record read, list and write failures on one machine opened over a failing memory.
        let sim = Sim::new().map_err(io_error)?;
        let left = sim.memory_machine().map_err(io_error)?;
        let right = sim.memory_machine().map_err(io_error)?;
        record_pair_both(&left, &right)?;
        let memory = memory_of(&left)?;
        let failing = Arc::new(Faults::default());
        let storage = faulted(memory.clone(), Arc::clone(&failing));
        let seam = open_plain(&sim, &left, storage)?;
        let right_id = right.fingerprint();

        failing.fail_reads(keys::peer_prefix());
        let read_error = match seam.send(&right_id, reference("not queued")) {
            Err(error) => error,
            Ok(_) => return Err("a send succeeded while the peer record read failed".to_owned()),
        };
        if read_error.retry() != Retry::Now || read_error.person_can_help() {
            return Err(format!(
                "a failed peer record read on send answered {:?}/{}",
                read_error.retry(),
                read_error.person_can_help()
            ));
        }
        if !read_error.to_string().contains("injected read failure") {
            return Err(format!(
                "the read failure is not named in the send refusal: {read_error}"
            ));
        }
        if memory
            .keys()
            .iter()
            .any(|key| key.starts_with(keys::message_prefix()))
        {
            return Err("a failed peer record read still queued a message".to_owned());
        }
        match seam.peer(&right_id) {
            Err(refusal) => {
                if refusal.retry() != Retry::Now || refusal.person_can_help() {
                    return Err(format!(
                        "a failed record read on peer() answered {:?}/{}",
                        refusal.retry(),
                        refusal.person_can_help()
                    ));
                }
            }
            Ok(_) => return Err("peer() answered a runner while its record read failed".to_owned()),
        }
        failing.allow_reads();

        let peer_key = keys::peer(&right_id);
        let before_write = memory.get(&peer_key).ok_or("the paired record vanished")?;
        failing.fail_writes(keys::peer_prefix());
        let granted = seam.rights().grant(
            &Pair::new(right_id, &label(LEFT_LABEL)?),
            crate::rights::write(),
            person("egor")?,
            None,
        );
        let write_error = match granted {
            Err(error) => error,
            Ok(_) => return Err("a grant succeeded while the peer record write failed".to_owned()),
        };
        if write_error.retry() != Retry::Now || write_error.person_can_help() {
            return Err(format!(
                "a failed peer record write on grant answered {:?}/{}",
                write_error.retry(),
                write_error.person_can_help()
            ));
        }
        if memory.get(&peer_key).as_deref() != Some(before_write.as_slice()) {
            return Err("a failed peer record write changed the stored record".to_owned());
        }
        failing.allow_writes();

        failing.fail_lists("");
        let state = seam.state();
        let unread = state
            .unread
            .ok_or("a failed record listing did not surface as MachineState.unread")?;
        if unread.retry() != Retry::Now || unread.person_can_help() {
            return Err(format!(
                "a failed listing answered {:?}/{}",
                unread.retry(),
                unread.person_can_help()
            ));
        }
        let peer_needle = format!("injected list failure for `{}`", keys::peer_prefix());
        let root_needle = "injected list failure for ``".to_owned();
        if !unread.to_string().contains(&peer_needle) {
            return Err(format!(
                "the peer-family listing failure is not on MachineState.unread: {unread}"
            ));
        }
        let quiet = state
            .trouble
            .as_ref()
            .map(|trouble| trouble.to_string())
            .unwrap_or_default();
        if quiet.matches(&peer_needle).count() != 0 {
            return Err(
                "the peer-family listing failure was repeated on MachineState.trouble".to_owned(),
            );
        }
        if state
            .trouble
            .as_ref()
            .is_none_or(|trouble| trouble.to_string().matches(&root_needle).count() != 1)
        {
            return Err(format!(
                "the root listing failure did not reach MachineState.trouble once: {:?}",
                state.trouble
            ));
        }
        failing.allow_lists();

        // A listing failure on a record family's prefix is reported as machine trouble instead
        // of being swallowed by the damage scan.
        failing.fail_lists(keys::message_prefix());
        let state = seam.state();
        if state.unread.is_some() {
            return Err(
                "a failed family prefix listing surfaced as MachineState.unread".to_owned(),
            );
        }
        if !state.trouble.as_ref().is_some_and(|trouble| {
            let text = trouble.to_string();
            text.contains("injected list failure") && text.contains(keys::message_prefix())
        }) {
            return Err(format!(
                "a failed message-family listing did not reach MachineState.trouble: {:?}",
                state.trouble
            ));
        }
        // A listing failure on a peer's own prefix is that peer's trouble: the peer's state names
        // its prefix rather than dropping the failure behind the family-level report.
        if let Ok(peer) = seam.peer(&right_id) {
            let peer_trouble = peer
                .state()
                .and_then(|state| state.trouble)
                .ok_or("a peer-scoped listing failure left the peer with no trouble")?;
            let queue_prefix = keys::message_queue_prefix(&right_id);
            if !peer_trouble.to_string().contains(&queue_prefix) {
                return Err(format!(
                    "the peer's own trouble does not name its listing failure `{queue_prefix}`: \
                     {peer_trouble}"
                ));
            }
        }
        failing.allow_lists();

        // A message enqueue whose metadata write fails cleans up the queue record and answers Store.
        let sim = Sim::new().map_err(io_error)?;
        let left = sim.memory_machine().map_err(io_error)?;
        let right = sim.memory_machine().map_err(io_error)?;
        record_pair_both(&left, &right)?;
        let memory = memory_of(&left)?;
        let failing = Arc::new(Faults::default());
        let storage = faulted(memory.clone(), Arc::clone(&failing));
        let seam = open_plain(&sim, &left, storage)?;
        let right_id = right.fingerprint();
        failing.fail_writes("/meta");
        let error = match seam.send(&right_id, reference("must not stay queued")) {
            Err(error) => error,
            Ok(_) => return Err("an enqueue whose metadata write failed succeeded".to_owned()),
        };
        let store_key = match &error {
            MessageError::Store { key, source } => {
                if source.retry() != Retry::Now || source.person_can_help() {
                    return Err("the enqueue store error is not retryable/non-personal".to_owned());
                }
                key.clone()
            }
            other => return Err(format!("the enqueue write failure surfaced as {other:?}")),
        };
        if store_key != keys::message_meta(&right_id) {
            return Err(format!(
                "the enqueue store error names `{store_key}`, not the metadata key"
            ));
        }
        if error.retry() != Retry::Now || error.person_can_help() {
            return Err("the enqueue error is not retryable/non-personal".to_owned());
        }
        if memory
            .keys()
            .iter()
            .any(|key| key.starts_with(keys::message_prefix()))
        {
            return Err(format!(
                "a failed enqueue left message records behind: {:?}",
                memory.keys()
            ));
        }
        failing.allow_writes();

        // A failed queue delete is a store error and leaves the queued message in place.
        let queued = seam
            .send(&right_id, reference("kept until drop succeeds"))
            .str_err()?;
        let queue_prefix = keys::message_queue_prefix(&right_id);
        failing.fail_deletes(queue_prefix.as_str());
        let drop_error = match seam.messages().drop_message(&right_id, &queued.id()) {
            Err(error) => error,
            Ok(()) => return Err("drop_message succeeded while the queue delete failed".to_owned()),
        };
        match &drop_error {
            MessageError::Store { key, source } => {
                if !key.starts_with(&queue_prefix)
                    || source.retry() != Retry::Now
                    || source.person_can_help()
                {
                    return Err(format!(
                        "the drop store error is not the retryable queue store fault: {key}"
                    ));
                }
            }
            other => return Err(format!("the drop failure surfaced as {other:?}")),
        }
        if drop_error.retry() != Retry::Now || drop_error.person_can_help() {
            return Err("the drop store error is not retryable/non-personal".to_owned());
        }
        if !seam
            .messages()
            .pending(&right_id)
            .str_err()?
            .iter()
            .any(|entry| entry.id() == queued.id())
        {
            return Err("a failed queue delete removed the queued message".to_owned());
        }
        failing.allow_deletes();
        seam.messages()
            .drop_message(&right_id, &queued.id())
            .str_err()?;
        if !seam.messages().pending(&right_id).str_err()?.is_empty() {
            return Err("the queue did not empty once deletion worked again".to_owned());
        }

        // When the metadata write fails and the rollback delete fails too, the error names the
        // queued record that could not be rolled back instead of hiding the rollback failure.
        let queue_prefix = keys::message_queue_prefix(&right_id);
        failing.fail_writes("/meta");
        failing.fail_deletes(queue_prefix.as_str());
        let double = match seam.send(&right_id, reference("double fault")) {
            Err(error) => error,
            Ok(_) => return Err("an enqueue whose rollback failed reported success".to_owned()),
        };
        match &double {
            MessageError::Store { key, source } => {
                if !key.starts_with(&queue_prefix) {
                    return Err(format!(
                        "the rollback failure names `{key}`, not the queued record"
                    ));
                }
                if !source
                    .detail()
                    .contains("rolling the queued message back failed")
                {
                    return Err(format!(
                        "the rollback failure does not name what went wrong: {}",
                        source.detail()
                    ));
                }
            }
            other => return Err(format!("the rollback failure surfaced as {other:?}")),
        }
        failing.allow_deletes();
        failing.allow_writes();
        let orphan = seam.messages().pending(&right_id).str_err()?;
        if orphan.len() != 1 {
            return Err(format!(
                "a double fault left {} queued records, not the one whose rollback failed",
                orphan.len()
            ));
        }
        seam.messages()
            .drop_message(&right_id, &orphan[0].id())
            .str_err()?;

        // A receiver whose action memory cannot be written never reaches its executor.
        let pair = SeamPair::start().await?;
        let left_id = pair.left.identity();
        let right_id = pair.right.identity();
        pair.right
            .rights()
            .grant(
                &Pair::new(left_id, &label(RIGHT_LABEL)?),
                crate::rights::work(),
                person("egor")?,
                None,
            )
            .map(drop)
            .str_err()?;
        pair.executions.run("would have run");
        pair.right_faults.fail_writes("/x/");
        let id = ActionId::from_bytes([0x42; 16]);
        let answer = within(
            &pair.sim,
            SEAM_BUDGET,
            pair.left.request(&right_id, id, b"do not run"),
        )
        .await?;
        if pair.executions.count() != 0 {
            return Err(format!(
                "the executor ran {} times although the action memory write failed",
                pair.executions.count()
            ));
        }
        match answer {
            Ok(ActionAnswer::Unknown) | Err(ActionError::NotSent { .. }) => {}
            other => {
                return Err(format!(
                    "an action whose memory write failed answered {other:?}"
                ));
            }
        }
        if pair
            .right_memory
            .keys()
            .iter()
            .any(|key| key.starts_with(keys::action_prefix()))
        {
            return Err("the failed action memory write left an action record".to_owned());
        }
        pair.right_faults.allow_writes();
        drop(pair);

        // A taken record that cannot be written after delivery is not answered as Taken: the
        // sender keeps its copy and retries, while the delivery already happened.
        let pair = SeamPair::start().await?;
        let left_id = pair.left.identity();
        let right_id = pair.right.identity();
        pair.right
            .rights()
            .grant(
                &Pair::new(left_id, &label(RIGHT_LABEL)?),
                crate::rights::write(),
                person("egor")?,
                None,
            )
            .map(drop)
            .str_err()?;
        pair.left
            .rights()
            .grant(
                &Pair::new(right_id, &label(LEFT_LABEL)?),
                crate::rights::write(),
                person("egor")?,
                None,
            )
            .map(drop)
            .str_err()?;
        pair.right_faults.fail_writes("/t/");
        let body = "delivered but not recorded taken";
        let envelope = pair.left.send(&right_id, reference(body)).str_err()?;
        poll_until(&pair.sim, SEAM_BUDGET, || {
            let held = pair.deliveries.deliveries();
            if held.is_empty() {
                return Ok(None);
            }
            if held[0].sender != left_id {
                return Err("the delivered message names another author".to_owned());
            }
            if held[0].text.clone() != body {
                return Err("the delivered body is not the one composed".to_owned());
            }
            Ok(Some(()))
        })
        .await?;
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        let pending = pair.left.messages().pending(&right_id).str_err()?;
        if !pending.iter().any(|queued| queued.id() == envelope.id()) {
            return Err(
                "a taken write failure after delivery removed the sender's queued message"
                    .to_owned(),
            );
        }
        if pair
            .right_memory
            .keys()
            .iter()
            .any(|key| key.starts_with(&keys::message_taken_prefix(&left_id)))
        {
            return Err("a failed taken write left a taken bucket record".to_owned());
        }
        pair.right_faults.allow_writes();

        // A peer-owned write failure on startup is that peer's own trouble: the peer's entry and
        // its runner state name it, and the machine-level trouble does not repeat it.
        let sim = Sim::new().map_err(io_error)?;
        let left = sim.memory_machine().map_err(io_error)?;
        let right = sim.memory_machine().map_err(io_error)?;
        record_pair_both(&left, &right)?;
        let right_id = right.fingerprint();
        let memory = memory_of(&left)?;
        let storage: Arc<dyn Storage> = memory.clone();
        let seam = open_plain(&sim, &left, storage)?;
        seam.rights()
            .grant(
                &Pair::new(right_id, &label(LEFT_LABEL)?),
                crate::rights::write(),
                person("egor")?,
                Some(Duration::from_secs(1)),
            )
            .map(drop)
            .str_err()?;
        drop(seam);
        sim.clock().advance(Duration::from_secs(2)).await;
        let failing = Arc::new(Faults::default());
        failing.fail_writes(keys::peer_prefix());
        let storage = faulted(memory.clone(), Arc::clone(&failing));
        let seam = open_plain(&sim, &left, storage)?;
        let state = seam.state();
        let entry = state
            .peers
            .iter()
            .find(|entry| entry.peer == right_id)
            .ok_or("the peer vanished from the startup state")?;
        if !entry
            .trouble
            .as_ref()
            .is_some_and(|trouble| trouble.to_string().contains("injected write failure"))
        {
            return Err(format!(
                "a peer-owned startup write failure left the peer's trouble as {:?}",
                entry.trouble
            ));
        }
        if state
            .trouble
            .as_ref()
            .is_some_and(|trouble| trouble.to_string().contains("injected write failure"))
        {
            return Err(
                "a peer-owned startup write failure was repeated in MachineState.trouble"
                    .to_owned(),
            );
        }
        if let Ok(peer) = seam.peer(&right_id) {
            let peer_trouble = peer
                .state()
                .and_then(|state| state.trouble)
                .ok_or("a peer-owned startup write failure left PeerState.trouble empty")?;
            if !peer_trouble.to_string().contains("injected write failure") {
                return Err(format!(
                    "PeerState.trouble does not name the startup failure: {peer_trouble}"
                ));
            }
        }
        failing.allow_writes();

        // A peer-owned delete failure in the machine cadence is cached on that peer, not filtered
        // out and not repeated at the machine level.
        let pair = SeamPair::start().await?;
        let left_id = pair.left.identity();
        let right_id = pair.right.identity();
        pair.right
            .rights()
            .grant(
                &Pair::new(left_id, &label(RIGHT_LABEL)?),
                crate::rights::work(),
                person("egor")?,
                None,
            )
            .map(drop)
            .str_err()?;
        pair.executions.run("done");
        let id = ActionId::from_bytes([0x52; 16]);
        within(
            &pair.sim,
            SEAM_BUDGET,
            pair.left.request(&right_id, id, b"run once"),
        )
        .await?
        .str_err()?;
        pair.sim.clock().advance(Duration::from_secs(1)).await;
        pair.right
            .rights()
            .withdraw_trust(&left_id, person("egor")?)
            .str_err()?;
        pair.right
            .rights()
            .restore_trust(&Pair::new(left_id, &label(RIGHT_LABEL)?), person("egor")?)
            .str_err()?;
        pair.right_faults.fail_deletes("/x/");
        let reached = pair
            .sim
            .clock()
            .advance_until(Duration::from_secs(35), Duration::from_millis(100), || {
                pair.right
                    .state()
                    .peers
                    .iter()
                    .find(|entry| entry.peer == left_id)
                    .and_then(|entry| entry.trouble.as_ref())
                    .is_some_and(|trouble| trouble.to_string().contains("injected delete failure"))
            })
            .await;
        if !reached {
            return Err(format!(
                "a peer-owned cadence delete failure never reached the peer's trouble: {:?}",
                pair.right
                    .state()
                    .peers
                    .iter()
                    .find(|entry| entry.peer == left_id)
                    .map(|entry| entry.trouble.clone())
            ));
        }
        if pair
            .right
            .state()
            .trouble
            .as_ref()
            .is_some_and(|trouble| trouble.to_string().contains("injected delete failure"))
        {
            return Err(
                "a peer-owned cadence delete failure was repeated in MachineState.trouble"
                    .to_owned(),
            );
        }
        if let Ok(peer) = pair.right.peer(&left_id) {
            let peer_trouble = peer
                .state()
                .and_then(|state| state.trouble)
                .ok_or("a peer-owned cadence delete failure left PeerState.trouble empty")?;
            if !peer_trouble.to_string().contains("injected delete failure") {
                return Err(format!(
                    "PeerState.trouble does not name the cadence failure: {peer_trouble}"
                ));
            }
        }
        pair.right_faults.allow_deletes();

        // A persistent read failure stays on the peer's trouble surface after the record leaves
        // the round-robin validation slice: the failed read is kept as its cached outcome.
        let sim = Sim::new().map_err(io_error)?;
        let left = sim.memory_machine().map_err(io_error)?;
        let right = sim.memory_machine().map_err(io_error)?;
        record_pair_both(&left, &right)?;
        let memory = memory_of(&left)?;
        let failing = Arc::new(Faults::default());
        let storage = faulted(memory.clone(), Arc::clone(&failing));
        let seam = open_plain(&sim, &left, storage)?;
        let right_id = right.fingerprint();
        let mut sent = Vec::new();
        for index in 0..70u64 {
            sent.push(
                seam.send(&right_id, reference(format!("read-fault {index}")))
                    .str_err()?,
            );
        }
        let target = sent.get(30).ok_or("the read-fault queue is too short")?;
        let target_key = keys::message_queue(
            &right_id,
            target.count(),
            target.composed_at().unix_seconds(),
            target.composed_at().unix_seconds(),
            target.id().as_bytes(),
        );
        failing.fail_reads(&target_key);
        let records = memory
            .keys()
            .iter()
            .filter(|key| key.starts_with(&keys::message_peer_prefix(&right_id)))
            .count();
        let bound = records.div_ceil(64) + 2;
        let mut seen = false;
        for _ in 0..bound {
            let state = seam.state();
            if state
                .peers
                .iter()
                .find(|entry| entry.peer == right_id)
                .and_then(|entry| entry.trouble.as_ref())
                .is_some_and(|trouble| trouble.to_string().contains(&target_key))
            {
                seen = true;
                break;
            }
        }
        if !seen {
            return Err(format!(
                "a failing read of `{target_key}` was never reported"
            ));
        }
        for _ in 0..2 {
            let state = seam.state();
            if !state
                .peers
                .iter()
                .find(|entry| entry.peer == right_id)
                .and_then(|entry| entry.trouble.as_ref())
                .is_some_and(|trouble| trouble.to_string().contains(&target_key))
            {
                return Err(format!(
                    "the persistent read failure of `{target_key}` vanished outside its validation \
                     slice"
                ));
            }
        }
        failing.allow_reads();
        Ok(())
    })
}

/// A failure reported by both the cached cadence and a live state scan is shown once; a peer-family
/// listing failure cached by the cadence is the live `unread` failure rather than a second entry in
/// `MachineState.trouble`, while a root listing failure is machine trouble.
pub(crate) fn a_failure_reported_by_cadence_and_state_is_shown_once() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let left = sim.memory_machine().map_err(io_error)?;
        let right = sim.memory_machine().map_err(io_error)?;
        record_pair_both(&left, &right)?;
        let memory = memory_of(&left)?;
        let faults = Arc::new(Faults::default());
        faults.fail_lists(keys::message_prefix());
        let machine = open_plain(&sim, &left, faulted(memory, Arc::clone(&faults)))?;
        let task = tokio::spawn(Arc::clone(&machine).run());
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        sim.clock().advance(Duration::from_secs(31)).await;
        let needle = format!("injected list failure for `{}`", keys::message_prefix());
        // The cached cadence failure and the live scan failure read as one.
        let state = machine.state();
        let trouble = state.trouble.as_ref().map(ToString::to_string);
        if !trouble
            .as_ref()
            .is_some_and(|trouble| trouble.matches(&needle).count() == 1)
        {
            task.abort();
            return Err(format!(
                "a cached cadence failure and a live scan did not agree once: {trouble:?}"
            ));
        }
        // With the live scan clear the cached failure still stands, once, until the next round.
        faults.allow_lists();
        let state = machine.state();
        let trouble = state.trouble.as_ref().map(ToString::to_string);
        if !trouble
            .as_ref()
            .is_some_and(|trouble| trouble.matches(&needle).count() == 1)
        {
            task.abort();
            return Err(format!(
                "the cached cadence failure did not stand alone once the live scan cleared: {trouble:?}"
            ));
        }
        task.abort();
        // A peer-family listing failure cached by the cadence is the live `unread` failure, not a
        // second entry in `MachineState.trouble`.
        let sim = Sim::new().map_err(io_error)?;
        let left = sim.memory_machine().map_err(io_error)?;
        let right = sim.memory_machine().map_err(io_error)?;
        record_pair_both(&left, &right)?;
        let memory = memory_of(&left)?;
        let faults = Arc::new(Faults::default());
        let machine = open_plain(&sim, &left, faulted(memory, Arc::clone(&faults)))?;
        faults.fail_lists(keys::peer_prefix());
        let task = tokio::spawn(Arc::clone(&machine).run());
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        sim.clock().advance(Duration::from_secs(31)).await;
        let needle = format!("injected list failure for `{}`", keys::peer_prefix());
        // The cadence cached the peer-family listing failure on its own.
        faults.allow_lists();
        let cached = machine.state();
        let cached_trouble = cached
            .trouble
            .iter()
            .chain(cached.unread.iter())
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        if cached.unread.is_some() || cached_trouble.matches(&needle).count() != 1 {
            task.abort();
            return Err(format!(
                "the cadence did not cache the peer-family listing failure once: {:?}/{:?}",
                cached.trouble, cached.unread
            ));
        }
        // The live peer-family listing reports the same failure as `unread`; it is not repeated in
        // the machine's trouble.
        faults.fail_lists(keys::peer_prefix());
        let state = machine.state();
        if state
            .unread
            .as_ref()
            .is_none_or(|unread| !unread.to_string().contains(&needle))
        {
            task.abort();
            return Err(format!(
                "the peer-family listing failure was not reported as unread: {:?}",
                state.unread
            ));
        }
        let printed = state
            .trouble
            .iter()
            .chain(state.unread.iter())
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        if printed.matches(&needle).count() != 1 {
            task.abort();
            return Err(format!(
                "a peer-family listing failure was repeated across the trouble projections: \
                 {printed}"
            ));
        }
        task.abort();

        // A failure to list the peer records does not hide independent damage in another record
        // family: each record scan lists its own prefix.
        let sim = Sim::new().map_err(io_error)?;
        let left = sim.memory_machine().map_err(io_error)?;
        let right = sim.memory_machine().map_err(io_error)?;
        record_pair_both(&left, &right)?;
        let memory = memory_of(&left)?;
        let faults = Arc::new(Faults::default());
        let machine = open_plain(&sim, &left, faulted(memory.clone(), Arc::clone(&faults)))?;
        faults.fail_lists(keys::peer_prefix());
        let damaged_key = keys::message_meta(&right.fingerprint());
        memory.put(&damaged_key, b"not message metadata");
        let state = machine.state();
        if state
            .unread
            .as_ref()
            .is_none_or(|unread| !unread.to_string().contains(&needle))
        {
            return Err(format!(
                "the peer-family listing failure was not reported as unread: {:?}",
                state.unread
            ));
        }
        if state
            .trouble
            .as_ref()
            .is_none_or(|trouble| !trouble.to_string().contains(&damaged_key))
        {
            return Err(format!(
                "a peer-family listing failure hid damage in another record family: {:?}",
                state.trouble
            ));
        }

        // A root listing failure is machine trouble, not `unread`.
        let sim = Sim::new().map_err(io_error)?;
        let left = sim.memory_machine().map_err(io_error)?;
        let right = sim.memory_machine().map_err(io_error)?;
        record_pair_both(&left, &right)?;
        let memory = memory_of(&left)?;
        let faults = Arc::new(Faults::default());
        let machine = open_plain(&sim, &left, faulted(memory, Arc::clone(&faults)))?;
        let task = tokio::spawn(Arc::clone(&machine).run());
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        faults.fail_lists("");
        sim.clock().advance(Duration::from_secs(31)).await;
        let root_needle = "injected list failure for ``".to_owned();
        let state = machine.state();
        if state
            .unread
            .as_ref()
            .is_some_and(|unread| unread.to_string().contains(&root_needle))
        {
            task.abort();
            return Err(format!(
                "a root listing failure was reported as unread: {:?}",
                state.unread
            ));
        }
        if state
            .trouble
            .as_ref()
            .is_none_or(|trouble| trouble.to_string().matches(&root_needle).count() != 1)
        {
            task.abort();
            return Err(format!(
                "a root listing failure did not reach MachineState.trouble once: {:?}",
                state.trouble
            ));
        }
        task.abort();

        // An unreadable records directory reports the same condition once: the file store's
        // finding and the machine's live `unread` failure are one failure, not two.
        #[cfg(unix)]
        {
            let sim = Sim::new().map_err(io_error)?;
            let left = sim.memory_machine().map_err(io_error)?;
            let right = sim.memory_machine().map_err(io_error)?;
            record_pair_both(&left, &right)?;
            let memory = memory_of(&left)?;
            let root = temp_root()?;
            let storage = FileStorage::open(root.path()).str_err()?;
            for key in memory.keys() {
                if let Some(value) = memory.get(&key) {
                    storage.write(&key, &value).str_err()?;
                }
            }
            let storage: Arc<dyn Storage> = Arc::new(storage);
            let machine = open_plain(&sim, &left, storage)?;
            let peer = machine
                .peer(&right.fingerprint())
                .map_err(|refusal| format!("the paired right peer answered {refusal}"))?;
            let task = tokio::spawn(Arc::clone(&machine).run());
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            let records_dir = FileStorage::records_dir(root.path());
            set_mode(&records_dir, 0o000)?;
            // Let the cadence cache the same directory failure its sweeps meet, then read the
            // state that merges the cached sighting into the live `unread` failure. The peer's
            // own projection merges the record read and the message and action scans alike.
            sim.clock().advance(Duration::from_secs(31)).await;
            let state = machine.state();
            let peer_trouble = peer.state().and_then(|state| state.trouble);
            let refused_peer = machine.peer(&right.fingerprint()).err();
            set_mode(&records_dir, 0o700)?;
            task.abort();
            let needle = "could not be read";
            if state
                .unread
                .as_ref()
                .is_none_or(|unread| !unread.to_string().contains(needle))
            {
                return Err(format!(
                    "the unreadable records directory was not reported as unread: {:?}",
                    state.unread
                ));
            }
            let unread = state.unread.as_ref().ok_or("the unread failure vanished")?;
            if unread.retry() != Retry::Never || !unread.person_can_help() {
                return Err(format!(
                    "the unreadable records directory lost the conservative classification: retry {:?} person {}",
                    unread.retry(),
                    unread.person_can_help()
                ));
            }
            let printed = state
                .trouble
                .iter()
                .chain(state.unread.iter())
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ");
            if printed.matches(needle).count() != 1 {
                return Err(format!(
                    "an unreadable records directory was repeated across the trouble projections: \
                     {printed}"
                ));
            }
            let peer_trouble =
                peer_trouble.ok_or("the peer with an unreadable directory reported no trouble")?;
            if peer_trouble.to_string().matches(needle).count() != 1 {
                return Err(format!(
                    "an unreadable records directory was repeated on the peer's trouble: \
                     {peer_trouble}"
                ));
            }
            if peer_trouble.retry() != unread.retry()
                || peer_trouble.person_can_help() != unread.person_can_help()
            {
                return Err(format!(
                    "the peer and machine surfaces classify the same directory failure differently: \
                     peer retry {:?} person {} vs machine retry {:?} person {}",
                    peer_trouble.retry(),
                    peer_trouble.person_can_help(),
                    unread.retry(),
                    unread.person_can_help()
                ));
            }
            let refused_peer =
                refused_peer.ok_or("machine.peer answered a peer over an unreadable directory")?;
            let merged = Refusal::combine(&[peer_trouble.clone(), refused_peer, unread.clone()])
                .ok_or("the directory failures merged to nothing")?;
            if merged.failures().len() != 1 || merged.to_string().matches(needle).count() != 1 {
                return Err(format!(
                    "the peer state, machine.peer and unread spelled one directory failure \
                     differently: {merged}"
                ));
            }
        }

        // An unrecognised key shaped like a peer-scoped listing prefix belongs to the machine's
        // trouble only, even when a scan of the peer's own prefix reads and fails on it.
        let sim = Sim::new().map_err(io_error)?;
        let left = sim.memory_machine().map_err(io_error)?;
        let right = sim.memory_machine().map_err(io_error)?;
        record_pair_both(&left, &right)?;
        let memory = memory_of(&left)?;
        let right_id = right.fingerprint();
        let prefix_key = keys::message_queue_prefix(&right_id);
        memory.put(&prefix_key, b"an unrecognised prefix-shaped key");
        let faults = Arc::new(Faults::default());
        faults.fail_reads(prefix_key.clone());
        let machine = open_plain(&sim, &left, faulted(memory, Arc::clone(&faults)))?;
        let peer = machine
            .peer(&right_id)
            .map_err(|refusal| format!("the paired peer answered {refusal}"))?;
        let state = machine.state();
        let detail = format!("injected read failure for `{prefix_key}`");
        let machine_trouble = state
            .trouble
            .as_ref()
            .ok_or("an unrecognised prefix-shaped key's read failure reached no machine trouble")?;
        if machine_trouble.to_string().matches(&detail).count() != 1 {
            return Err(format!(
                "an unrecognised prefix-shaped key's read failure was not reported once at the \
                 machine level: {machine_trouble}"
            ));
        }
        let peer_trouble = peer.state().and_then(|state| state.trouble);
        if peer_trouble
            .as_ref()
            .is_some_and(|trouble| trouble.to_string().contains(&detail))
        {
            return Err(format!(
                "an unrecognised prefix-shaped key was misattributed to the peer: {peer_trouble:?}"
            ));
        }
        Ok(())
    })
}

/// Every damaged record is named on the trouble surface of the machine or the peer it belongs
/// to, damaged bytes are never rewritten, and deleting one record clears only its report.
pub(crate) fn damaged_records_are_all_reported_and_deleting_one_clears_it() -> Result<(), String> {
    let sim = Sim::new().map_err(io_error)?;
    let left = sim.memory_machine().map_err(io_error)?;
    let first_peer = sim.memory_machine().map_err(io_error)?;
    let second_peer = sim.memory_machine().map_err(io_error)?;
    let empty_peer = sim.memory_machine().map_err(io_error)?;
    record_pair_both(&left, &first_peer)?;
    record_pair_both(&left, &second_peer)?;
    record_pair_both(&left, &empty_peer)?;
    let memory = memory_of(&left)?;
    let storage: Arc<dyn Storage> = memory.clone();
    let seam = block_on(async { open_plain(&sim, &left, storage) })?;
    let empty_runner = seam
        .peer(&empty_peer.fingerprint())
        .map_err(|refusal| format!("the peer with no message records answered {refusal}"))?;

    let first = first_peer.fingerprint();
    let second = second_peer.fingerprint();
    let first_peer_key = keys::peer(&first);
    let second_peer_key = keys::peer(&second);
    let queued_id = [0x11_u8; 16];
    let queue_key = keys::message_queue(
        &first,
        1,
        NOW.unix_seconds(),
        NOW.unix_seconds(),
        &queued_id,
    );
    let meta_key = keys::message_meta(&first);
    let taken_key = keys::message_taken(&first, keys::bucket(&queued_id));
    let action_key = keys::action_executed(&second, 0x00);
    let unknown_key = "unrecognised/key".to_owned();
    let malformed_peer_key = "peer/not-a-peer-token".to_owned();
    let planted: [(&str, &[u8]); 8] = [
        (&first_peer_key, b"not a peer record"),
        (&queue_key, b"{not a message document"),
        (&meta_key, b"not message metadata"),
        (&taken_key, b"not a taken bucket"),
        (&action_key, b"not an action bucket"),
        (&unknown_key, b"an unrecognised record"),
        (&malformed_peer_key, b"a malformed peer key's record"),
        (&second_peer_key, b"a second peer record kept for now"),
    ];
    // The second peer's record must stay valid for its own trouble entry; restore it from its
    // valid copy after the plant loop's shape check.
    let valid_second = memory
        .get(&second_peer_key)
        .ok_or("the second pair record is absent")?;
    for (key, value) in planted {
        if key == second_peer_key {
            continue;
        }
        memory.put(key, value);
    }

    let state = seam.state();
    let first_entry = state
        .peers
        .iter()
        .find(|entry| entry.peer == first)
        .ok_or("the first damaged peer is missing from the machine state")?;
    let first_trouble = first_entry
        .trouble
        .as_ref()
        .ok_or("the first damaged peer reported no trouble")?;
    let first_detail = first_trouble.to_string();
    for key in [&first_peer_key, &queue_key, &meta_key, &taken_key] {
        if !first_detail.contains(key) {
            return Err(format!(
                "the first peer's trouble does not name `{key}`: {first_detail}"
            ));
        }
    }
    let second_entry = state
        .peers
        .iter()
        .find(|entry| entry.peer == second)
        .ok_or("the second peer is missing from the machine state")?;
    let second_detail = second_entry
        .trouble
        .as_ref()
        .ok_or("the second peer's action damage reported no trouble")?
        .to_string();
    if !second_detail.contains(&action_key) {
        return Err(format!(
            "the second peer's trouble does not name `{action_key}`: {second_detail}"
        ));
    }
    let machine_trouble = state
        .trouble
        .as_ref()
        .ok_or("the unknown-key damage did not reach MachineState.trouble")?
        .to_string();
    for key in [&unknown_key, &malformed_peer_key] {
        if !machine_trouble.contains(key) {
            return Err(format!(
                "the machine trouble does not name `{key}`: {machine_trouble}"
            ));
        }
    }
    // Another peer's operations keep working while the damaged records sit in storage.
    let envelope = seam
        .send(
            &second,
            reference("a message while another peer's records are damaged"),
        )
        .str_err()?;
    let pending = seam.messages().pending(&second).str_err()?;
    if pending.len() != 1 || pending[0].id() != envelope.id() {
        return Err(format!(
            "a message to the intact peer queued {pending:?} while another peer's records were damaged"
        ));
    }
    // Record bytes are validated in bounded round-robin slices: a record checked earlier is
    // revalidated when its turn comes, so out-of-band damage to a family larger than the slice is
    // reported within a bounded number of state reads rather than kept behind a validation mark.
    let queued_key = keys::message_queue(
        &second,
        envelope.count(),
        envelope.composed_at().unix_seconds(),
        envelope.composed_at().unix_seconds(),
        envelope.id().as_bytes(),
    );
    let _ = seam.state();
    memory.put(&queued_key, b"{not a message document");
    let state = seam.state();
    let second_detail = state
        .peers
        .iter()
        .find(|entry| entry.peer == second)
        .and_then(|entry| entry.trouble.as_ref())
        .ok_or("in-place damage to a valid queued message reported no trouble")?
        .to_string();
    if !second_detail.contains(&queued_key) {
        return Err(format!(
            "in-place damage to the queued message `{queued_key}` was not named: {second_detail}"
        ));
    }
    seam.messages()
        .drop_message(&second, &envelope.id())
        .str_err()?;
    let second_state = seam
        .peer(&second)
        .map_err(|refusal| format!("the valid second peer answered {refusal}"))?
        .state()
        .ok_or("the valid second peer has no state")?;
    let second_trouble = second_state
        .trouble
        .ok_or("the second peer's PeerState trouble is missing")?
        .to_string();
    if !second_trouble.contains(&action_key) {
        return Err(format!(
            "the second peer's PeerState trouble does not name `{action_key}`: {second_trouble}"
        ));
    }
    if memory.get(&second_peer_key).as_deref() != Some(valid_second.as_slice()) {
        return Err("the valid second peer record changed".to_owned());
    }
    for (key, value) in planted {
        if key == second_peer_key {
            continue;
        }
        if memory.get(key).as_deref() != Some(value) {
            return Err(format!("the damaged record `{key}` was rewritten"));
        }
    }

    // Deleting the action record clears only the second peer's report.
    memory.remove(&action_key);
    let state = seam.state();
    let second_entry = state
        .peers
        .iter()
        .find(|entry| entry.peer == second)
        .ok_or("the second peer vanished from the state")?;
    if second_entry.trouble.is_some() {
        return Err(format!(
            "deleting the action record left the second peer's trouble: {:?}",
            second_entry.trouble
        ));
    }
    let first_entry = state
        .peers
        .iter()
        .find(|entry| entry.peer == first)
        .ok_or("the first peer vanished from the state")?;
    if first_entry.trouble.is_none() {
        return Err("deleting the action record cleared the first peer's trouble too".to_owned());
    }

    // Deleting the queued message clears only its detail; the peer record and taken bucket stay.
    memory.remove(&queue_key);
    let state = seam.state();
    let first_detail = state
        .peers
        .iter()
        .find(|entry| entry.peer == first)
        .and_then(|entry| entry.trouble.as_ref())
        .ok_or("the first peer's trouble vanished with one queued record")?
        .to_string();
    if first_detail.contains(&queue_key) {
        return Err("the deleted queued message is still reported".to_owned());
    }
    for key in [&first_peer_key, &meta_key, &taken_key] {
        if !first_detail.contains(key) {
            return Err(format!(
                "deleting the queued message also cleared `{key}`: {first_detail}"
            ));
        }
    }
    // Deleting the unknown and malformed keys clears the machine trouble while the peer's stays.
    memory.remove(&unknown_key);
    memory.remove(&malformed_peer_key);
    let state = seam.state();
    if let Some(trouble) = &state.trouble {
        return Err(format!(
            "deleting the unknown records left machine trouble: {trouble}"
        ));
    }
    if !state
        .peers
        .iter()
        .any(|entry| entry.peer == first && entry.trouble.is_some())
    {
        return Err("deleting the unknown records cleared the peer's trouble".to_owned());
    }

    // A message family larger than the 64-record validation slice still reports a record that
    // changes in place once its turn comes, within a bounded number of state reads.
    let mut queued = Vec::new();
    for index in 0..70u64 {
        queued.push(
            seam.send(&second, reference(format!("round-robin {index}")))
                .str_err()?,
        );
    }
    let last = queued.last().ok_or("no messages queued for round-robin")?;
    let last_key = keys::message_queue(
        &second,
        last.count(),
        last.composed_at().unix_seconds(),
        last.composed_at().unix_seconds(),
        last.id().as_bytes(),
    );
    memory.put(&last_key, b"{not a message document");
    let records = memory
        .keys()
        .iter()
        .filter(|key| key.starts_with(&keys::message_peer_prefix(&second)))
        .count();
    let bound = records.div_ceil(64) + 1;
    let mut reported = false;
    for _ in 0..bound {
        // The empty peer's scan has its own round-robin cursor and must not reset the family's:
        // interleaving it with the machine's family-wide scan still reaches the damaged record.
        let _ = empty_runner.state();
        let state = seam.state();
        if state
            .peers
            .iter()
            .find(|entry| entry.peer == second)
            .and_then(|entry| entry.trouble.as_ref())
            .is_some_and(|trouble| trouble.to_string().contains(&last_key))
        {
            reported = true;
            break;
        }
    }
    if !reported {
        return Err(format!(
            "out-of-band damage in a {records}-record family was not reported within {bound} \
             state reads"
        ));
    }
    Ok(())
}

/// A round-robin validation cursor whose own record was deleted keeps its place among the
/// records that remain, so the next slice starts past it and reaches a damaged record after it.
pub(crate) fn the_round_robin_scan_continues_past_a_deleted_cursor_record() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let left = sim.memory_machine().map_err(io_error)?;
        let target = sim.memory_machine().map_err(io_error)?;
        record_pair_both(&left, &target)?;
        let memory = memory_of(&left)?;
        let storage: Arc<dyn Storage> = memory.clone();
        let seam = open_plain(&sim, &left, storage)?;
        let target_id = target.fingerprint();
        for index in 0..70u64 {
            seam.send(&target_id, reference(format!("cursor {index}")))
                .str_err()?;
        }
        let prefix = keys::message_peer_prefix(&target_id);
        let mut records: Vec<String> = memory
            .keys()
            .into_iter()
            .filter(|key| key.starts_with(&prefix))
            .collect();
        records.sort_unstable();
        if records.len() <= 65 {
            return Err(format!(
                "expected 70 queued records and their metadata, found {}",
                records.len()
            ));
        }
        // The first slice visits 64 records from the start, so its cursor is the 64th record.
        let cursor = records[63].clone();
        let last = records
            .last()
            .cloned()
            .ok_or("no message records under the peer")?;
        memory.put(&last, b"{not a message document");
        let state = seam.state();
        if state
            .peers
            .iter()
            .find(|entry| entry.peer == target_id)
            .and_then(|entry| entry.trouble.as_ref())
            .is_some_and(|trouble| trouble.to_string().contains(&last))
        {
            return Err(
                "the first validation slice reached a record past its 64-record budget".to_owned(),
            );
        }
        memory.remove(&cursor);
        let state = seam.state();
        let trouble = state
            .peers
            .iter()
            .find(|entry| entry.peer == target_id)
            .and_then(|entry| entry.trouble.as_ref())
            .ok_or("the damaged record after the deleted cursor was not reported")?
            .to_string();
        if !trouble.contains(&last) {
            return Err(format!(
                "the scan did not continue past the deleted cursor to `{last}`: {trouble}"
            ));
        }
        Ok(())
    })
}

/// The identity record is never minted over existing state and never replaced once present: a
/// missing identity over records is `StateWithoutKey`, a damaged one is `Malformed`, and
/// `load_or_create` mints once.
pub(crate) fn the_identity_record_is_never_minted_over_state_or_replaced() -> Result<(), String> {
    let sim = Sim::new().map_err(io_error)?;
    let template = sim.memory_machine().map_err(io_error)?;
    let state_peer = sim.memory_machine().map_err(io_error)?;
    let memory = Arc::new(MemoryStorage::new());
    let known_key = keys::peer(&state_peer.fingerprint());
    let unknown_key = "unrecognised/key".to_owned();
    memory.put(&known_key, b"a peer record without a key");
    memory.put(&unknown_key, b"an unknown record");
    let storage: Arc<dyn Storage> = memory.clone();
    let error = match open_over(
        &sim,
        &template,
        storage,
        None,
        Supplies::default(),
        None,
        None,
    ) {
        Ok(_) => return Err("a machine opened with no identity over existing records".to_owned()),
        Err(error) => error,
    };
    match &error {
        MachineError::Identity(KeyFileError::StateWithoutKey { found }) => {
            if !found.iter().any(|item| item.contains("peer record")) {
                return Err(format!(
                    "the refusal does not name the peer state: {found:?}"
                ));
            }
            if !found.iter().any(|item| item.contains(&unknown_key)) {
                return Err(format!(
                    "the refusal does not name the unknown record: {found:?}"
                ));
            }
        }
        other => return Err(format!("missing identity over state surfaced as {other:?}")),
    }
    if error.retry() != Retry::Never || !error.person_can_help() {
        return Err("StateWithoutKey is not a person's repair with no automatic retry".to_owned());
    }
    if memory.keys().len() != 2 || memory.get(keys::IDENTITY).is_some() {
        return Err(format!(
            "StateWithoutKey minted or changed the storage: {:?}",
            memory.keys()
        ));
    }

    // Clearing the state lets the same storage mint a fresh identity once.
    memory.remove(&known_key);
    memory.remove(&unknown_key);
    let storage: Arc<dyn Storage> = memory.clone();
    let machine = block_on(async { open_plain(&sim, &template, storage) })?;
    let minted = memory
        .get(keys::IDENTITY)
        .ok_or("the empty storage minted no identity")?;
    let decoded = keyfile::decode(&minted).str_err()?;
    if decoded.fingerprint() != machine.identity() {
        return Err("the minted identity record names another machine".to_owned());
    }

    // A damaged identity record is refused without being replaced or minted over.
    let memory = Arc::new(MemoryStorage::new());
    let damaged = b"not an identity container".to_vec();
    memory.put(keys::IDENTITY, &damaged);
    let storage: Arc<dyn Storage> = memory.clone();
    let error = match open_over(
        &sim,
        &template,
        storage,
        None,
        Supplies::default(),
        None,
        None,
    ) {
        Ok(_) => return Err("a machine opened over a damaged identity record".to_owned()),
        Err(error) => error,
    };
    match &error {
        MachineError::Identity(KeyFileError::Malformed { key, .. }) => {
            if key != keys::IDENTITY {
                return Err(format!("the damaged identity refusal names key `{key}`"));
            }
        }
        other => return Err(format!("the damaged identity surfaced as {other:?}")),
    }
    if error.retry() != Retry::Never || !error.person_can_help() {
        return Err("Malformed identity is not a person's repair with no retry".to_owned());
    }
    if memory.get(keys::IDENTITY).as_deref() != Some(damaged.as_slice()) || memory.keys().len() != 1
    {
        return Err("a damaged identity record was replaced or added to".to_owned());
    }
    let store_error = match keyfile::load_or_create(&*memory) {
        Err(error) => error,
        Ok(_) => return Err("load_or_create replaced a damaged identity".to_owned()),
    };
    if !matches!(store_error, KeyFileError::Malformed { .. }) {
        return Err(format!(
            "load_or_create over a damaged identity surfaced as {store_error:?}"
        ));
    }
    if memory.get(keys::IDENTITY).as_deref() != Some(damaged.as_slice()) {
        return Err("load_or_create changed a damaged identity record".to_owned());
    }

    // The identity is minted once over a file-backed store too: a second load or create adopts
    // the existing record and never replaces it.
    let root = temp_root()?;
    let file_storage = FileStorage::open(root.path()).str_err()?;
    let first = keyfile::load_or_create(&file_storage).str_err()?;
    let original = file_storage
        .read(keys::IDENTITY)
        .str_err()?
        .ok_or("load_or_create wrote no identity record")?;
    let second = keyfile::load_or_create(&file_storage).str_err()?;
    if first.fingerprint() != second.fingerprint() {
        return Err("load_or_create minted a second identity".to_owned());
    }
    if file_storage.read(keys::IDENTITY).str_err()?.as_deref() != Some(original.as_slice()) {
        return Err("load_or_create changed the existing identity record".to_owned());
    }
    Ok(())
}

/// The record bound is the 10 MiB peer-record ceiling, the largest bound any durable record can
/// reach; the wire message document ceiling is separate and larger. An exact-bound value is stored,
/// and one byte over is refused by both the file and memory stores as a retryable store fault.
pub(crate) fn a_record_value_never_exceeds_the_record_bound() -> Result<(), String> {
    // The record families: the largest any durable record can reach is the 10 MiB peer record
    // (`MAX_RECORD_BYTES`), which is the store's value bound; action bodies are capped at 4 MiB
    // and each action-memory bucket is one record. The wire document ceiling (`MAX_DOCUMENT_BYTES`)
    // is larger and separate: a queued message record holds only the product's reference.
    if MAX_RECORD_VALUE_BYTES != MAX_RECORD_BYTES as usize
        || MAX_RECORD_VALUE_BYTES != 10 * 1024 * 1024
    {
        return Err(format!(
            "the record bound {MAX_RECORD_VALUE_BYTES} is not the 10 MiB peer-record ceiling \
             {MAX_RECORD_BYTES}"
        ));
    }
    if MAX_DOCUMENT_BYTES <= MAX_RECORD_VALUE_BYTES {
        return Err(format!(
            "the wire document ceiling {MAX_DOCUMENT_BYTES} is not larger than, and separate from, \
             the record bound {MAX_RECORD_VALUE_BYTES}"
        ));
    }
    if MAX_BODY_BYTES >= MAX_DOCUMENT_BYTES
        || MAX_ACTION_BODY_BYTES >= MAX_RECORD_VALUE_BYTES
        || MAX_RECORD_BYTES as usize > MAX_RECORD_VALUE_BYTES
    {
        return Err("the record family bounds do not sit inside the record value bound".to_owned());
    }

    let at = vec![0x5a_u8; MAX_RECORD_VALUE_BYTES];
    let over = vec![0u8; MAX_RECORD_VALUE_BYTES + 1];

    let memory = MemoryStorage::new();
    memory.write("bound", &at).str_err()?;
    let read = memory
        .read("bound")
        .str_err()?
        .ok_or("the memory store lost its exact-bound record")?;
    if read.len() != MAX_RECORD_VALUE_BYTES || read[0] != 0x5a || read[read.len() - 1] != 0x5a {
        return Err("the memory store returned another value for the exact bound".to_owned());
    }
    match memory.write("over", &over) {
        Err(error) if error.retry() == Retry::Now && !error.person_can_help() => {}
        other => {
            return Err(format!(
                "the memory store accepted an over-bound value: {other:?}"
            ));
        }
    }
    if memory.get("over").is_some() {
        return Err("the memory store kept an over-bound value".to_owned());
    }
    memory.put("planted-over", &over);
    match memory.read("planted-over") {
        Err(error) if error.retry() == Retry::Now && !error.person_can_help() => {}
        other => {
            return Err(format!(
                "the memory store read an over-bound value: {other:?}"
            ));
        }
    }

    let root = temp_root()?;
    let storage = FileStorage::open(root.path()).str_err()?;
    storage.write("bound", &at).str_err()?;
    let read = storage
        .read("bound")
        .str_err()?
        .ok_or("the file store lost its exact-bound record")?;
    if read.len() != MAX_RECORD_VALUE_BYTES || read[0] != 0x5a || read[read.len() - 1] != 0x5a {
        return Err("the file store returned another value for the exact bound".to_owned());
    }
    match storage.write("over", &over) {
        Err(error) if error.retry() == Retry::Now && !error.person_can_help() => {}
        other => {
            return Err(format!(
                "the file store accepted an over-bound value: {other:?}"
            ));
        }
    }
    if storage.list("").str_err()?.iter().any(|key| key == "over") {
        return Err("the file store kept an over-bound record".to_owned());
    }
    Ok(())
}

/// Host-supplied classification and stable identity round-trip through both store failure types,
/// reach the trouble and refusal surfaces with exact retry/person answers, merge conservatively by
/// identity within a surface and never cross between a peer's trouble and the machine's.
pub(crate) fn a_host_store_classifies_its_failures_and_keeps_their_identity() -> Result<(), String>
{
    block_on(async { host_store_classification_checks() })
}

fn host_store_classification_checks() -> Result<(), String> {
    // Constructors: defaults keep the old answers, classified keeps the given retry/person, and
    // identified keeps identity separate from detail while Display shows only the detail.
    let default_error = StorageError::new("an unclassified store failure");
    if default_error.retry() != Retry::Now
        || default_error.person_can_help()
        || default_error.detail() != "an unclassified store failure"
        || default_error.identity() != "an unclassified store failure"
        || default_error.to_string() != "an unclassified store failure"
    {
        return Err(format!(
            "StorageError::new changed its defaults: {:?}",
            default_error
        ));
    }
    let default_finding = StorageFinding::new("an unclassified finding");
    if default_finding.retry() != Retry::Never
        || !default_finding.person_can_help()
        || default_finding.detail() != "an unclassified finding"
        || default_finding.identity() != "an unclassified finding"
        || default_finding.to_string() != "an unclassified finding"
    {
        return Err(format!(
            "StorageFinding::new changed its defaults: {:?}",
            default_finding
        ));
    }

    let wait = Duration::from_secs(5);
    for (retry, person) in [
        (Retry::Now, false),
        (Retry::After(wait), true),
        (Retry::Later, false),
        (Retry::Never, true),
    ] {
        let detail = format!("classified detail for {retry:?}/{person}");
        let error = StorageError::classified(detail.clone(), retry, person);
        if error.detail() != detail
            || error.identity() != detail
            || error.retry() != retry
            || error.person_can_help() != person
            || error.to_string() != detail
        {
            return Err(format!(
                "StorageError::classified lost its classification: {error:?}"
            ));
        }
        let finding = StorageFinding::classified(detail.clone(), retry, person);
        if finding.detail() != detail
            || finding.identity() != detail
            || finding.retry() != retry
            || finding.person_can_help() != person
            || finding.to_string() != detail
        {
            return Err(format!(
                "StorageFinding::classified lost its classification: {finding:?}"
            ));
        }
        let identity = format!("host-source-{retry:?}-{person}");
        let other_detail = format!("another detail for {retry:?}/{person}");
        let error = StorageError::identified(identity.clone(), other_detail.clone(), retry, person);
        if error.detail() != other_detail
            || error.identity() != identity
            || error.retry() != retry
            || error.person_can_help() != person
            || error.to_string() != other_detail
            || error.to_string().contains(&identity)
        {
            return Err(format!(
                "StorageError::identified lost its identity or leaked it into Display: {error:?}"
            ));
        }
        let finding =
            StorageFinding::identified(identity.clone(), other_detail.clone(), retry, person);
        if finding.detail() != other_detail
            || finding.identity() != identity
            || finding.retry() != retry
            || finding.person_can_help() != person
            || finding.to_string() != other_detail
            || finding.to_string().contains(&identity)
        {
            return Err(format!(
                "StorageFinding::identified lost its identity or leaked it into Display: \
                 {finding:?}"
            ));
        }
    }

    let sim = Sim::new().map_err(io_error)?;

    // A busy/locked backend (After(wait), not a person's repair) reaches a verb refusal surface
    // and peer() with the same classification and detail.
    let faults = Arc::new(Faults::default());
    let left = sim.memory_machine().map_err(io_error)?;
    let right = sim.memory_machine().map_err(io_error)?;
    let (seam, right_id) = faulted_seam(&sim, &left, &right, &faults)?;
    let busy_wait = Duration::from_secs(7);
    let busy_detail = "the host database is locked by another writer";
    faults.inject_reads(
        keys::peer_prefix(),
        StorageError::identified("host-lock", busy_detail, Retry::After(busy_wait), false),
    );
    let refusal = match seam.send(&right_id, reference("refused by a busy host")) {
        Err(error) => error,
        Ok(_) => return Err("a send succeeded while the host store was busy".to_owned()),
    };
    if refusal.retry() != Retry::After(busy_wait)
        || refusal.person_can_help()
        || !refusal.to_string().contains(busy_detail)
    {
        return Err(format!(
            "a busy host store reached send as retry {:?}, person_can_help {}, text `{refusal}`",
            refusal.retry(),
            refusal.person_can_help()
        ));
    }
    match seam.peer(&right_id) {
        Err(refusal) => {
            if refusal.retry() != Retry::After(busy_wait)
                || refusal.person_can_help()
                || !refusal.to_string().contains(busy_detail)
            {
                return Err(format!(
                    "a busy host store reached peer() as retry {:?}, person_can_help {}, text \
                     `{refusal}`",
                    refusal.retry(),
                    refusal.person_can_help()
                ));
            }
        }
        Ok(_) => return Err("peer() answered while the host store was busy".to_owned()),
    }
    faults.allow_all();

    // A full-disk/forbidden-path style failure (Never, a person can help) reaches PeerState.trouble
    // from a peer-owned family listing, and a classified finding reaches MachineState.trouble.
    let faults = Arc::new(Faults::default());
    let left = sim.memory_machine().map_err(io_error)?;
    let right = sim.memory_machine().map_err(io_error)?;
    let (seam, right_id) = faulted_seam(&sim, &left, &right, &faults)?;
    let disk_detail = "the host store's volume is full for this peer's queue";
    let finding_detail = "the host store root reported its volume is full";
    faults.report_finding(StorageFinding::identified(
        "host-volume-full",
        finding_detail,
        Retry::Never,
        true,
    ));
    faults.inject_lists(
        keys::message_queue_prefix(&right_id),
        StorageError::identified("host-peer-full", disk_detail, Retry::Never, true),
    );
    let peer = seam.peer(&right_id).str_err()?;
    let peer_state = peer.state().ok_or("the paired peer's state vanished")?;
    let peer_trouble = peer_state
        .trouble
        .ok_or("a never-retryable peer queue failure left PeerState.trouble empty")?;
    if peer_trouble.retry() != Retry::Never
        || !peer_trouble.person_can_help()
        || !peer_trouble.to_string().contains(disk_detail)
    {
        return Err(format!(
            "a full-volume peer failure reached PeerState.trouble as retry {:?}, person_can_help \
             {}, text `{peer_trouble}`",
            peer_trouble.retry(),
            peer_trouble.person_can_help()
        ));
    }
    let machine_state = seam.state();
    let machine_trouble = machine_state
        .trouble
        .ok_or("a classified finding left MachineState.trouble empty")?;
    if machine_trouble.retry() != Retry::Never
        || !machine_trouble.person_can_help()
        || !machine_trouble.to_string().contains(finding_detail)
    {
        return Err(format!(
            "a classified finding reached MachineState.trouble as retry {:?}, person_can_help {}, \
             text `{machine_trouble}`",
            machine_trouble.retry(),
            machine_trouble.person_can_help()
        ));
    }
    faults.allow_all();

    // Two sightings with one host identity but different details merge to one trouble entry with
    // the most conservative retry and person_can_help OR, while differing details alone do not.
    struct MergeCase {
        first: (Retry, bool),
        second: (Retry, bool),
        expected_retry: Retry,
        expected_person: bool,
    }
    let merge_cases = [
        MergeCase {
            first: (Retry::After(Duration::from_secs(2)), false),
            second: (Retry::After(Duration::from_secs(8)), true),
            expected_retry: Retry::After(Duration::from_secs(8)),
            expected_person: true,
        },
        MergeCase {
            first: (Retry::Later, false),
            second: (Retry::After(Duration::from_secs(1)), true),
            expected_retry: Retry::Later,
            expected_person: true,
        },
        MergeCase {
            first: (Retry::Never, false),
            second: (Retry::Later, true),
            expected_retry: Retry::Never,
            expected_person: true,
        },
        MergeCase {
            first: (Retry::Now, false),
            second: (Retry::After(Duration::from_secs(3)), false),
            expected_retry: Retry::After(Duration::from_secs(3)),
            expected_person: false,
        },
    ];
    for (
        index,
        MergeCase {
            first,
            second,
            expected_retry,
            expected_person,
        },
    ) in merge_cases.into_iter().enumerate()
    {
        faults.clear_findings();
        let identity = format!("host-merge-{index}");
        let detail_a = format!("merge sighting {index} alpha");
        let detail_b = format!("merge sighting {index} beta");
        faults.report_finding(StorageFinding::identified(
            identity.clone(),
            detail_a.clone(),
            first.0,
            first.1,
        ));
        faults.report_finding(StorageFinding::identified(
            identity,
            detail_b.clone(),
            second.0,
            second.1,
        ));
        let trouble = seam
            .state()
            .trouble
            .ok_or("merged findings left MachineState.trouble empty")?;
        let text = trouble.to_string();
        let seen = text.matches(&detail_a).count() + text.matches(&detail_b).count();
        if seen != 1 {
            return Err(format!(
                "two sightings of host identity `host-merge-{index}` became {seen} entries, not \
                 one: `{text}`"
            ));
        }
        if trouble.retry() != expected_retry || trouble.person_can_help() != expected_person {
            return Err(format!(
                "host identity `host-merge-{index}` merged to retry {:?}, person_can_help {}, not \
                 retry {expected_retry:?}, person_can_help {expected_person}",
                trouble.retry(),
                trouble.person_can_help()
            ));
        }
    }
    faults.clear_findings();
    let distinct_a = "distinct fallback identity alpha";
    let distinct_b = "distinct fallback identity beta";
    faults.report_finding(StorageFinding::classified(
        distinct_a,
        Retry::After(Duration::from_secs(2)),
        false,
    ));
    faults.report_finding(StorageFinding::classified(
        distinct_b,
        Retry::After(Duration::from_secs(9)),
        false,
    ));
    let trouble = seam
        .state()
        .trouble
        .ok_or("distinct findings left MachineState.trouble empty")?;
    let text = trouble.to_string();
    if text.matches(distinct_a).count() != 1 || text.matches(distinct_b).count() != 1 {
        return Err(format!(
            "findings without a shared identity did not stay separate entries: `{text}`"
        ));
    }
    faults.allow_all();

    // The same host identity reported through two peer-owned paths — the message queue and the
    // action memory — merges to one PeerState.trouble entry with the conservative classification.
    faults.allow_all();
    let queue_detail = "the host backend refused this peer's message queue";
    let action_detail = "the host backend refused this peer's action memory";
    faults.inject_lists(
        keys::message_queue_prefix(&right_id),
        StorageError::identified(
            "host-peer-paths",
            queue_detail,
            Retry::After(Duration::from_secs(2)),
            false,
        ),
    );
    faults.inject_lists(
        keys::action_peer_prefix(&right_id),
        StorageError::identified("host-peer-paths", action_detail, Retry::Never, true),
    );
    let peer_trouble = seam
        .peer(&right_id)
        .str_err()?
        .state()
        .ok_or("the paired peer's state vanished for the two-path merge check")?
        .trouble
        .ok_or("two peer-owned path failures left PeerState.trouble empty")?;
    let peer_text = peer_trouble.to_string();
    let seen = peer_text.matches(queue_detail).count() + peer_text.matches(action_detail).count();
    if seen != 1 {
        return Err(format!(
            "one host backend failure on two peer paths became {seen} entries, not one: \
             `{peer_text}`"
        ));
    }
    if peer_trouble.retry() != Retry::Never || !peer_trouble.person_can_help() {
        return Err(format!(
            "the two peer paths merged to retry {:?}, person_can_help {}, not Never and a person's \
             repair",
            peer_trouble.retry(),
            peer_trouble.person_can_help()
        ));
    }
    faults.allow_all();

    // The same host identity on a peer-owned queue failure and a machine-level finding stays on
    // its own surface: each appears once, with its own classification, and neither swallows the
    // other.
    let shared_identity = "host-shared-backend";
    let root_detail = "the machine side says the host backend is locked";
    let peer_detail = "the peer side says the host backend is locked";
    let lock_wait = Duration::from_secs(6);
    faults.report_finding(StorageFinding::identified(
        shared_identity,
        root_detail,
        Retry::After(lock_wait),
        false,
    ));
    faults.inject_lists(
        keys::message_queue_prefix(&right_id),
        StorageError::identified(shared_identity, peer_detail, Retry::Never, true),
    );
    let peer_state = seam
        .peer(&right_id)
        .str_err()?
        .state()
        .ok_or("the paired peer's state vanished for the cross-surface check")?;
    let peer_trouble = peer_state
        .trouble
        .ok_or("the peer-owned failure left PeerState.trouble empty")?;
    let machine_state = seam.state();
    let machine_trouble = machine_state
        .trouble
        .ok_or("the machine-level finding left MachineState.trouble empty")?;
    let peer_text = peer_trouble.to_string();
    let machine_text = machine_trouble.to_string();
    if peer_text.matches(peer_detail).count() != 1 || peer_text.contains(root_detail) {
        return Err(format!(
            "the peer's surface did not hold exactly its own sighting: `{peer_text}`"
        ));
    }
    if peer_trouble.retry() != Retry::Never || !peer_trouble.person_can_help() {
        return Err(format!(
            "the peer's sighting lost its classification to the machine's: retry {:?}, \
             person_can_help {}",
            peer_trouble.retry(),
            peer_trouble.person_can_help()
        ));
    }
    if machine_text.matches(root_detail).count() != 1 || machine_text.contains(peer_detail) {
        return Err(format!(
            "MachineState.trouble did not hold exactly its own sighting: `{machine_text}`"
        ));
    }
    if machine_trouble.retry() != Retry::After(lock_wait) || machine_trouble.person_can_help() {
        return Err(format!(
            "the machine's sighting lost its classification to the peer's: retry {:?}, \
             person_can_help {}",
            machine_trouble.retry(),
            machine_trouble.person_can_help()
        ));
    }
    Ok(())
}
